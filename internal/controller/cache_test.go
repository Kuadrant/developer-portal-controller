/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayapiv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"

	kuadrantv1beta1 "github.com/kuadrant/kuadrant-operator/api/v1beta1"

	devportalv1alpha1 "github.com/kuadrant/developer-portal-controller/api/v1alpha1"
	"github.com/kuadrant/developer-portal-controller/internal/reconcilers"
)

// startCache starts c and stops it when the spec ends.
func startCache(c cache.Cache) {
	cacheCtx, cancel := context.WithCancel(context.Background())
	DeferCleanup(cancel)
	go func() {
		defer GinkgoRecover()
		Expect(c.Start(cacheCtx)).To(Succeed())
	}()
	Expect(c.WaitForCacheSync(cacheCtx)).To(BeTrue())
}

// newManagerCache returns a started cache configured like the manager's.
func newManagerCache() cache.Cache {
	opts := CacheOptions()
	opts.Scheme = k8sClient.Scheme()
	c, err := cache.New(cfg, opts)
	Expect(err).NotTo(HaveOccurred())
	startCache(c)
	return c
}

// newCachedClient returns a client that reads through c and writes directly to
// the API server, like the manager's client.
func newCachedClient(c cache.Cache) client.Client {
	cl, err := client.New(cfg, client.Options{
		Scheme: k8sClient.Scheme(),
		Cache:  &client.CacheOptions{Reader: c},
	})
	Expect(err).NotTo(HaveOccurred())
	return cl
}

var _ = Describe("Controller cache", func() {
	const (
		nodeTimeOut = NodeTimeout(time.Second * 30)
	)

	var namespace string

	BeforeEach(func(ctx SpecContext) {
		createNamespaceWithContext(ctx, &namespace)
	})

	AfterEach(func(ctx SpecContext) {
		deleteNamespaceWithContext(ctx, namespace)
	}, nodeTimeOut)

	newSecret := func(name string, labels map[string]string) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Namespace:   namespace,
				Labels:      labels,
				Annotations: map[string]string{"example.com/note": "value"},
			},
			Data: map[string][]byte{apiKeySecretKey: []byte("value")},
		}
	}

	It("only holds enforcement Secrets in the manager cache", func(ctx SpecContext) {
		Expect(k8sClient.Create(ctx, newSecret("unrelated", nil))).To(Succeed())
		Expect(k8sClient.Create(ctx, newSecret("enforcement", map[string]string{enforcementSecretLabel: "true"}))).To(Succeed())

		c := newManagerCache()

		Eventually(func(g Gomega) {
			secrets := &corev1.SecretList{}
			g.Expect(c.List(ctx, secrets, client.InNamespace(namespace))).To(Succeed())
			g.Expect(secrets.Items).To(HaveLen(1))
			g.Expect(secrets.Items[0].Name).To(Equal("enforcement"))
			g.Expect(secrets.Items[0].ManagedFields).To(BeEmpty())
		}).WithContext(ctx).WithTimeout(10 * time.Second).Should(Succeed())

		err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: "unrelated"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "unlabelled Secret should not be in the cache, got %v", err)
	}, nodeTimeOut)

	It("keeps only the identity of every Secret in the Secret metadata cache", func(ctx SpecContext) {
		created := newSecret("unrelated", map[string]string{"example.com/label": "value"})
		Expect(k8sClient.Create(ctx, created)).To(Succeed())

		// A nil mapper makes the cache build its own, as the manager's would.
		c, err := NewSecretMetadataCache(cfg, k8sClient.Scheme(), nil)
		Expect(err).NotTo(HaveOccurred())
		startCache(c)

		Eventually(func(g Gomega) {
			obj := secretMetadata()
			g.Expect(c.Get(ctx, client.ObjectKeyFromObject(created), obj)).To(Succeed())
			g.Expect(obj.UID).To(Equal(created.UID))
			g.Expect(obj.ResourceVersion).NotTo(BeEmpty())
			g.Expect(obj.Labels).To(BeEmpty())
			g.Expect(obj.Annotations).To(BeEmpty())
			g.Expect(obj.ManagedFields).To(BeEmpty())
		}).WithContext(ctx).WithTimeout(10 * time.Second).Should(Succeed())
	}, nodeTimeOut)

	It("leaves objects other than metadata unchanged when stripping", func() {
		tombstone := "not an object"
		out, err := stripToIdentity(tombstone)
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal(tombstone))
	})
})

var _ = Describe("APIKeySecret Controller with the manager cache", func() {
	const (
		nodeTimeOut    = NodeTimeout(time.Second * 30)
		apiKeyName     = "test-apikey"
		apiProductName = "test-api-product"
		secretName     = "test-secret"
	)

	var (
		consumerNamespace string
		kuadrantNamespace string
		apiKey            *devportalv1alpha1.APIKey
		reconciler        *APIKeySecretReconciler
	)

	BeforeEach(func(ctx SpecContext) {
		createNamespaceWithContext(ctx, &consumerNamespace)
		createNamespaceWithContext(ctx, &kuadrantNamespace)

		Expect(k8sClient.Create(ctx, &kuadrantv1beta1.Kuadrant{
			ObjectMeta: metav1.ObjectMeta{Name: "kuadrant", Namespace: kuadrantNamespace},
		})).To(Succeed())

		By("Creating a consumer Secret without any label, as users do")
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: consumerNamespace},
			Data:       map[string][]byte{apiKeySecretKey: []byte("test-api-key-value")},
		})).To(Succeed())

		By("Creating an approved APIKey")
		apiKey = &devportalv1alpha1.APIKey{
			ObjectMeta: metav1.ObjectMeta{Name: apiKeyName, Namespace: consumerNamespace},
			Spec: devportalv1alpha1.APIKeySpec{
				APIProductRef: devportalv1alpha1.APIProductReference{Name: apiProductName, Namespace: consumerNamespace},
				SecretRef:     corev1.LocalObjectReference{Name: secretName},
				PlanTier:      "premium",
				UseCase:       "Testing the manager cache",
				RequestedBy:   devportalv1alpha1.RequestedBy{UserID: "test-user", Email: "test@example.com"},
			},
		}
		Expect(k8sClient.Create(ctx, apiKey)).To(Succeed())
		apiKey.Status.Conditions = []metav1.Condition{{
			Type:               devportalv1alpha1.APIKeyConditionApproved,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			LastTransitionTime: metav1.Now(),
			Reason:             "Approved",
			Message:            "API key approved",
		}}
		Expect(k8sClient.Status().Update(ctx, apiKey)).To(Succeed())

		c := newManagerCache()
		cachedClient := newCachedClient(c)

		By("Waiting for the cache to see the approved APIKey")
		Eventually(func(g Gomega) {
			cached := &devportalv1alpha1.APIKey{}
			g.Expect(c.Get(ctx, client.ObjectKeyFromObject(apiKey), cached)).To(Succeed())
			g.Expect(cached.IsApproved()).To(BeTrue())
		}).WithContext(ctx).WithTimeout(10 * time.Second).Should(Succeed())

		reconciler = &APIKeySecretReconciler{
			BaseReconciler: reconcilers.BaseReconciler{Client: cachedClient, Scheme: k8sClient.Scheme()},
			APIReader:      k8sClient,
		}
	})

	AfterEach(func(ctx SpecContext) {
		deleteAPIKeysWithContext(ctx, consumerNamespace)
		deleteKuadrantsWithContext(ctx, kuadrantNamespace)
		deleteNamespaceWithContext(ctx, consumerNamespace)
		deleteNamespaceWithContext(ctx, kuadrantNamespace)
	}, nodeTimeOut)

	enforcementSecretKey := func() types.NamespacedName {
		return types.NamespacedName{Name: enforcementSecretName(apiKey), Namespace: kuadrantNamespace}
	}

	It("reads the unlabelled consumer Secret and creates the enforcement Secret", func(ctx SpecContext) {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).NotTo(HaveOccurred())

		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, enforcementSecretKey(), secret)).To(Succeed())
		Expect(secret.Labels).To(HaveKeyWithValue(enforcementSecretLabel, "true"))
		Expect(string(secret.Data[apiKeySecretKey])).To(Equal("test-api-key-value"))
	}, nodeTimeOut)

	It("leaves an unlabelled Secret on an enforcement name alone and still revokes other APIKeys", func(ctx SpecContext) {
		By("Creating a Secret that is not managed by the controller on the APIKey's enforcement name")
		foreign := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      enforcementSecretName(apiKey),
				Namespace: kuadrantNamespace,
				Labels:    map[string]string{"example.com/owner": "someone-else"},
			},
			Data: map[string][]byte{apiKeySecretKey: []byte("other-value")},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())

		By("Creating the enforcement Secret of an APIKey that no longer exists")
		orphan := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "devportal-gone-apikey-00000000",
				Namespace: kuadrantNamespace,
				Labels:    map[string]string{enforcementSecretLabel: "true"},
			},
			Data: map[string][]byte{apiKeySecretKey: []byte("revoked-value")},
		}
		Expect(k8sClient.Create(ctx, orphan)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(reconciler.Get(ctx, client.ObjectKeyFromObject(orphan), &corev1.Secret{})).To(Succeed())
		}).WithContext(ctx).WithTimeout(10 * time.Second).Should(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).To(MatchError(ContainSubstring("is not managed by this controller")))

		By("Checking that the orphaned enforcement Secret was deleted anyway")
		err = k8sClient.Get(ctx, client.ObjectKeyFromObject(orphan), &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "orphaned enforcement Secret should be deleted, got %v", err)

		By("Checking that the unmanaged Secret was not touched")
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, enforcementSecretKey(), secret)).To(Succeed())
		Expect(secret.Labels).NotTo(HaveKey(enforcementSecretLabel))
		Expect(string(secret.Data[apiKeySecretKey])).To(Equal("other-value"))
	}, nodeTimeOut)

	It("does not read the consumer Secret again once the enforcement Secret exists", func(ctx SpecContext) {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			g.Expect(reconciler.Get(ctx, enforcementSecretKey(), &corev1.Secret{})).To(Succeed())
		}).WithContext(ctx).WithTimeout(10 * time.Second).Should(Succeed())

		reconciler.APIReader = &failingReader{Reader: k8sClient, err: errors.New("consumer Secret must not be read")}
		_, err = reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, enforcementSecretKey(), &corev1.Secret{})).To(Succeed())
	}, nodeTimeOut)

	It("refuses to run without an uncached reader", func(ctx SpecContext) {
		reconciler.APIReader = nil
		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).To(MatchError(errNilAPIReader))
	}, nodeTimeOut)
})

// failingReader fails every Secret read, or only reads of the Secret named
// name when it is set, and passes everything else through.
type failingReader struct {
	client.Reader
	name string
	err  error
}

func (f *failingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Secret); ok && (f.name == "" || f.name == key.Name) {
		return f.err
	}
	return f.Reader.Get(ctx, key, obj, opts...)
}

var _ = Describe("APIKeyStatus Controller with the manager cache", func() {
	const (
		nodeTimeOut    = NodeTimeout(time.Second * 60)
		apiKeyName     = "test-apikey"
		apiProductName = "test-api-product"
		secretName     = "late-secret"
	)

	var (
		consumerNamespace string
		kuadrantNamespace string
	)

	BeforeEach(func(ctx SpecContext) {
		createNamespaceWithContext(ctx, &consumerNamespace)
		createNamespaceWithContext(ctx, &kuadrantNamespace)
		Expect(k8sClient.Create(ctx, &kuadrantv1beta1.Kuadrant{
			ObjectMeta: metav1.ObjectMeta{Name: "kuadrant", Namespace: kuadrantNamespace},
		})).To(Succeed())
	})

	AfterEach(func(ctx SpecContext) {
		deleteAPIKeysWithContext(ctx, consumerNamespace)
		deleteKuadrantsWithContext(ctx, kuadrantNamespace)
		deleteNamespaceWithContext(ctx, consumerNamespace)
		deleteNamespaceWithContext(ctx, kuadrantNamespace)
	}, nodeTimeOut)

	It("re-evaluates an APIKey when its unlabelled consumer Secret is created", func(ctx SpecContext) {
		By("Starting a manager with the manager cache and the status controller")
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:                 k8sClient.Scheme(),
			Cache:                  CacheOptions(),
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: ptr.To(true)},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect((&APIKeyStatusReconciler{
			Client:    mgr.GetClient(),
			Scheme:    mgr.GetScheme(),
			APIReader: mgr.GetAPIReader(),
		}).SetupWithManager(mgr)).To(Succeed())

		mgrCtx, cancel := context.WithCancel(context.Background())
		DeferCleanup(cancel)
		go func() {
			defer GinkgoRecover()
			Expect(mgr.Start(mgrCtx)).To(Succeed())
		}()

		By("Creating an APIProduct and an APIKey whose Secret does not exist yet")
		Expect(k8sClient.Create(ctx, &devportalv1alpha1.APIProduct{
			ObjectMeta: metav1.ObjectMeta{Name: apiProductName, Namespace: consumerNamespace},
			Spec: devportalv1alpha1.APIProductSpec{
				DisplayName:   "Test API",
				ApprovalMode:  "manual",
				PublishStatus: "Published",
				TargetRef: gatewayapiv1alpha2.LocalPolicyTargetReference{
					Group: gwapiv1.GroupName,
					Kind:  "HTTPRoute",
					Name:  "test-route",
				},
			},
		})).To(Succeed())
		apiKey := &devportalv1alpha1.APIKey{
			ObjectMeta: metav1.ObjectMeta{Name: apiKeyName, Namespace: consumerNamespace},
			Spec: devportalv1alpha1.APIKeySpec{
				APIProductRef: devportalv1alpha1.APIProductReference{Name: apiProductName, Namespace: consumerNamespace},
				SecretRef:     corev1.LocalObjectReference{Name: secretName},
				PlanTier:      "premium",
				UseCase:       "Testing the Secret watch",
				RequestedBy:   devportalv1alpha1.RequestedBy{UserID: "test-user", Email: "test@example.com"},
			},
		}
		Expect(k8sClient.Create(ctx, apiKey)).To(Succeed())

		failedReason := func(g Gomega) string {
			current := &devportalv1alpha1.APIKey{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(apiKey), current)).To(Succeed())
			if cond := meta.FindStatusCondition(current.Status.Conditions, devportalv1alpha1.APIKeyConditionFailed); cond != nil {
				return cond.Reason
			}
			return ""
		}

		Eventually(failedReason).WithContext(ctx).WithTimeout(20 * time.Second).Should(Equal("SecretNotFound"))

		By("Creating the consumer Secret without any label")
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: consumerNamespace},
			Data:       map[string][]byte{apiKeySecretKey: []byte("test-api-key-value")},
		})).To(Succeed())

		Eventually(failedReason).WithContext(ctx).WithTimeout(20 * time.Second).ShouldNot(Equal("SecretNotFound"))
	}, nodeTimeOut)

	It("keeps updating other APIKeys when reading one APIKey's Secret fails", func(ctx SpecContext) {
		By("Creating an APIKey whose Secret read fails, and one whose APIProduct is missing")
		Expect(k8sClient.Create(ctx, &devportalv1alpha1.APIProduct{
			ObjectMeta: metav1.ObjectMeta{Name: apiProductName, Namespace: consumerNamespace},
			Spec: devportalv1alpha1.APIProductSpec{
				DisplayName:   "Test API",
				ApprovalMode:  "manual",
				PublishStatus: "Published",
				TargetRef: gatewayapiv1alpha2.LocalPolicyTargetReference{
					Group: gwapiv1.GroupName,
					Kind:  "HTTPRoute",
					Name:  "test-route",
				},
			},
		})).To(Succeed())
		newAPIKey := func(name, product, secret string) *devportalv1alpha1.APIKey {
			return &devportalv1alpha1.APIKey{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: consumerNamespace},
				Spec: devportalv1alpha1.APIKeySpec{
					APIProductRef: devportalv1alpha1.APIProductReference{Name: product, Namespace: consumerNamespace},
					SecretRef:     corev1.LocalObjectReference{Name: secret},
					PlanTier:      "premium",
					UseCase:       "Testing error isolation",
					RequestedBy:   devportalv1alpha1.RequestedBy{UserID: "test-user", Email: "test@example.com"},
				},
			}
		}
		failing := newAPIKey("a-failing", apiProductName, "unreadable-secret")
		other := newAPIKey("b-other", "missing-product", "any-secret")
		Expect(k8sClient.Create(ctx, failing)).To(Succeed())
		Expect(k8sClient.Create(ctx, other)).To(Succeed())

		reconciler := &APIKeyStatusReconciler{
			Client:    k8sClient,
			Scheme:    k8sClient.Scheme(),
			APIReader: &failingReader{Reader: k8sClient, name: "unreadable-secret", err: errors.New("injected read failure")},
		}
		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).To(MatchError(ContainSubstring("injected read failure")))

		current := &devportalv1alpha1.APIKey{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(other), current)).To(Succeed())
		cond := meta.FindStatusCondition(current.Status.Conditions, devportalv1alpha1.APIKeyConditionFailed)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal("APIProductNotFound"))
	}, nodeTimeOut)

	It("refuses to run or be set up without an uncached reader", func(ctx SpecContext) {
		reconciler := &APIKeyStatusReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).To(MatchError(errNilAPIReader))

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:                 k8sClient.Scheme(),
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: ptr.To(true)},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(reconciler.SetupWithManager(mgr)).To(MatchError(errNilAPIReader))
		Expect((&APIKeySecretReconciler{
			BaseReconciler: reconcilers.BaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()},
		}).SetupWithManager(mgr)).To(MatchError(errNilAPIReader))
	}, nodeTimeOut)
})

var _ = Describe("Secret event filtering", func() {
	referencing := &devportalv1alpha1.APIKey{
		ObjectMeta: metav1.ObjectMeta{Name: "key", Namespace: "consumer"},
		Spec:       devportalv1alpha1.APIKeySpec{SecretRef: corev1.LocalObjectReference{Name: "referenced"}},
	}

	newReconciler := func() *APIKeyStatusReconciler {
		cl := fake.NewClientBuilder().
			WithScheme(k8sClient.Scheme()).
			WithIndex(&devportalv1alpha1.APIKey{}, apiKeySecretRefIndex, apiKeySecretRefIndexer).
			WithObjects(referencing.DeepCopy()).
			Build()
		return &APIKeyStatusReconciler{Client: cl, Scheme: k8sClient.Scheme(), APIReader: cl}
	}

	secretEvent := func(namespace, name string) *metav1.PartialObjectMetadata {
		obj := secretMetadata()
		obj.Namespace = namespace
		obj.Name = name
		return obj
	}

	It("enqueues a status pass for a Secret an APIKey references", func(ctx SpecContext) {
		Expect(newReconciler().enqueueForSecret(ctx, secretEvent("consumer", "referenced"))).To(HaveLen(1))
	})

	It("ignores Secrets no APIKey references", func(ctx SpecContext) {
		r := newReconciler()
		Expect(r.enqueueForSecret(ctx, secretEvent("consumer", "unrelated"))).To(BeEmpty())
		Expect(r.enqueueForSecret(ctx, secretEvent("other-namespace", "referenced"))).To(BeEmpty())
	})
})

// recordingListerWatcher serves pre-built pages and records the list options
// it was called with.
type recordingListerWatcher struct {
	pages []*metav1.PartialObjectMetadataList
	calls []metav1.ListOptions
}

func (r *recordingListerWatcher) List(options metav1.ListOptions) (runtime.Object, error) {
	r.calls = append(r.calls, options)
	return r.pages[len(r.calls)-1], nil
}

func (r *recordingListerWatcher) Watch(metav1.ListOptions) (watch.Interface, error) {
	return watch.NewFake(), nil
}

var _ = Describe("Paged identity lister", func() {
	newItem := func(name string) metav1.PartialObjectMetadata {
		return metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "ns",
			UID:         types.UID(name + "-uid"),
			Labels:      map[string]string{"example.com/label": "value"},
			Annotations: map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "large"},
		}}
	}

	It("requests pages with an empty resource version and strips each page", func() {
		lw := &recordingListerWatcher{pages: []*metav1.PartialObjectMetadataList{
			{ListMeta: metav1.ListMeta{ResourceVersion: "42", Continue: "next"}, Items: []metav1.PartialObjectMetadata{newItem("a"), newItem("b")}},
			{ListMeta: metav1.ListMeta{ResourceVersion: "42"}, Items: []metav1.PartialObjectMetadata{newItem("c")}},
		}}

		obj, err := newPagedIdentityListerWatcher(lw, 2).List(metav1.ListOptions{ResourceVersion: "0", ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan})
		Expect(err).NotTo(HaveOccurred())

		Expect(lw.calls).To(HaveLen(2))
		Expect(lw.calls[0].ResourceVersion).To(BeEmpty())
		Expect(lw.calls[0].ResourceVersionMatch).To(BeEmpty())
		Expect(lw.calls[0].Limit).To(Equal(int64(2)))
		Expect(lw.calls[0].Continue).To(BeEmpty())
		Expect(lw.calls[1].Limit).To(Equal(int64(2)))
		Expect(lw.calls[1].Continue).To(Equal("next"))

		list, ok := obj.(*metav1.PartialObjectMetadataList)
		Expect(ok).To(BeTrue())
		Expect(list.ResourceVersion).To(Equal("42"))
		Expect(list.Continue).To(BeEmpty())
		Expect(list.Items).To(HaveLen(3))
		for _, item := range list.Items {
			Expect(item.UID).NotTo(BeEmpty())
			Expect(item.Labels).To(BeEmpty())
			Expect(item.Annotations).To(BeEmpty())
		}
	})
})

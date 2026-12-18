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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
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

	It("labels an enforcement Secret created by an earlier version instead of failing", func(ctx SpecContext) {
		By("Creating an enforcement Secret without the enforcement label")
		legacy := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      enforcementSecretName(apiKey),
				Namespace: kuadrantNamespace,
				Labels: map[string]string{
					enforcementSecretLabelAPIKey:             apiKeyName,
					enforcementSecretLabelAPIKeyNamespace:    consumerNamespace,
					enforcementSecretLabelAuthorinoManagedBy: apiKeySecretLabelAuthorinoValue,
				},
			},
			Data: map[string][]byte{apiKeySecretKey: []byte("test-api-key-value")},
		}
		Expect(k8sClient.Create(ctx, legacy)).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).NotTo(HaveOccurred())

		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, enforcementSecretKey(), secret)).To(Succeed())
		Expect(secret.UID).To(Equal(legacy.UID))
		Expect(secret.Labels).To(HaveKeyWithValue(enforcementSecretLabel, "true"))
		Expect(secret.Labels).To(HaveKeyWithValue(enforcementSecretLabelAPIKey, apiKeyName))

		By("Reconciling again once the cache has picked up the labelled Secret")
		Eventually(func(g Gomega) {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{})
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(reconciler.Get(ctx, enforcementSecretKey(), &corev1.Secret{})).To(Succeed())
		}).WithContext(ctx).WithTimeout(10 * time.Second).Should(Succeed())
	}, nodeTimeOut)

	It("does not adopt a Secret with the same name created for something else", func(ctx SpecContext) {
		other := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      enforcementSecretName(apiKey),
				Namespace: kuadrantNamespace,
				Labels:    map[string]string{"example.com/owner": "someone-else"},
			},
			Data: map[string][]byte{apiKeySecretKey: []byte("other-value")},
		}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{})
		Expect(err).To(MatchError(ContainSubstring("was not created for APIKey")))

		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, enforcementSecretKey(), secret)).To(Succeed())
		Expect(secret.Labels).NotTo(HaveKey(enforcementSecretLabel))
		Expect(string(secret.Data[apiKeySecretKey])).To(Equal("other-value"))
	}, nodeTimeOut)
})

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
})

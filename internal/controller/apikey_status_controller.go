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
	"fmt"
	"slices"
	"time"

	"github.com/samber/lo"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	authorinov1beta3 "github.com/kuadrant/authorino/api/v1beta3"
	kuadrantapiv1 "github.com/kuadrant/kuadrant-operator/api/v1"
	planpolicyv1alpha1 "github.com/kuadrant/kuadrant-operator/cmd/extensions/plan-policy/api/v1alpha1"

	devportalv1alpha1 "github.com/kuadrant/developer-portal-controller/api/v1alpha1"
)

// APIProductReconciler reconciles a APIProduct object
type APIKeyStatusReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// APIReader reads consumer Secrets directly from the API server, because
	// the manager cache only holds enforcement Secrets (see CacheOptions). It
	// is required: reading consumer Secrets through the cached client would
	// report every one of them as missing and fail every APIKey.
	APIReader client.Reader

	// SecretMetadataCache observes changes to consumer Secrets. When nil,
	// SetupWithManager creates one with NewSecretMetadataCache and adds it to
	// the manager.
	SecretMetadataCache cache.Cache
}

// +kubebuilder:rbac:groups=devportal.kuadrant.io,resources=apikeys,verbs=get;list;watch
// +kubebuilder:rbac:groups=devportal.kuadrant.io,resources=apikeys/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=devportal.kuadrant.io,resources=apiproducts,verbs=get;list;watch
// +kubebuilder:rbac:groups=devportal.kuadrant.io,resources=apikeyapprovals,verbs=get;list;watch
// +kubebuilder:rbac:groups=devportal.kuadrant.io,resources=apikeyrequests,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes,verbs=get;list;watch
// +kubebuilder:rbac:groups=kuadrant.io,resources=kuadrants,verbs=get;list;watch

// Reconcile handles reconciling all resources in a single call. Any resource event should enqueue the
// same reconcile.Request containing this controller name, i.e. "apikey-status". This allows multiple resource updates to
// be handled by a single call to Reconcile. The reconcile.Request DOES NOT map to a specific resource.
func (r *APIKeyStatusReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	logger := logf.FromContext(ctx)

	logger.V(1).Info("reconciling apikey status")
	defer logger.V(1).Info("reconciling apikey status: done")

	if r.APIReader == nil {
		return ctrl.Result{}, errNilAPIReader
	}

	apiKeyList := &devportalv1alpha1.APIKeyList{}
	err := r.List(ctx, apiKeyList)
	if err != nil {
		return ctrl.Result{}, err
	}

	ctx = WithAPIKeys(ctx, apiKeyList)

	apiKeyRequestList := &devportalv1alpha1.APIKeyRequestList{}
	err = r.List(ctx, apiKeyRequestList)
	if err != nil {
		return ctrl.Result{}, err
	}

	ctx = WithAPIKeyRequests(ctx, apiKeyRequestList)

	apiKeyApprovalList := &devportalv1alpha1.APIKeyApprovalList{}
	err = r.List(ctx, apiKeyApprovalList)
	if err != nil {
		return ctrl.Result{}, err
	}

	ctx = WithAPIKeyApprovals(ctx, apiKeyApprovalList)

	// filter out flagged for deletion
	activeAPIKeyList := lo.Filter(apiKeyList.Items, func(api devportalv1alpha1.APIKey, _ int) bool {
		return api.GetDeletionTimestamp() == nil
	})

	var requeueAfter time.Duration
	now := time.Now()

	// Errors are collected per APIKey so that one APIKey that can't be
	// evaluated, for example because reading its Secret failed, doesn't stop
	// the status of the others from being updated.
	var errs []error
	conflict := false

	for idx := range activeAPIKeyList {
		err := r.reconcileStatus(ctx, &activeAPIKeyList[idx], now)
		if err != nil {
			if apierrors.IsConflict(err) {
				// Ignore conflicts, resource might just be outdated.
				logger.Info("failed to update status: resource might just be outdated", "apikey", client.ObjectKeyFromObject(&activeAPIKeyList[idx]))
				conflict = true
				continue
			}
			logger.Error(err, "failed to reconcile apikey status", "apikey", client.ObjectKeyFromObject(&activeAPIKeyList[idx]))
			errs = append(errs, err)
			continue
		}

		// track the earliest future expiry so we wake up exactly when needed
		key := &activeAPIKeyList[idx]
		if key.Spec.ExpiresAt != nil && key.Spec.ExpiresAt.After(now) {
			timeUntilExpiry := key.Spec.ExpiresAt.Sub(now)
			if requeueAfter == 0 || timeUntilExpiry < requeueAfter {
				requeueAfter = timeUntilExpiry
			}
		}
	}

	if len(errs) > 0 {
		return ctrl.Result{}, errors.Join(errs...)
	}

	if conflict {
		//nolint:staticcheck // Requeue preserves exponential backoff; RequeueAfter would force fixed delay
		return ctrl.Result{Requeue: true}, nil
	}

	if requeueAfter > 0 {
		return ctrl.Result{RequeueAfter: requeueAfter}, nil
	}

	return ctrl.Result{}, nil
}

func (r *APIKeyStatusReconciler) reconcileStatus(ctx context.Context, apiKey *devportalv1alpha1.APIKey, now time.Time) error {
	logger := logf.FromContext(ctx, "apikey", client.ObjectKeyFromObject(apiKey))

	newStatus, err := r.calculateStatus(ctx, apiKey, now)
	if err != nil {
		return err
	}

	equalStatus := equality.Semantic.DeepEqual(newStatus, &apiKey.Status)
	if equalStatus && apiKey.Generation == apiKey.Status.ObservedGeneration {
		logger.V(1).Info("apiproduct status unchanged, skipping update")
		return nil
	}
	apiKey.Status = *newStatus

	updateErr := r.Status().Update(ctx, apiKey)
	if updateErr != nil {
		return updateErr
	}

	logger.Info("status updated")

	return nil
}

func (r *APIKeyStatusReconciler) calculateStatus(ctx context.Context, apiKey *devportalv1alpha1.APIKey, now time.Time) (*devportalv1alpha1.APIKeyStatus, error) {
	newStatus := &devportalv1alpha1.APIKeyStatus{
		ObservedGeneration: apiKey.Generation,
	}

	newConditions, err := r.calculateStatusConditions(ctx, apiKey, now)
	if err != nil {
		return nil, err
	}

	newStatus.Conditions = newConditions

	authScheme, err := r.calculateAuthScheme(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	newStatus.AuthScheme = authScheme

	planLimits, err := r.calculatePlanLimits(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	newStatus.Limits = planLimits

	apiHostName, err := r.apiHostName(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	newStatus.APIHostname = apiHostName

	return newStatus, nil
}

func (r *APIKeyStatusReconciler) calculateStatusConditions(ctx context.Context, apiKey *devportalv1alpha1.APIKey, now time.Time) ([]metav1.Condition, error) {
	conditions := slices.Clone(apiKey.Status.Conditions)

	// Check Failed condition first - if failed, we're done
	failedCondition, err := r.calculateFailedCondition(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	if failedCondition != nil {
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionApproved)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionDenied)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionExpired)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionPending)
		meta.SetStatusCondition(&conditions, *failedCondition)
		return conditions, nil
	}

	// Check for Denied condition - if denied, we're done
	deniedCondition := r.calculateDeniedCondition(ctx, apiKey)
	if deniedCondition != nil {
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionApproved)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionExpired)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionFailed)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionPending)
		meta.SetStatusCondition(&conditions, *deniedCondition)
		return conditions, nil
	}

	// Check for Approved condition - if approved, check if also expired
	approvedCondition := r.calculateApprovedCondition(ctx, apiKey)
	if approvedCondition != nil {
		if apiKey.Spec.ExpiresAt != nil && !apiKey.Spec.ExpiresAt.After(now) {
			meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionApproved)
			meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionDenied)
			meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionFailed)
			meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionPending)
			meta.SetStatusCondition(&conditions, metav1.Condition{
				Type:               devportalv1alpha1.APIKeyConditionExpired,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: apiKey.Generation,
				Reason:             "KeyExpired",
				Message:            fmt.Sprintf("API key expired at %s", apiKey.Spec.ExpiresAt.Format(time.RFC3339)),
			})
			return conditions, nil
		}
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionDenied)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionExpired)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionFailed)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionPending)
		meta.SetStatusCondition(&conditions, *approvedCondition)
		return conditions, nil
	}

	// Check for Pending condition - if no approval, denial, or failure
	pendingCondition := r.calculatePendingCondition(ctx, apiKey)
	if pendingCondition != nil {
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionApproved)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionDenied)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionExpired)
		meta.RemoveStatusCondition(&conditions, devportalv1alpha1.APIKeyConditionFailed)
		meta.SetStatusCondition(&conditions, *pendingCondition)
		return conditions, nil
	}

	return conditions, nil
}

func (r *APIKeyStatusReconciler) calculateFailedCondition(ctx context.Context, apiKey *devportalv1alpha1.APIKey) (*metav1.Condition, error) {
	// Check if Kuadrant CR exists
	kNs, err := GetKuadrantNamespace(ctx, r.Client)
	if err != nil {
		return nil, err
	}

	if kNs == "" {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionFailed,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "KuadrantNotFound",
			Message:            "Kuadrant CR not found in cluster",
		}, nil
	}

	// Check if the referenced APIProduct exists
	apiProduct := &devportalv1alpha1.APIProduct{}
	apiProductKey := apiKey.APIProductKey()

	err = r.Get(ctx, apiProductKey, apiProduct)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return &metav1.Condition{
				Type:               devportalv1alpha1.APIKeyConditionFailed,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: apiKey.Generation,
				Reason:             "APIProductNotFound",
				Message:            fmt.Sprintf("Referenced APIProduct %s not found", apiProductKey),
			}, nil
		}
		// Return the error for other types of errors (network issues, etc.)
		return nil, err
	}

	// Check if APIProduct is being deleted
	if apiProduct.GetDeletionTimestamp() != nil {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionFailed,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "APIProductDeleting",
			Message:            fmt.Sprintf("Referenced APIProduct %s is being deleted", apiProductKey),
		}, nil
	}

	// Check if the referenced Secret exists
	// Skip validation if SecretRef.Name is empty (should be caught by validation, but be defensive)
	if apiKey.Spec.SecretRef.Name == "" {
		// This should not happen due to kubebuilder validation, but handle gracefully
		return nil, nil
	}

	secret := &corev1.Secret{}
	secretKey := client.ObjectKey{
		Namespace: apiKey.Namespace,
		Name:      apiKey.Spec.SecretRef.Name,
	}

	err = r.APIReader.Get(ctx, secretKey, secret)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return &metav1.Condition{
				Type:               devportalv1alpha1.APIKeyConditionFailed,
				Status:             metav1.ConditionTrue,
				ObservedGeneration: apiKey.Generation,
				Reason:             "SecretNotFound",
				Message:            fmt.Sprintf("Referenced secret %s not found", secretKey),
			}, nil
		}
		// Return the error for other types of errors (network issues, etc.)
		return nil, err
	}

	// Check if the secret has the api_key entry
	apiKeyValue, ok := secret.Data[apiKeySecretKey]
	if !ok {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionFailed,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "SecretAPIKeyNotFound",
			Message:            fmt.Sprintf("Secret %s does not contain %q entry", secretKey, apiKeySecretKey),
		}, nil
	}

	// Check if the api_key entry is not empty
	if len(apiKeyValue) == 0 {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionFailed,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "SecretAPIKeyEmpty",
			Message:            fmt.Sprintf("Secret %s has empty %q entry", secretKey, apiKeySecretKey),
		}, nil
	}

	// Check if the APIProduct has API key authentication scheme
	if apiProduct.Status.DiscoveredAuthScheme == nil {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionFailed,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "AuthSchemeNotFound",
			Message:            fmt.Sprintf("APIProduct %s does not have a discovered authentication scheme", apiProductKey),
		}, nil
	}

	// Check if the APIProduct has API key authentication method
	apiKeyAuthMethods := lo.FilterValues(apiProduct.Status.DiscoveredAuthScheme.Authentication, func(k string, v kuadrantapiv1.MergeableAuthenticationSpec) bool {
		return v.GetMethod() == authorinov1beta3.ApiKeyAuthentication
	})

	if len(apiKeyAuthMethods) == 0 {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionFailed,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "APIKeyAuthSchemeNotFound",
			Message:            fmt.Sprintf("APIProduct %s does not have an API key authentication scheme configured", apiProductKey),
		}, nil
	}

	// No failure detected
	return nil, nil
}

func (r *APIKeyStatusReconciler) calculateDeniedCondition(ctx context.Context, apiKey *devportalv1alpha1.APIKey) *metav1.Condition {
	approval := r.findAPIKeyApproval(ctx, apiKey)

	if approval != nil && !approval.Spec.Approved {
		message := fmt.Sprintf("API key request denied by %s", approval.Spec.ReviewedBy)
		if approval.Spec.Message != "" {
			message = fmt.Sprintf("%s: %s", message, approval.Spec.Message)
		}
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionDenied,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "Denied",
			Message:            message,
		}
	}

	return nil
}

func (r *APIKeyStatusReconciler) calculateApprovedCondition(ctx context.Context, apiKey *devportalv1alpha1.APIKey) *metav1.Condition {
	approval := r.findAPIKeyApproval(ctx, apiKey)

	if approval != nil && approval.Spec.Approved {
		message := fmt.Sprintf("API key request approved by %s", approval.Spec.ReviewedBy)
		if approval.Spec.Message != "" {
			message = fmt.Sprintf("%s: %s", message, approval.Spec.Message)
		}
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionApproved,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "Approved",
			Message:            message,
		}
	}

	return nil
}

func (r *APIKeyStatusReconciler) calculatePendingCondition(ctx context.Context, apiKey *devportalv1alpha1.APIKey) *metav1.Condition {
	// If there's no approval (either approved or denied), the APIKey is pending
	approval := r.findAPIKeyApproval(ctx, apiKey)

	if approval == nil {
		return &metav1.Condition{
			Type:               devportalv1alpha1.APIKeyConditionPending,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: apiKey.Generation,
			Reason:             "AwaitingApproval",
			Message:            "API key request is awaiting approval",
		}
	}

	return nil
}

func (r *APIKeyStatusReconciler) findAPIKeyApproval(ctx context.Context, apiKey *devportalv1alpha1.APIKey) *devportalv1alpha1.APIKeyApproval {
	logger := logf.FromContext(ctx)

	// Determine the APIProduct namespace
	apiProductKey := apiKey.APIProductKey()

	// Construct the APIKeyRequest name that corresponds to this APIKey
	apiKeyRequestName := APIKeyRequestName(apiKey)

	// Get APIKeyApprovals from context
	apiKeyApprovals := GetAPIKeyApprovals(ctx)
	if apiKeyApprovals == nil {
		apiKeyApprovals = &devportalv1alpha1.APIKeyApprovalList{}
	}

	// Filter out invalid APIKeyApprovals
	validApprovals := lo.Filter(apiKeyApprovals.Items, func(approval devportalv1alpha1.APIKeyApproval, _ int) bool {
		validCondition := meta.FindStatusCondition(approval.Status.Conditions, devportalv1alpha1.APIKeyApprovalConditionValid)
		if validCondition == nil || validCondition.Status != metav1.ConditionTrue {
			logger.V(1).Info("filtering out invalid apikeyapproval",
				"apikeyapproval", client.ObjectKeyFromObject(&approval),
				"reason", getInvalidReason(validCondition))
			return false
		}
		return true
	})

	// Find the APIKeyApproval that references our APIKeyRequest
	for i := range validApprovals {
		if validApprovals[i].Namespace == apiProductKey.Namespace &&
			validApprovals[i].Spec.APIKeyRequestRef.Name == apiKeyRequestName {
			return &validApprovals[i]
		}
	}

	return nil
}

func getInvalidReason(validCondition *metav1.Condition) string {
	if validCondition == nil {
		return "Valid condition not set"
	}
	return validCondition.Reason
}

func (r *APIKeyStatusReconciler) calculateAuthScheme(ctx context.Context, apiKey *devportalv1alpha1.APIKey) (*devportalv1alpha1.AuthScheme, error) {
	logger := logf.FromContext(ctx)

	apiProduct, err := r.getAPIProduct(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	if apiProduct == nil {
		return nil, nil
	}
	if apiProduct.Status.DiscoveredAuthScheme == nil {
		logger.V(1).Info("Referenced APIProduct from APIKey lacks discovered auth scheme", "apiKey", client.ObjectKeyFromObject(apiKey))
		return nil, nil
	}

	apiKeyAuthMethods := lo.FilterValues(apiProduct.Status.DiscoveredAuthScheme.Authentication, func(k string, v kuadrantapiv1.MergeableAuthenticationSpec) bool {
		return v.GetMethod() == authorinov1beta3.ApiKeyAuthentication
	})

	if len(apiKeyAuthMethods) > 0 {
		return &devportalv1alpha1.AuthScheme{
			AuthenticationSpec: apiKeyAuthMethods[0].ApiKey, // TODO: Decide the heuristics about targeting specific APIKey(s), picking the first one for now.
			Credentials:        &apiKeyAuthMethods[0].Credentials,
		}, nil
	}

	return nil, nil
}

func (r *APIKeyStatusReconciler) getAPIProduct(ctx context.Context, apiKey *devportalv1alpha1.APIKey) (*devportalv1alpha1.APIProduct, error) {
	logger := logf.FromContext(ctx)

	apiProduct := &devportalv1alpha1.APIProduct{}
	apiProductKey := apiKey.APIProductKey()

	if err := r.Get(ctx, apiProductKey, apiProduct); err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(1).Info("Referenced APIProduct not found", "apiProduct", apiProductKey)
			return nil, nil
		}
		return nil, err
	}
	return apiProduct, nil
}

func (r *APIKeyStatusReconciler) apiHostName(ctx context.Context, apiKey *devportalv1alpha1.APIKey) (string, error) {
	logger := logf.FromContext(ctx)

	// Get the APIProduct
	apiProduct, err := r.getAPIProduct(ctx, apiKey)
	if err != nil {
		return "", err
	}
	if apiProduct == nil {
		logger.V(1).Info("Referenced APIProduct not found, cannot determine hostname")
		return "", nil
	}

	// Get the HTTPRoute referenced by the APIProduct
	route := &gwapiv1.HTTPRoute{}
	routeKey := client.ObjectKey{
		Namespace: apiProduct.Namespace,
		Name:      string(apiProduct.Spec.TargetRef.Name),
	}

	err = r.Get(ctx, routeKey, route)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(1).Info("HTTPRoute not found, cannot determine hostname", "httpRoute", routeKey)
			return "", nil
		}
		return "", err
	}

	// Extract the first hostname from the HTTPRoute
	if len(route.Spec.Hostnames) > 0 {
		return string(route.Spec.Hostnames[0]), nil
	}

	logger.V(1).Info("HTTPRoute has no hostnames defined", "httpRoute", routeKey)
	return "", nil
}

func (r *APIKeyStatusReconciler) calculatePlanLimits(ctx context.Context, apiKey *devportalv1alpha1.APIKey) (*planpolicyv1alpha1.Limits, error) {
	apiProduct, err := r.getAPIProduct(ctx, apiKey)
	if err != nil {
		return nil, err
	}
	if apiProduct == nil {
		return nil, nil
	}

	for _, plan := range apiProduct.Status.DiscoveredPlans {
		if plan.Tier == apiKey.Spec.PlanTier {
			return &plan.Limits, nil
		}
	}
	return nil, nil
}

// Clear all status condition types (Approved, Denied, Failed)

// SetupWithManager sets up the controller with the Manager.
func (r *APIKeyStatusReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		return errNilAPIReader
	}

	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &devportalv1alpha1.APIKey{}, apiKeySecretRefIndex, apiKeySecretRefIndexer); err != nil {
		return fmt.Errorf("indexing apikeys by secret: %w", err)
	}

	if r.SecretMetadataCache == nil {
		secretCache, err := NewSecretMetadataCache(mgr.GetConfig(), mgr.GetScheme(), mgr.GetRESTMapper())
		if err != nil {
			return fmt.Errorf("creating secret metadata cache: %w", err)
		}
		if err := mgr.Add(secretCache); err != nil {
			return fmt.Errorf("adding secret metadata cache to manager: %w", err)
		}
		r.SecretMetadataCache = secretCache
	}

	return ctrl.NewControllerManagedBy(mgr).
		Watches(&devportalv1alpha1.APIKey{}, handler.EnqueueRequestsFromMapFunc(r.enqueueClass)).
		Watches(&devportalv1alpha1.APIProduct{}, handler.EnqueueRequestsFromMapFunc(r.enqueueClass)).
		Watches(&devportalv1alpha1.APIKeyRequest{}, handler.EnqueueRequestsFromMapFunc(r.enqueueClass)).
		Watches(&devportalv1alpha1.APIKeyApproval{}, handler.EnqueueRequestsFromMapFunc(r.enqueueClass)).
		Watches(&gwapiv1.HTTPRoute{}, handler.EnqueueRequestsFromMapFunc(r.enqueueClass)).
		WatchesRawSource(source.Kind(r.SecretMetadataCache, secretMetadata(),
			handler.TypedEnqueueRequestsFromMapFunc(r.enqueueForSecret))).
		Named("apikey-status").
		Complete(r)
}

func (r *APIKeyStatusReconciler) enqueueClass(_ context.Context, _ client.Object) []ctrl.Request {
	return []ctrl.Request{{NamespacedName: types.NamespacedName{
		Name: string("apikey-status"),
	}}}
}

// enqueueForSecret triggers a status pass for a Secret event only if an APIKey
// references that Secret. The metadata cache sees every Secret in the cluster,
// and most of them have nothing to do with APIKeys.
func (r *APIKeyStatusReconciler) enqueueForSecret(ctx context.Context, secret *metav1.PartialObjectMetadata) []ctrl.Request {
	apiKeys := &devportalv1alpha1.APIKeyList{}
	if err := r.List(ctx, apiKeys,
		client.InNamespace(secret.GetNamespace()),
		client.MatchingFields{apiKeySecretRefIndex: secret.GetName()},
	); err != nil {
		logf.FromContext(ctx).Error(err, "failed to look up apikeys referencing secret, reconciling all apikeys",
			"secret", client.ObjectKeyFromObject(secret))
		return r.enqueueClass(ctx, secret)
	}
	if len(apiKeys.Items) == 0 {
		return nil
	}
	return r.enqueueClass(ctx, secret)
}

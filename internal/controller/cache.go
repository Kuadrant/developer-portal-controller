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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	devportalv1alpha1 "github.com/kuadrant/developer-portal-controller/api/v1alpha1"
)

const (
	// apiKeySecretRefIndex indexes APIKeys by the name of the consumer Secret
	// they reference (in their own namespace).
	apiKeySecretRefIndex = "spec.secretRef.name"

	// secretListPageSize is the number of Secrets requested per page when the
	// Secret metadata cache lists the cluster.
	secretListPageSize = 500
)

// errNilAPIReader is returned when a reconciler that reads consumer Secrets is
// set up without an uncached reader. Falling back to the cached client would
// make every consumer Secret look missing and revoke every APIKey.
var errNilAPIReader = errors.New("APIReader must be set: the manager cache does not hold consumer Secrets")

// apiKeySecretRefIndexer extracts apiKeySecretRefIndex from an APIKey.
func apiKeySecretRefIndexer(obj client.Object) []string {
	apiKey, ok := obj.(*devportalv1alpha1.APIKey)
	if !ok || apiKey.Spec.SecretRef.Name == "" {
		return nil
	}
	return []string{apiKey.Spec.SecretRef.Name}
}

// CacheOptions returns the cache configuration for the controller manager.
//
// Secrets are the only core kind the controller reads, and a cluster holds
// many of them (service account tokens, TLS certificates, Helm releases...).
// Caching all of them made the controller's memory, and its startup peak in
// particular, grow with the size of the cluster. The manager cache therefore
// only holds the enforcement Secrets the controller creates. Consumer Secrets
// referenced by APIKeys are read directly from the API server (see
// APIKeyStatusReconciler and APIKeySecretReconciler), and changes to them are
// observed through NewSecretMetadataCache.
//
// Reading a Secret without the enforcement label through the cached client
// returns NotFound, so use an uncached reader for any other Secret.
func CacheOptions() cache.Options {
	return cache.Options{
		DefaultTransform: cache.TransformStripManagedFields(),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}: {
				Label: labels.SelectorFromSet(labels.Set{enforcementSecretLabel: "true"}),
			},
		},
	}
}

// NewSecretMetadataCache returns a cache that watches the metadata of every
// Secret in the cluster but stores only each Secret's identity (namespace,
// name, UID and resource version). It is used to re-evaluate APIKeys when the
// consumer Secret they reference is created, changed or deleted, without
// keeping Secret data or metadata in memory.
//
// The initial list is requested in pages of secretListPageSize, and each page
// is stripped to identities before the next one is requested, so the startup
// peak is bounded by a page rather than by the number of Secrets in the
// cluster (see pagedIdentityListerWatcher).
//
// It must be a separate cache: the manager cache selects caches by kind, so a
// metadata-only Secret watch on it would get the enforcement label filter
// from CacheOptions too.
func NewSecretMetadataCache(cfg *rest.Config, scheme *runtime.Scheme, mapper meta.RESTMapper) (cache.Cache, error) {
	return cache.New(cfg, cache.Options{
		Scheme:           scheme,
		Mapper:           mapper,
		DefaultTransform: stripToIdentity,
		NewInformer: func(lw toolscache.ListerWatcher, obj runtime.Object, resync time.Duration, indexers toolscache.Indexers) toolscache.SharedIndexInformer {
			return toolscache.NewSharedIndexInformer(newPagedIdentityListerWatcher(lw, secretListPageSize), obj, resync, indexers)
		},
	})
}

// pagedIdentityListerWatcher lists metadata-only objects page by page and
// strips every page to object identities before requesting the next one.
//
// The reflector already uses a pager, but it lists with resourceVersion "0",
// which the API server serves from its watch cache in a single response,
// ignoring the page size. Even when pages are honoured, the pager keeps every
// page in full until the whole list has been fetched, and the cache transform
// only runs afterwards. Both make the startup peak grow with the cluster.
//
// Lists are therefore requested with an empty resourceVersion (a consistent
// read, which honours the page size), and each page is reduced to identities
// as it arrives. Watches are passed through unchanged.
type pagedIdentityListerWatcher struct {
	lw       toolscache.ListerWatcherWithContext
	pageSize int64
}

func newPagedIdentityListerWatcher(lw toolscache.ListerWatcher, pageSize int64) *pagedIdentityListerWatcher {
	return &pagedIdentityListerWatcher{lw: toolscache.ToListerWatcherWithContext(lw), pageSize: pageSize}
}

func (p *pagedIdentityListerWatcher) List(options metav1.ListOptions) (runtime.Object, error) {
	return p.ListWithContext(context.Background(), options)
}

func (p *pagedIdentityListerWatcher) Watch(options metav1.ListOptions) (watch.Interface, error) {
	return p.WatchWithContext(context.Background(), options)
}

func (p *pagedIdentityListerWatcher) WatchWithContext(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
	return p.lw.WatchWithContext(ctx, options)
}

func (p *pagedIdentityListerWatcher) ListWithContext(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
	options.ResourceVersion = ""
	options.ResourceVersionMatch = ""
	options.Limit = p.pageSize
	options.Continue = ""

	result := &metav1.PartialObjectMetadataList{}
	for {
		obj, err := p.lw.ListWithContext(ctx, options)
		if err != nil {
			return nil, err
		}
		page, ok := obj.(*metav1.PartialObjectMetadataList)
		if !ok {
			return nil, fmt.Errorf("expected a metadata-only list, got %T", obj)
		}
		if result.ResourceVersion == "" {
			// Every page of a paginated list is served from the same snapshot.
			result.ResourceVersion = page.ResourceVersion
		}
		for i := range page.Items {
			item, err := stripToIdentity(&page.Items[i])
			if err != nil {
				return nil, err
			}
			result.Items = append(result.Items, *item.(*metav1.PartialObjectMetadata))
		}
		if page.Continue == "" {
			return result, nil
		}
		options.Continue = page.Continue
	}
}

// secretMetadata returns an empty metadata-only Secret object, used to watch
// Secrets without their data.
func secretMetadata() *metav1.PartialObjectMetadata {
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	return obj
}

// stripToIdentity drops everything but an object's identity before it is
// stored in the cache. Objects of other types, such as tombstones, are
// returned unchanged.
func stripToIdentity(in any) (any, error) {
	obj, ok := in.(*metav1.PartialObjectMetadata)
	if !ok {
		return in, nil
	}
	return &metav1.PartialObjectMetadata{
		TypeMeta: obj.TypeMeta,
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       obj.Namespace,
			Name:            obj.Name,
			UID:             obj.UID,
			ResourceVersion: obj.ResourceVersion,
		},
	}, nil
}

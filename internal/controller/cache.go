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
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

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
// It must be a separate cache: the manager cache selects caches by kind, so a
// metadata-only Secret watch on it would get the enforcement label filter
// from CacheOptions too.
func NewSecretMetadataCache(cfg *rest.Config, scheme *runtime.Scheme, mapper meta.RESTMapper) (cache.Cache, error) {
	return cache.New(cfg, cache.Options{
		Scheme:           scheme,
		Mapper:           mapper,
		DefaultTransform: stripToIdentity,
	})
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

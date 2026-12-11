// Copyright (c) 2024 VEXXHOST, Inc.
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmfake "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned/fake"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/vexxhost/pod-tls-sidecar/pkg/podinfo"
)

func TestWriteCallsOnUpdateOnlyWhenFilesChange(t *testing.T) {
	dir := t.TempDir()
	updates := 0

	manager := &Manager{
		config: &Config{
			Paths: &WritePathConfig{
				CertificateAuthorityPaths: []string{filepath.Join(dir, "ca.crt")},
				CertificatePaths:          []string{filepath.Join(dir, "tls.crt")},
				CertificateKeyPaths:       []string{filepath.Join(dir, "tls.key")},
			},
			OnUpdate: func() {
				updates++
			},
		},
		logger: log.NewEntry(log.New()),
	}

	secret := &v1.Secret{
		Data: map[string][]byte{
			"ca.crt":  []byte("ca"),
			"tls.crt": []byte("cert"),
			"tls.key": []byte("key"),
		},
	}

	manager.write(secret)
	assert.Equal(t, 1, updates)

	manager.write(secret)
	assert.Equal(t, 1, updates)

	secret.Data["tls.crt"] = []byte("rotated-cert")
	manager.write(secret)
	assert.Equal(t, 2, updates)
}

func TestWriteFileReportsWhetherFileChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls.crt")

	manager := &Manager{
		logger: log.NewEntry(log.New()),
	}

	assert.True(t, manager.writeFile(path, []byte("cert")))
	assert.False(t, manager.writeFile(path, []byte("cert")))
	assert.True(t, manager.writeFile(path, []byte("rotated-cert")))

	data, err := os.ReadFile(path)
	assert.NoError(t, err)
	assert.Equal(t, []byte("rotated-cert"), data)
}

func TestPrepareCertificateSetsDefaults(t *testing.T) {
	pod := podinfo.PodInfo{
		UID:       types.UID("pod-uid-123"),
		Name:      "libvirt-abcde",
		Namespace: "openstack",
		IP:        "10.0.0.10",
	}

	t.Run("sets pod ownerReference and revisionHistoryLimit by default", func(t *testing.T) {
		cert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "libvirt-abcde-api",
				Namespace: "openstack",
			},
			Spec: cmv1.CertificateSpec{
				SecretName: "libvirt-abcde-api-secret",
			},
		}

		prepareCertificate(cert, pod)

		require.Len(t, cert.OwnerReferences, 1)
		assert.Equal(t, metav1.OwnerReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Name:       "libvirt-abcde",
			UID:        types.UID("pod-uid-123"),
		}, cert.OwnerReferences[0])
		require.NotNil(t, cert.Spec.RevisionHistoryLimit)
		assert.Equal(t, int32(1), *cert.Spec.RevisionHistoryLimit)
	})

	t.Run("preserves explicit ownerReferences and revisionHistoryLimit", func(t *testing.T) {
		existingOwner := metav1.OwnerReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Name:       "custom-owner",
			UID:        types.UID("custom-uid"),
		}
		customLimit := int32(3)
		cert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "libvirt-abcde-api",
				Namespace:       "openstack",
				OwnerReferences: []metav1.OwnerReference{existingOwner},
			},
			Spec: cmv1.CertificateSpec{
				RevisionHistoryLimit: &customLimit,
			},
		}

		prepareCertificate(cert, pod)

		assert.Equal(t, []metav1.OwnerReference{existingOwner}, cert.OwnerReferences)
		require.NotNil(t, cert.Spec.RevisionHistoryLimit)
		assert.Equal(t, int32(3), *cert.Spec.RevisionHistoryLimit)
	})

	t.Run("skips cross-namespace pod ownerReference", func(t *testing.T) {
		cert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cross-ns-cert",
				Namespace: "other-ns",
			},
		}

		prepareCertificate(cert, pod)

		assert.Empty(t, cert.OwnerReferences)
		require.NotNil(t, cert.Spec.RevisionHistoryLimit)
		assert.Equal(t, int32(1), *cert.Spec.RevisionHistoryLimit)
	})
}

func TestCreateSetsOwnerReferencesOnCertificateAndSecret(t *testing.T) {
	pod := podinfo.PodInfo{
		UID:       types.UID("pod-uid-456"),
		Name:      "node-exporter-xyz",
		Namespace: "monitoring",
		IP:        "10.0.0.20",
	}

	cert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "node-exporter-xyz-tls",
			Namespace: "monitoring",
		},
		Spec: cmv1.CertificateSpec{
			SecretName: "node-exporter-xyz-secret",
		},
	}
	prepareCertificate(cert, pod)

	cmClient := cmfake.NewSimpleClientset()
	cmClient.PrependReactor("create", "certificates", func(action k8stesting.Action) (bool, runtime.Object, error) {
		created := action.(k8stesting.CreateAction).GetObject().(*cmv1.Certificate).DeepCopy()
		created.Status.Conditions = []cmv1.CertificateCondition{
			{
				Type:   cmv1.CertificateConditionReady,
				Status: cmmeta.ConditionTrue,
			},
		}
		err := cmClient.Tracker().Add(created)
		return true, created, err
	})

	k8sClient := k8sfake.NewSimpleClientset(&v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "node-exporter-xyz-secret",
			Namespace: "monitoring",
		},
	})

	manager := &Manager{
		certificate:       cert,
		certificateClient: cmClient.CertmanagerV1().Certificates("monitoring"),
		secretClient:      k8sClient.CoreV1().Secrets("monitoring"),
		logger:            log.NewEntry(log.New()),
	}

	err := manager.Create(context.Background())
	require.NoError(t, err)

	storedCert, err := cmClient.CertmanagerV1().Certificates("monitoring").Get(context.Background(), "node-exporter-xyz-tls", metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, storedCert.OwnerReferences, 1)
	assert.Equal(t, pod.UID, storedCert.OwnerReferences[0].UID)
	require.NotNil(t, storedCert.Spec.RevisionHistoryLimit)
	assert.Equal(t, int32(1), *storedCert.Spec.RevisionHistoryLimit)

	storedSecret, err := k8sClient.CoreV1().Secrets("monitoring").Get(context.Background(), "node-exporter-xyz-secret", metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, storedSecret.OwnerReferences, 1)
	assert.Equal(t, pod.UID, storedSecret.OwnerReferences[0].UID)
}

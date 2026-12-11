// Copyright (c) 2024 VEXXHOST, Inc.
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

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

		assert.Equal(t, "other-ns", cert.Namespace)
		assert.Empty(t, cert.OwnerReferences)
		require.NotNil(t, cert.Spec.RevisionHistoryLimit)
		assert.Equal(t, int32(1), *cert.Spec.RevisionHistoryLimit)
	})

	t.Run("defaults empty certificate namespace to pod namespace", func(t *testing.T) {
		cert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "no-ns-cert",
			},
		}

		prepareCertificate(cert, pod)

		assert.Equal(t, "openstack", cert.Namespace)
		require.Len(t, cert.OwnerReferences, 1)
		assert.Equal(t, pod.UID, cert.OwnerReferences[0].UID)
	})

	t.Run("skips pod ownerReference when pod identity is incomplete", func(t *testing.T) {
		cert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "incomplete-pod-cert",
				Namespace: "openstack",
			},
		}

		prepareCertificate(cert, podinfo.PodInfo{Namespace: "openstack"})

		assert.Empty(t, cert.OwnerReferences)
		require.NotNil(t, cert.Spec.RevisionHistoryLimit)
		assert.Equal(t, int32(1), *cert.Spec.RevisionHistoryLimit)
	})
}

func TestSecretNameFallback(t *testing.T) {
	mWithSecret := &Manager{
		certificate: &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{Name: "cert-name"},
			Spec:       cmv1.CertificateSpec{SecretName: "custom-secret"},
		},
	}
	assert.Equal(t, "custom-secret", mWithSecret.secretName())

	mFallback := &Manager{
		certificate: &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{Name: "cert-name"},
		},
	}
	assert.Equal(t, "cert-name", mFallback.secretName())
}

func readyCertReactor(cmClient *cmfake.Clientset) {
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
	readyCertReactor(cmClient)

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
		pollInterval:      5 * time.Millisecond,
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

func TestCreateMergesExistingSecretOwnerReferences(t *testing.T) {
	pod := podinfo.PodInfo{
		UID:       types.UID("pod-uid-789"),
		Name:      "prometheus-0",
		Namespace: "monitoring",
		IP:        "10.0.0.30",
	}

	cert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "prometheus-0-tls",
			Namespace: "monitoring",
		},
		Spec: cmv1.CertificateSpec{
			SecretName: "prometheus-0-tls",
		},
	}
	prepareCertificate(cert, pod)

	cmClient := cmfake.NewSimpleClientset()
	readyCertReactor(cmClient)

	isController := true
	certManagerOwner := metav1.OwnerReference{
		APIVersion: "cert-manager.io/v1",
		Kind:       "Certificate",
		Name:       "prometheus-0-tls",
		UID:        types.UID("cert-uid-111"),
		Controller: &isController,
	}
	k8sClient := k8sfake.NewSimpleClientset(&v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "prometheus-0-tls",
			Namespace:       "monitoring",
			OwnerReferences: []metav1.OwnerReference{certManagerOwner},
		},
	})

	manager := &Manager{
		certificate:       cert,
		certificateClient: cmClient.CertmanagerV1().Certificates("monitoring"),
		secretClient:      k8sClient.CoreV1().Secrets("monitoring"),
		pollInterval:      5 * time.Millisecond,
		logger:            log.NewEntry(log.New()),
	}

	err := manager.Create(context.Background())
	require.NoError(t, err)

	storedSecret, err := k8sClient.CoreV1().Secrets("monitoring").Get(context.Background(), "prometheus-0-tls", metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, storedSecret.OwnerReferences, 2)
	assert.Contains(t, storedSecret.OwnerReferences, certManagerOwner)
	assert.Contains(t, storedSecret.OwnerReferences, metav1.OwnerReference{
		APIVersion: "v1",
		Kind:       "Pod",
		Name:       pod.Name,
		UID:        pod.UID,
	})
}

func TestCreateSkipsSecretPatchWhenOwnerReferencesEmpty(t *testing.T) {
	cert := &cmv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-ns-tls",
			Namespace: "other-ns",
		},
		Spec: cmv1.CertificateSpec{
			SecretName: "cross-ns-tls",
		},
	}
	prepareCertificate(cert, podinfo.PodInfo{
		UID:       types.UID("pod-uid-999"),
		Name:      "app-0",
		Namespace: "app-ns",
	})

	cmClient := cmfake.NewSimpleClientset()
	readyCertReactor(cmClient)

	k8sClient := k8sfake.NewSimpleClientset(&v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cross-ns-tls",
			Namespace: "other-ns",
		},
	})

	manager := &Manager{
		certificate:       cert,
		certificateClient: cmClient.CertmanagerV1().Certificates("other-ns"),
		secretClient:      k8sClient.CoreV1().Secrets("other-ns"),
		pollInterval:      5 * time.Millisecond,
		logger:            log.NewEntry(log.New()),
	}

	err := manager.Create(context.Background())
	require.NoError(t, err)

	for _, action := range k8sClient.Actions() {
		assert.NotEqual(t, "patch", action.GetVerb())
	}
}

func TestCreateHandlesAlreadyExists(t *testing.T) {
	t.Run("waits for GC when existing certificate is owned by a different pod", func(t *testing.T) {
		oldPodUID := types.UID("old-pod-uid")
		newPod := podinfo.PodInfo{
			UID:       types.UID("new-pod-uid"),
			Name:      "prometheus-0",
			Namespace: "monitoring",
			IP:        "10.0.0.41",
		}

		staleCert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "prometheus-0-tls",
				Namespace: "monitoring",
				OwnerReferences: []metav1.OwnerReference{
					{
						APIVersion: "v1",
						Kind:       "Pod",
						Name:       "prometheus-0",
						UID:        oldPodUID,
					},
				},
			},
			Spec: cmv1.CertificateSpec{
				IPAddresses: []string{"10.0.0.40"},
				SecretName:  "prometheus-0-tls",
			},
			Status: cmv1.CertificateStatus{
				Conditions: []cmv1.CertificateCondition{
					{Type: cmv1.CertificateConditionReady, Status: cmmeta.ConditionTrue},
				},
			},
		}

		newCert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "prometheus-0-tls",
				Namespace: "monitoring",
			},
			Spec: cmv1.CertificateSpec{
				IPAddresses: []string{"10.0.0.41"},
				SecretName:  "prometheus-0-tls",
			},
		}
		prepareCertificate(newCert, newPod)

		cmClient := cmfake.NewSimpleClientset(staleCert)
		readyCertReactor(cmClient)

		// Simulate GC deleting the stale certificate on the second Get check.
		getCalls := 0
		cmClient.PrependReactor("get", "certificates", func(action k8stesting.Action) (bool, runtime.Object, error) {
			getCalls++
			if getCalls == 2 {
				_ = cmClient.Tracker().Delete(cmv1.SchemeGroupVersion.WithResource("certificates"), "monitoring", "prometheus-0-tls")
			}
			return false, nil, nil
		})

		k8sClient := k8sfake.NewSimpleClientset(&v1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "prometheus-0-tls",
				Namespace: "monitoring",
			},
		})

		manager := &Manager{
			certificate:       newCert,
			certificateClient: cmClient.CertmanagerV1().Certificates("monitoring"),
			secretClient:      k8sClient.CoreV1().Secrets("monitoring"),
			pollInterval:      5 * time.Millisecond,
			logger:            log.NewEntry(log.New()),
		}

		err := manager.Create(context.Background())
		require.NoError(t, err)

		storedCert, err := cmClient.CertmanagerV1().Certificates("monitoring").Get(context.Background(), "prometheus-0-tls", metav1.GetOptions{})
		require.NoError(t, err)
		require.Len(t, storedCert.OwnerReferences, 1)
		assert.Equal(t, newPod.UID, storedCert.OwnerReferences[0].UID)
		assert.Equal(t, []string{"10.0.0.41"}, storedCert.Spec.IPAddresses)
	})

	t.Run("waits when existing certificate is terminating", func(t *testing.T) {
		now := metav1.Now()
		pod := podinfo.PodInfo{
			UID:       types.UID("pod-uid-term"),
			Name:      "prometheus-0",
			Namespace: "monitoring",
		}

		terminatingCert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:              "prometheus-0-tls",
				Namespace:         "monitoring",
				DeletionTimestamp: &now,
			},
			Spec: cmv1.CertificateSpec{SecretName: "prometheus-0-tls"},
		}

		newCert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "prometheus-0-tls",
				Namespace: "monitoring",
			},
			Spec: cmv1.CertificateSpec{SecretName: "prometheus-0-tls"},
		}
		prepareCertificate(newCert, pod)

		cmClient := cmfake.NewSimpleClientset(terminatingCert)
		readyCertReactor(cmClient)

		getCalls := 0
		cmClient.PrependReactor("get", "certificates", func(action k8stesting.Action) (bool, runtime.Object, error) {
			getCalls++
			if getCalls == 2 {
				_ = cmClient.Tracker().Delete(cmv1.SchemeGroupVersion.WithResource("certificates"), "monitoring", "prometheus-0-tls")
			}
			return false, nil, nil
		})

		k8sClient := k8sfake.NewSimpleClientset(&v1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "prometheus-0-tls", Namespace: "monitoring"},
		})

		manager := &Manager{
			certificate:       newCert,
			certificateClient: cmClient.CertmanagerV1().Certificates("monitoring"),
			secretClient:      k8sClient.CoreV1().Secrets("monitoring"),
			pollInterval:      5 * time.Millisecond,
			logger:            log.NewEntry(log.New()),
		}

		err := manager.Create(context.Background())
		require.NoError(t, err)

		storedCert, err := cmClient.CertmanagerV1().Certificates("monitoring").Get(context.Background(), "prometheus-0-tls", metav1.GetOptions{})
		require.NoError(t, err)
		assert.Nil(t, storedCert.DeletionTimestamp)
		require.Len(t, storedCert.OwnerReferences, 1)
		assert.Equal(t, pod.UID, storedCert.OwnerReferences[0].UID)
	})

	t.Run("adopts existing certificate owned by the same pod", func(t *testing.T) {
		pod := podinfo.PodInfo{
			UID:       types.UID("same-pod-uid"),
			Name:      "prometheus-0",
			Namespace: "monitoring",
		}

		existingCert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "prometheus-0-tls",
				Namespace: "monitoring",
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID},
				},
			},
			Spec: cmv1.CertificateSpec{SecretName: "prometheus-0-tls"},
			Status: cmv1.CertificateStatus{
				Conditions: []cmv1.CertificateCondition{
					{Type: cmv1.CertificateConditionReady, Status: cmmeta.ConditionTrue},
				},
			},
		}

		desiredCert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{Name: "prometheus-0-tls", Namespace: "monitoring"},
			Spec:       cmv1.CertificateSpec{SecretName: "prometheus-0-tls"},
		}
		prepareCertificate(desiredCert, pod)

		cmClient := cmfake.NewSimpleClientset(existingCert)
		k8sClient := k8sfake.NewSimpleClientset(&v1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "prometheus-0-tls", Namespace: "monitoring"},
		})

		manager := &Manager{
			certificate:       desiredCert,
			certificateClient: cmClient.CertmanagerV1().Certificates("monitoring"),
			secretClient:      k8sClient.CoreV1().Secrets("monitoring"),
			pollInterval:      5 * time.Millisecond,
			logger:            log.NewEntry(log.New()),
		}

		err := manager.Create(context.Background())
		require.NoError(t, err)

		storedSecret, err := k8sClient.CoreV1().Secrets("monitoring").Get(context.Background(), "prometheus-0-tls", metav1.GetOptions{})
		require.NoError(t, err)
		require.Len(t, storedSecret.OwnerReferences, 1)
		assert.Equal(t, pod.UID, storedSecret.OwnerReferences[0].UID)
	})
}

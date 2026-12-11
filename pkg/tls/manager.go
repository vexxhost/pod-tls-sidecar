// Copyright (c) 2024 VEXXHOST, Inc.
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmclient "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned/typed/certmanager/v1"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	kubernetes "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/vexxhost/pod-tls-sidecar/pkg/podinfo"
	"github.com/vexxhost/pod-tls-sidecar/pkg/template"
)

type WritePathConfig struct {
	CertificateAuthorityPaths []string
	CertificatePaths          []string
	CertificateKeyPaths       []string
}

type Manager struct {
	config            *Config
	certificate       *cmv1.Certificate
	certificateClient cmclient.CertificateInterface
	logger            *log.Entry
	pollInterval      time.Duration
	secretClient      kubernetes.SecretInterface
}

func NewManager(config *Config) (*Manager, error) {
	values, err := template.LoadValues()
	if err != nil {
		return nil, err
	}

	certificate, err := config.Template.Execute(values)
	if err != nil {
		return nil, err
	}

	prepareCertificate(certificate, values.PodInfo)

	clientset, err := kubernetes.NewForConfig(config.RestConfig)
	if err != nil {
		return nil, err
	}

	cmClient, err := cmclient.NewForConfig(config.RestConfig)
	if err != nil {
		return nil, err
	}

	mgr := &Manager{
		config:            config,
		certificate:       certificate,
		certificateClient: cmClient.Certificates(certificate.Namespace),
		logger: log.WithFields(log.Fields{
			"certificateName": certificate.Name,
			"podName":         values.PodInfo.Name,
			"podNamespace":    values.PodInfo.Namespace,
			"podUID":          values.PodInfo.UID,
			"podIP":           values.PodInfo.IP,
			"hostname":        values.Hostname,
			"fqdn":            values.FQDN,
		}),
		secretClient: clientset.Secrets(certificate.Namespace),
	}

	return mgr, nil
}

func prepareCertificate(certificate *cmv1.Certificate, podInfo podinfo.PodInfo) {
	if certificate.Namespace == "" && podInfo.Namespace != "" {
		certificate.Namespace = podInfo.Namespace
	}

	if len(certificate.OwnerReferences) == 0 &&
		certificate.Namespace == podInfo.Namespace &&
		podInfo.Name != "" &&
		podInfo.UID != "" {
		certificate.OwnerReferences = []metav1.OwnerReference{
			{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       podInfo.Name,
				UID:        podInfo.UID,
			},
		}
	}

	if certificate.Spec.RevisionHistoryLimit == nil {
		limit := int32(1)
		certificate.Spec.RevisionHistoryLimit = &limit
	}
}

func (m *Manager) secretName() string {
	if m.certificate.Spec.SecretName != "" {
		return m.certificate.Spec.SecretName
	}

	return m.certificate.Name
}

func (m *Manager) getPollInterval() time.Duration {
	if m.pollInterval > 0 {
		return m.pollInterval
	}

	return 5 * time.Second
}

func podOwnerUID(ownerRefs []metav1.OwnerReference) (types.UID, bool) {
	for _, ref := range ownerRefs {
		if ref.APIVersion == "v1" && ref.Kind == "Pod" && ref.UID != "" {
			return ref.UID, true
		}
	}

	return "", false
}

func isOwnedByDifferentPod(existing, desired *cmv1.Certificate) (types.UID, bool) {
	desiredUID, hasDesiredPod := podOwnerUID(desired.OwnerReferences)
	if !hasDesiredPod {
		return "", false
	}

	var otherUID types.UID
	for _, ref := range existing.OwnerReferences {
		if ref.APIVersion == "v1" && ref.Kind == "Pod" && ref.UID != "" {
			if ref.UID == desiredUID {
				return "", false
			}
			otherUID = ref.UID
		}
	}

	return otherUID, otherUID != ""
}

func (m *Manager) ensureCertificate(ctx context.Context) error {
	return wait.PollUntilContextTimeout(ctx, m.getPollInterval(), 300*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := m.certificateClient.Create(ctx, m.certificate, metav1.CreateOptions{})
		if err == nil {
			m.logger.Info("certificate created")
			return true, nil
		}
		if !errors.IsAlreadyExists(err) {
			return false, err
		}

		existing, err := m.certificateClient.Get(ctx, m.certificate.Name, metav1.GetOptions{})
		if err != nil {
			if errors.IsNotFound(err) {
				return false, nil
			}
			return false, err
		}

		if existing.DeletionTimestamp != nil {
			m.logger.Info("existing certificate is terminating, waiting for deletion")
			return false, nil
		}

		if otherUID, different := isOwnedByDifferentPod(existing, m.certificate); different {
			m.logger.WithField("existingPodUID", otherUID).Info("existing certificate is owned by a different pod, waiting for garbage collection")
			return false, nil
		}

		if len(existing.OwnerReferences) == 0 && len(m.certificate.OwnerReferences) > 0 {
			m.logger.Warn("existing certificate has no ownerReferences; adopting existing certificate")
		} else {
			m.logger.Info("certificate already exists")
		}

		return true, nil
	})
}

func (m *Manager) Create(ctx context.Context) error {
	if err := m.ensureCertificate(ctx); err != nil {
		return err
	}

	// Wait for certificate to become ready
	err := wait.PollUntilContextTimeout(ctx, m.getPollInterval(), 300*time.Second, true, func(ctx context.Context) (bool, error) {
		certificate, err := m.certificateClient.Get(ctx, m.certificate.Name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}

		for _, condition := range certificate.Status.Conditions {
			if condition.Type == cmv1.CertificateConditionReady {
				if condition.Status == cmmeta.ConditionTrue {
					return true, nil
				}

				m.logger.WithFields(log.Fields{
					"reason":  condition.Reason,
					"message": condition.Message,
				}).Info("certificate not ready")
			}
		}

		return false, nil
	})
	if err != nil {
		return err
	}

	m.logger.Info("certificate ready")

	if len(m.certificate.OwnerReferences) == 0 {
		return nil
	}

	// Strategic merge patch merges ownerReferences by UID so any existing
	// ownerReferences (e.g. from cert-manager --enable-certificate-owner-ref)
	// are preserved.
	patch := map[string]interface{}{
		"metadata": map[string]interface{}{
			"ownerReferences": m.certificate.OwnerReferences,
		},
	}
	patchBytes, err := json.Marshal(patch)
	if err != nil {
		return err
	}

	m.logger.Info("patching secret")

	// Patch secret with ownerReference
	_, err = m.secretClient.Patch(ctx, m.secretName(), types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{})
	return err
}

func (m *Manager) Watch(ctx context.Context) {
	for {
		m.watch(ctx)
		m.logger.Info("watch closed or disconnected, retrying in 5 seconds")

		time.Sleep(5 * time.Second)
	}
}

func (m *Manager) watch(ctx context.Context) {
	fieldSelector := fields.OneTermEqualSelector("metadata.name", m.secretName()).String()

	listWatcher := &cache.ListWatch{
		ListFunc: func(options metav1.ListOptions) (runtime.Object, error) {
			options.FieldSelector = fieldSelector
			return m.secretClient.List(ctx, options)
		},
		WatchFunc: func(options metav1.ListOptions) (watch.Interface, error) {
			options.FieldSelector = fieldSelector
			return m.secretClient.Watch(ctx, options)
		},
	}

	_, controller := cache.NewInformer(
		listWatcher,
		&v1.Secret{},
		time.Minute,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				secret := obj.(*v1.Secret)
				m.write(secret)
			},
			UpdateFunc: func(oldObj, newObj interface{}) {
				secret := newObj.(*v1.Secret)
				m.write(secret)
			},
			DeleteFunc: func(obj interface{}) {
				m.logger.Fatal("secret deleted")
			},
		},
	)

	stop := make(chan struct{})
	defer close(stop)
	controller.Run(stop)
}

func (m *Manager) write(secret *v1.Secret) {
	changed := false

	for _, path := range m.config.Paths.CertificateAuthorityPaths {
		changed = m.writeFile(path, secret.Data["ca.crt"]) || changed
	}

	for _, path := range m.config.Paths.CertificatePaths {
		changed = m.writeFile(path, secret.Data["tls.crt"]) || changed
	}

	for _, path := range m.config.Paths.CertificateKeyPaths {
		changed = m.writeFile(path, secret.Data["tls.key"]) || changed
	}

	if changed {
		m.config.OnUpdate()
	}
}

func (m *Manager) writeFile(path string, data []byte) bool {
	log := m.logger.WithFields(log.Fields{
		"path": path,
	})

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Fatal(err)
	}

	existingData, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			log.Info("file does not exist, creating file")

			err = os.WriteFile(path, data, 0644)
			if err != nil {
				log.Fatal(err)
			}

			return true
		}

		m.logger.Fatal(err)
	}

	if bytes.Equal(existingData, data) {
		return false
	}

	log.Info("file contents changed, updating file")

	err = os.WriteFile(path, data, 0644)
	if err != nil {
		log.Fatal(err)
	}

	return true
}

package controller

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/butlergroup/caddy-ingress/internal/k8s"
	apiv1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
)

var certFolder = ""

// GetCertFolder returns the staging path for storing certificates as files.
func GetCertFolder() string {
	if certFolder == "" {
		// Use the systemd cache directory if possible.
		runtimeDir := os.Getenv("RUNTIME_DIRECTORY")
		if runtimeDir != "" {
			certFolder = filepath.Join(runtimeDir, "certs")
		} else {
			certFolder = filepath.FromSlash("/etc/caddy/certs")
		}
	}
	return certFolder
}

// SecretAddedAction provides an implementation of the action interface.
type SecretAddedAction struct {
	resource *apiv1.Secret
}

// SecretUpdatedAction provides an implementation of the action interface.
type SecretUpdatedAction struct {
	resource    *apiv1.Secret
	oldResource *apiv1.Secret
}

// SecretDeletedAction provides an implementation of the action interface.
type SecretDeletedAction struct {
	resource *apiv1.Secret
}

// onSecretAdded runs when a TLS secret resource is added to the cluster.
func (c *CaddyController) onSecretAdded(obj *apiv1.Secret) {
	c.syncQueue.Add(SecretAddedAction{resource: obj})
}

// onSecretUpdated is run when a TLS secret resource is updated in the cluster.
func (c *CaddyController) onSecretUpdated(old *apiv1.Secret, new *apiv1.Secret) {
	c.syncQueue.Add(SecretUpdatedAction{resource: new, oldResource: old})
}

// onSecretDeleted is run when a TLS secret resource is deleted from the cluster.
func (c *CaddyController) onSecretDeleted(obj *apiv1.Secret) {
	c.syncQueue.Add(SecretDeletedAction{resource: obj})
}

// writeFile writes a secret to a .pem file on disk.
func writeFile(s *apiv1.Secret) error {
	content := make([]byte, 0, len(s.Data[apiv1.TLSCertKey])+len(s.Data[apiv1.TLSPrivateKeyKey]))
	content = append(content, s.Data[apiv1.TLSCertKey]...)
	content = append(content, s.Data[apiv1.TLSPrivateKeyKey]...)

	err := os.WriteFile(filepath.Join(GetCertFolder(), s.Namespace+"_"+s.Name+".pem"), content, 0600)
	if err != nil {
		return err
	}

	return nil
}

func (r SecretAddedAction) handle(c *CaddyController) error {
	if !k8s.IsManagedTLSSecret(r.resource, c.resourceStore.Ingresses) {
		return nil
	}
	c.logger.Infof("TLS secret created (%s/%s)", r.resource.Namespace, r.resource.Name)
	return writeFile(r.resource)
}

func (r SecretUpdatedAction) handle(c *CaddyController) error {
	if !k8s.IsManagedTLSSecret(r.resource, c.resourceStore.Ingresses) {
		return nil
	}
	c.logger.Infof("TLS secret updated (%s/%s)", r.resource.Namespace, r.resource.Name)
	return writeFile(r.resource)
}

func (r SecretDeletedAction) handle(c *CaddyController) error {
	if !k8s.IsManagedTLSSecret(r.resource, c.resourceStore.Ingresses) {
		return nil
	}
	c.logger.Infof("TLS secret deleted (%s/%s)", r.resource.Namespace, r.resource.Name)
	return os.Remove(filepath.Join(GetCertFolder(), r.resource.Namespace+"_"+r.resource.Name+".pem"))
}

// watchTLSSecrets Start listening to TLS secrets if at least one ingress needs it.
// It will sync the CertFolder with TLS secrets
func (c *CaddyController) watchTLSSecrets() error {
	if c.informers.TLSSecret == nil {
		if err := os.MkdirAll(GetCertFolder(), 0755); err != nil && !os.IsExist(err) {
			return err
		}

		// Init informers
		params := k8s.TLSSecretParams{
			InformerFactory: c.factories.WatchedNamespace,
		}
		c.informers.TLSSecret = k8s.WatchTLSSecrets(params, k8s.TLSSecretHandlers{
			AddFunc:    c.onSecretAdded,
			UpdateFunc: c.onSecretUpdated,
			DeleteFunc: c.onSecretDeleted,
			OtherFunc:  c.onAuthSecretChanged,
		})

		// Run it
		go c.informers.TLSSecret.Run(c.stopChan)

	}

	if c.informers.TLSSecret != nil {
		if !cache.WaitForCacheSync(c.stopChan, c.informers.TLSSecret.HasSynced) {
			return fmt.Errorf("TLS secret cache did not sync")
		}
		c.resourceStore.AuthSecret = func(namespace, name string) (*apiv1.Secret, error) {
			return c.factories.WatchedNamespace.Core().V1().Secrets().Lister().Secrets(namespace).Get(name)
		}
		return c.reconcileTLSFiles()
	}

	return nil
}

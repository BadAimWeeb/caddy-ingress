package controller

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/butlergroup/caddy-ingress/internal/k8s"
)

func (c *CaddyController) reconcileTLSFiles() error {
	params := k8s.TLSSecretParams{InformerFactory: c.factories.WatchedNamespace}
	secrets, err := k8s.ListTLSSecrets(params, c.resourceStore.Ingresses)
	if err != nil {
		return err
	}
	wanted := make(map[string]bool, len(secrets))
	for _, secret := range secrets {
		if secret.Type != "kubernetes.io/tls" {
			continue
		}
		name := secret.Namespace + "_" + secret.Name + ".pem"
		if wanted[name] {
			continue
		}
		wanted[name] = true
		if err := writeFile(secret); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(GetCertFolder())
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".pem") && !wanted[entry.Name()] {
			if err := os.Remove(filepath.Join(GetCertFolder(), entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

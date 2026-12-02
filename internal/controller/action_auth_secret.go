package controller

import (
	corev1 "k8s.io/api/core/v1"
)

// authSecretChangedAction regenerates routes after credentials change.
type authSecretChangedAction struct{}

func (authSecretChangedAction) handle(*CaddyController) error { return nil }

func (c *CaddyController) onAuthSecretChanged(secret *corev1.Secret) {
	// The queue worker owns the ingress store. Enqueue every non-TLS event
	// rather than reading the store concurrently from informer callbacks.
	c.syncQueue.Add(authSecretChangedAction{})
}

package controller

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/butlergroup/caddy-ingress/pkg/store"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/util/workqueue"
)

func TestWatchTLSSecretsDiscoversExistingSecretForNewIngress(t *testing.T) {
	original := certFolder
	certFolder = t.TempDir()
	defer func() { certFolder = original }()
	stop := make(chan struct{})
	defer close(stop)
	first := testCertificate(t, 1)
	second := testCertificate(t, 2)
	second.Name = "second"
	client := fake.NewSimpleClientset(first, second)
	factory := informers.NewSharedInformerFactory(client, time.Hour)
	s := &store.Store{Ingresses: []*networkingv1.Ingress{{ObjectMeta: metav1.ObjectMeta{Namespace: "test"}, Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{{SecretName: first.Name}}}}}}
	c := &CaddyController{resourceStore: s, informers: &Informer{}, factories: &InformerFactory{WatchedNamespace: factory}, stopChan: stop}
	// Secret informer callbacks enqueue managed events.
	c.syncQueue = workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[Action]())
	defer c.syncQueue.ShutDown()
	if err := c.watchTLSSecrets(); err != nil {
		t.Fatal(err)
	}
	s.Ingresses = append(s.Ingresses, &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "test"}, Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{{SecretName: second.Name}}}})
	if err := c.watchTLSSecrets(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(certFolder, "test_second.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || second.Type != corev1.SecretTypeTLS {
		t.Fatal("newly referenced TLS secret was not staged")
	}
}

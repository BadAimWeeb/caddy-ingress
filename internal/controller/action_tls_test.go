package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/butlergroup/caddy-ingress/pkg/store"
	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"
)

type testConverter struct{ config any }

func (c testConverter) ConvertToCaddyConfig(*store.Store) (any, error) { return c.config, nil }

func testCertificate(t *testing.T, serial int64) *corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "pilot.example"}, DNSNames: []string{"pilot.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "cert", Namespace: "test"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})}}
}

func TestSecretEventsReloadTLS(t *testing.T) {
	oldFolder := certFolder
	certFolder = t.TempDir()
	defer func() { certFolder = oldFolder; _ = caddy.Stop() }()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	config := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{"tls": map[string]any{"certificates": map[string]any{"load_folders": []string{certFolder}}}, "http": map[string]any{"servers": map[string]any{"test": map[string]any{"listen": []string{address}, "automatic_https": map[string]any{"disable": true}, "tls_connection_policies": []any{map[string]any{}}, "routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "static_response", "status_code": 200}}}}}}}}}
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[Action]())
	defer queue.ShutDown()
	c := &CaddyController{logger: zap.NewNop().Sugar(), converter: testConverter{config}, syncQueue: queue, resourceStore: &store.Store{Ingresses: []*networkingv1.Ingress{{ObjectMeta: metav1.ObjectMeta{Namespace: "test"}, Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{{SecretName: "cert"}}}}}}}
	if err := c.reloadCaddy(false); err != nil {
		t.Fatal(err)
	}
	for _, serial := range []int64{1, 2} {
		secret := testCertificate(t, serial)
		if serial == 1 {
			queue.Add(SecretAddedAction{resource: secret})
		} else {
			queue.Add(SecretUpdatedAction{resource: secret})
		}
		c.processNextItem()
		conn, err := tls.Dial("tcp", address, &tls.Config{ServerName: "pilot.example", InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("handshake after secret serial %d: %v", serial, err)
		}
		got := conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
		conn.Close()
		if got != serial {
			t.Fatalf("served serial %d, want %d", got, serial)
		}
	}
}

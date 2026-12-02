package ingress

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/butlergroup/caddy-ingress/pkg/store"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func securityFromIngress(t *testing.T, annotations map[string]string, lookup func(string, string) (*corev1.Secret, error)) SecurityHandler {
	t.Helper()
	route, err := (SecurityPlugin{}).IngressHandler(converter.IngressMiddlewareInput{
		Ingress: &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Annotations: annotations}},
		Store:   &store.Store{AuthSecret: lookup}, Route: &caddyhttp.Route{},
	})
	if err != nil || len(route.HandlersRaw) != 1 {
		t.Fatalf("security route: %v", err)
	}
	var h SecurityHandler
	if err := json.Unmarshal(route.HandlersRaw[0], &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAuthSecretsFailClosed(t *testing.T) {
	p := annotationPrefix + "/"
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		lookup      func(string, string) (*corev1.Secret, error)
	}{
		{"missing secret", map[string]string{p + "auth-secret": "users"}, func(string, string) (*corev1.Secret, error) { return nil, errors.New("missing") }},
		{"invalid reference", map[string]string{p + "auth-secret": "other/users"}, nil},
		{"invalid type", map[string]string{p + "auth-type": "digest"}, nil},
		{"malformed users", map[string]string{p + "auth-secret": "users"}, func(string, string) (*corev1.Secret, error) {
			return &corev1.Secret{Data: map[string][]byte{"users": []byte("user:plaintext")}}, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := securityFromIngress(t, tc.annotations, tc.lookup)
			w := httptest.NewRecorder()
			if err := h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil), caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { t.Fatal("denied request reached backend"); return nil })); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusForbidden {
				t.Fatalf("got %d", w.Code)
			}
		})
	}
}

func TestAuthSecretUsersAndStripping(t *testing.T) {
	hashBytes, err := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	hash := string(hashBytes)
	h := securityFromIngress(t, map[string]string{annotationPrefix + "/auth-secret": "users"}, func(namespace, name string) (*corev1.Secret, error) {
		if namespace != "app" || name != "users" {
			t.Fatalf("lookup %s/%s", namespace, name)
		}
		return &corev1.Secret{Data: map[string][]byte{"users": []byte("alice:" + hash)}}, nil
	})
	for _, tc := range []struct {
		password string
		valid    bool
	}{{"password", true}, {"incorrect", false}} {
		r := httptest.NewRequest("GET", "/", nil)
		r.SetBasicAuth("alice", tc.password)
		w := httptest.NewRecorder()
		called := false
		err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
			called = true
			if r.Header.Get("Authorization") != "" {
				t.Error("credentials leaked to backend")
			}
			return nil
		}))
		if err != nil || called != tc.valid {
			t.Fatalf("password valid=%v: called=%v, err=%v, status=%d", tc.valid, called, err, w.Code)
		}
	}
}

func TestCORSWildcardHeadersWithCredentials(t *testing.T) {
	p := annotationPrefix + "/"
	h := securityFromIngress(t, map[string]string{p + "cors-allow-origin": "https://app.example", p + "cors-allow-methods": "POST", p + "cors-allow-headers": "*", p + "cors-allow-credentials": "true"}, nil)
	r := httptest.NewRequest("OPTIONS", "/", nil)
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "authorization, x-custom")
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { t.Fatal("preflight reached backend"); return nil })); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Headers") != "authorization, x-custom" {
		t.Fatalf("status %d, headers %v", w.Code, w.Header())
	}
}

func TestAPR1SecretAuthentication(t *testing.T) {
	h := securityFromIngress(t, map[string]string{annotationPrefix + "/auth-secret": "users"}, func(string, string) (*corev1.Secret, error) {
		return &corev1.Secret{Data: map[string][]byte{"users": []byte("alice:$apr1$hfT7jp2q$two3QJlp/Qr/L8kifGFHF1\n")}}, nil
	})
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth("alice", "password")
	w := httptest.NewRecorder()
	called := false
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) error {
		called = true
		if r.Header.Get("Authorization") != "" {
			t.Error("authorization leaked")
		}
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatalf("valid APR1 credentials rejected: %d", w.Code)
	}
}

func TestCORSPreflight(t *testing.T) {
	p := annotationPrefix + "/"
	h := securityFromIngress(t, map[string]string{p + "cors-allow-origin": "https://app.example", p + "cors-allow-methods": "GET, POST", p + "cors-allow-headers": "Content-Type, Authorization", p + "cors-allow-credentials": "true", p + "cors-max-age": "600"}, nil)
	for _, tc := range []struct {
		origin, method, header string
		status                 int
	}{
		{"https://app.example", "POST", "content-type", http.StatusNoContent},
		{"https://evil.example", "POST", "content-type", http.StatusForbidden},
		{"https://app.example", "DELETE", "content-type", http.StatusForbidden},
		{"https://app.example", "POST", "X-Unknown", http.StatusForbidden},
	} {
		r := httptest.NewRequest("OPTIONS", "/", nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Access-Control-Request-Method", tc.method)
		r.Header.Set("Access-Control-Request-Headers", tc.header)
		w := httptest.NewRecorder()
		err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { t.Fatal("preflight reached backend"); return nil }))
		if err != nil || w.Code != tc.status {
			t.Fatalf("%+v: status %d, error %v", tc, w.Code, err)
		}
		if tc.status == http.StatusNoContent && (w.Header().Get("Access-Control-Allow-Origin") != tc.origin || w.Header().Get("Access-Control-Allow-Credentials") != "true" || w.Header().Get("Access-Control-Max-Age") != "600") {
			t.Fatalf("bad CORS headers: %v", w.Header())
		}
	}
}

func TestCORSInvalidConfigurationDenied(t *testing.T) {
	p := annotationPrefix + "/"
	h := securityFromIngress(t, map[string]string{p + "cors-allow-origin": "*", p + "cors-allow-methods": "GET", p + "cors-allow-headers": "Content-Type", p + "cors-allow-credentials": "true"}, nil)
	if !h.Deny {
		t.Fatal("credentialed wildcard accepted")
	}
}

func TestHTPasswdApacheMD5(t *testing.T) {
	const hash = "$apr1$hfT7jp2q$two3QJlp/Qr/L8kifGFHF1"
	if !checkPassword(hash, "password") || checkPassword(hash, "wrong") {
		t.Fatal("incorrect apr1 verification")
	}
}

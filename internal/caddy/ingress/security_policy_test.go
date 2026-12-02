package ingress

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/requestbody"
	v1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func policyInput(a map[string]string) converter.IngressMiddlewareInput {
	return converter.IngressMiddlewareInput{Ingress: &v1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: a}}, Route: &caddyhttp.Route{}}
}

func TestPolicyHandlers(t *testing.T) {
	input := policyInput(map[string]string{
		annotationPrefix + "/security-headers":       `{"X-Frame-Options":"DENY","Server":""}`,
		annotationPrefix + "/request-body-max-bytes": "4",
		annotationPrefix + "/compression":            "true",
	})
	route, err := (PolicyPlugin{}).IngressHandler(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(route.HandlersRaw) != 3 {
		t.Fatalf("got %d handlers", len(route.HandlersRaw))
	}
	var h headers.Handler
	if err := json.Unmarshal(route.HandlersRaw[0], &h); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
	err = h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Server", "upstream")
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if err != nil || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("header=%q err=%v", w.Header().Get("X-Frame-Options"), err)
	}
	if got := w.Header().Get("Server"); got != "" {
		t.Fatalf("upstream Server leaked: %q", got)
	}
	var body requestbody.RequestBody
	if err := json.Unmarshal(route.HandlersRaw[1], &body); err != nil {
		t.Fatal(err)
	}
	called := false
	err = body.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader("12345")), caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { called = true; return nil }))
	if e, ok := err.(caddyhttp.HandlerError); !ok || e.StatusCode != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("expected 413 before proxy, got %v, called=%v", err, called)
	}
	stream := httptest.NewRequest("POST", "/", strings.NewReader("12345"))
	stream.ContentLength = -1
	err = body.ServeHTTP(httptest.NewRecorder(), stream, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { _, err := io.Copy(io.Discard, r.Body); return err }))
	if e, ok := err.(caddyhttp.HandlerError); !ok || e.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 while reading stream, got %v", err)
	}
	var compression struct {
		Handler   string                     `json:"handler"`
		Encodings map[string]json.RawMessage `json:"encodings"`
		Prefer    []string                   `json:"prefer"`
	}
	if err := json.Unmarshal(route.HandlersRaw[2], &compression); err != nil {
		t.Fatal(err)
	}
	if compression.Handler != "encode" || len(compression.Encodings) != 2 || compression.Encodings["gzip"] == nil || compression.Encodings["zstd"] == nil || len(compression.Prefer) != 2 || compression.Prefer[0] != "zstd" {
		t.Fatalf("unexpected compression: %+v", compression)
	}
}

func TestPolicyRejectsInvalidConfiguration(t *testing.T) {
	for key, values := range map[string][]string{
		"security-headers":       {`{}`, `{"Server":"nginx"}`, `{"Server":"","server":""}`, `{"Set-Cookie":"x=y"}`, `{"X-Frame-Options":"DENY\r\nInjected: x"}`, `{"X-Frame-Options":"{http.request.host}"}`, `{"X-Frame-Options":"DENY","x-frame-options":"SAMEORIGIN"}`},
		"request-body-max-bytes": {"", "0", "-1", "1MB", "9223372036854775808"},
		"compression":            {"", "yes", "TRUE"},
	} {
		for _, value := range values {
			t.Run(key+"/"+value, func(t *testing.T) {
				input := policyInput(map[string]string{annotationPrefix + "/" + key: value})
				if _, err := (PolicyPlugin{}).IngressHandler(input); err == nil {
					t.Fatal("expected error")
				}
				if len(input.Route.HandlersRaw) != 0 {
					t.Fatal("invalid configuration mutated route")
				}
			})
		}
	}
}

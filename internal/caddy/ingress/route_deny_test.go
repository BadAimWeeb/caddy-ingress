package ingress

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/butlergroup/caddy-ingress/pkg/store"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDenyRoutesPrecedeMoreSpecificIngress(t *testing.T) {
	config := converter.NewConfig()
	config.GetHTTPServer().Routes = caddyhttp.RouteList{{MatcherSetsRaw: []caddy.ModuleMap{{"path": json.RawMessage(`["/api"]`)}}}}
	ing := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationPrefix + "/deny-exact-paths": `["/api"]`}}, Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{Host: "example.com"}}}}
	require.NoError(t, (denyPathsPlugin{}).GlobalHandler(config, &store.Store{Ingresses: []*networkingv1.Ingress{ing}}))
	routes := config.GetHTTPServer().Routes
	require.Len(t, routes, 2)
	require.JSONEq(t, `["example.com"]`, string(routes[0].MatcherSetsRaw[0]["host"]))
	require.JSONEq(t, `{"handler":"static_response","status_code":404}`, string(routes[0].HandlersRaw[0]))
	var paths caddyhttp.MatchPath
	require.NoError(t, json.Unmarshal(routes[0].MatcherSetsRaw[0]["path"], &paths))
	request := func(path string) *http.Request {
		r := httptest.NewRequest("GET", "http://example.com"+path, nil)
		return r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
	}
	require.True(t, paths.Match(request("/api")))
	require.False(t, paths.Match(request("/api/")))
}

func TestDenyRoutesRejectInvalidPaths(t *testing.T) {
	for _, raw := range []string{`null`, `["/api*"]`, `["/{env.SECRET}"]`} {
		ing := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationPrefix + "/deny-exact-paths": raw}}}
		require.Error(t, (denyPathsPlugin{}).GlobalHandler(converter.NewConfig(), &store.Store{Ingresses: []*networkingv1.Ingress{ing}}))
	}
}

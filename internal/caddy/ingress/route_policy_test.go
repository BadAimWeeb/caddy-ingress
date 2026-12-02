package ingress

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/rewrite"
	"github.com/stretchr/testify/require"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func routePolicyInput(annotations map[string]string) converter.IngressMiddlewareInput {
	return converter.IngressMiddlewareInput{Ingress: &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: annotations}}, Route: &caddyhttp.Route{}}
}

func TestRoutePolicyRewriteOrder(t *testing.T) {
	input := routePolicyInput(map[string]string{
		annotationPrefix + "/rewrite-path-regex":       `^/bucket/(.*)$`,
		annotationPrefix + "/rewrite-path-replacement": `/$1`,
		annotationPrefix + "/rewrite-add-prefix":       `/storage`,
	})
	route, err := (RoutePolicyPlugin{}).IngressHandler(input)
	require.NoError(t, err)
	require.Len(t, route.HandlersRaw, 2)
	require.JSONEq(t, `{"handler":"rewrite","path_regexp":[{"find":"^/bucket/(.*)$","replace":"/$1"}]}`, string(route.HandlersRaw[0]))
	require.JSONEq(t, `{"handler":"rewrite","uri":"/storage{http.request.uri.path}"}`, string(route.HandlersRaw[1]))
	var prefix rewrite.Rewrite
	require.NoError(t, json.Unmarshal(route.HandlersRaw[1], &prefix))
	r := httptest.NewRequest("GET", "http://example.com/object?token=a%2Fb", nil)
	prefix.Rewrite(r, caddyhttp.NewTestReplacer(r))
	require.Equal(t, "/storage/object", r.URL.Path)
	require.Equal(t, "token=a%2Fb", r.URL.RawQuery)
}

func TestRoutePolicyRejectsInvalidConfiguration(t *testing.T) {
	for _, annotations := range []map[string]string{
		{annotationPrefix + "/rewrite-path-regex": `[`, annotationPrefix + "/rewrite-path-replacement": `/`},
		{annotationPrefix + "/rewrite-path-regex": `foo`},
		{annotationPrefix + "/rewrite-add-prefix": `relative`},
		{annotationPrefix + "/rewrite-add-prefix": `/storage`, annotationPrefix + "/rewrite-to": `/other`},
		{annotationPrefix + "/rewrite-path-regex": `foo`, annotationPrefix + "/rewrite-path-replacement": `bar`, annotationPrefix + "/rewrite-strip-prefix": `/foo`},
	} {
		_, err := (RoutePolicyPlugin{}).IngressHandler(routePolicyInput(annotations))
		require.Error(t, err)
	}
}

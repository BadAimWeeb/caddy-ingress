package ingress_test

import (
	"encoding/json"
	"testing"

	"github.com/butlergroup/caddy-ingress/internal/caddy/global"
	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

func TestIngressPrecedenceWithoutExperimentalSort(t *testing.T) {
	config := converter.NewConfig()
	server := config.GetHTTPServer()
	for _, paths := range []string{`["/","/*"]`, `["/api"]`, `["/api/v1","/api/v1/*"]`, `["/api","/api/*"]`} {
		server.Routes = append(server.Routes, caddyhttp.Route{MatcherSetsRaw: []caddy.ModuleMap{{"path": json.RawMessage(paths)}}})
	}
	require.NoError(t, (global.IngressSortPlugin{}).GlobalHandler(config, nil))
	for i, expected := range []string{`["/api/v1","/api/v1/*"]`, `["/api"]`, `["/api","/api/*"]`, `["/","/*"]`} {
		require.JSONEq(t, expected, string(server.Routes[i].MatcherSetsRaw[0]["path"]))
	}
}

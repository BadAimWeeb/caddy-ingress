package ingress

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/butlergroup/caddy-ingress/pkg/store"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type denyPathsPlugin struct{}

func (denyPathsPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{Name: "ingress.deny_paths", Priority: -3, New: func() converter.Plugin { return denyPathsPlugin{} }}
}

func (denyPathsPlugin) GlobalHandler(config *converter.Config, store *store.Store) error {
	var denies caddyhttp.RouteList
	for _, ing := range store.Ingresses {
		raw, ok := ing.Annotations[annotationPrefix+"/deny-exact-paths"]
		if !ok {
			continue
		}
		var paths []string
		if err := json.Unmarshal([]byte(raw), &paths); err != nil || len(paths) == 0 {
			return fmt.Errorf("deny-exact-paths must be a non-empty JSON array of exact paths")
		}
		for _, path := range paths {
			if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "*?#{}") {
				return fmt.Errorf("invalid deny-exact-paths entry %q", path)
			}
		}
		for _, rule := range ing.Spec.Rules {
			match := caddy.ModuleMap{"path": caddyconfig.JSON(caddyhttp.MatchPath(paths), nil)}
			if rule.Host != "" {
				match["host"] = caddyconfig.JSON(caddyhttp.MatchHost{rule.Host}, nil)
			}
			denies = append(denies, caddyhttp.Route{
				MatcherSetsRaw: []caddy.ModuleMap{match},
				HandlersRaw:    []json.RawMessage{caddyconfig.JSONModuleObject(caddyhttp.StaticResponse{StatusCode: caddyhttp.WeakString("404")}, "handler", "static_response", nil)},
			})
		}
	}
	if len(denies) > 0 {
		server := config.GetHTTPServer()
		server.Routes = append(denies, server.Routes...)
	}
	return nil
}

func init() { converter.RegisterPlugin(denyPathsPlugin{}) }

var _ converter.GlobalMiddleware = denyPathsPlugin{}

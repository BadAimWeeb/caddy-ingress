package global

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/butlergroup/caddy-ingress/pkg/store"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type IngressSortPlugin struct{}

func (p IngressSortPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{
		Name: "ingress_sort",
		// Must go after ingress are configured
		Priority: -2,
		New:      func() converter.Plugin { return new(IngressSortPlugin) },
	}
}

func init() {
	converter.RegisterPlugin(IngressSortPlugin{})
}

func routePath(route caddyhttp.Route) (string, bool) {
	if len(route.MatcherSetsRaw) == 0 {
		return "", false
	}
	var paths []string
	if json.Unmarshal(route.MatcherSetsRaw[0]["path"], &paths) != nil || len(paths) == 0 {
		return "", false
	}
	path := paths[0]
	prefix := strings.HasSuffix(path, "*")
	if len(paths) == 2 && paths[1] == path+"/*" {
		prefix = true
	}
	if prefix {
		path = strings.TrimSuffix(strings.TrimSuffix(path, "*"), "/")
	}
	return path, prefix
}

func sortRoutes(routes caddyhttp.RouteList) {
	sort.SliceStable(routes, func(i, j int) bool {
		iPath, iPrefix := routePath(routes[i])
		jPath, jPrefix := routePath(routes[j])
		if len(iPath) != len(jPath) {
			return len(iPath) > len(jPath)
		}
		return !iPrefix && jPrefix
	})
}

// GlobalHandler in IngressSortPlugin tries to sort routes to have the less conflict.
//
// Longer paths take precedence; exact paths win ties over prefixes.
// Routes with equivalent precedence retain their original order.
func (p IngressSortPlugin) GlobalHandler(config *converter.Config, _ *store.Store) error {
	sortRoutes(config.GetHTTPServer().Routes)
	return nil
}

// Interface guards
var (
	_ = converter.GlobalMiddleware(IngressSortPlugin{})
)

package ingress

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/rewrite"
)

// RoutePolicyPlugin applies path exclusions and ordered path transformations.
type RoutePolicyPlugin struct{}

func (RoutePolicyPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{Name: "ingress.route_policy", Priority: 20, New: func() converter.Plugin { return new(RoutePolicyPlugin) }}
}

func (RoutePolicyPlugin) IngressHandler(input converter.IngressMiddlewareInput) (*caddyhttp.Route, error) {
	ing := input.Ingress

	pattern, hasPattern := ing.Annotations[annotationPrefix+"/rewrite-path-regex"]
	replacement, hasReplacement := ing.Annotations[annotationPrefix+"/rewrite-path-replacement"]
	_, hasPrefix := ing.Annotations[annotationPrefix+"/rewrite-add-prefix"]
	if (hasPattern || hasReplacement || hasPrefix) && (getAnnotation(ing, rewriteToAnnotation) != "" || getAnnotation(ing, rewriteStripPrefixAnnotation) != "") {
		return nil, fmt.Errorf("rewrite-path-regex and rewrite-add-prefix cannot be combined with rewrite-to or rewrite-strip-prefix")
	}
	if hasPattern != hasReplacement || (hasPattern && pattern == "") {
		return nil, fmt.Errorf("rewrite-path-regex and rewrite-path-replacement must be specified together")
	}
	if hasPattern {
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("invalid rewrite-path-regex: %w", err)
		}
		handler := map[string]any{"handler": "rewrite", "path_regexp": []map[string]string{{"find": pattern, "replace": replacement}}}
		input.Route.HandlersRaw = append(input.Route.HandlersRaw, caddyconfig.JSON(handler, nil))
	}
	if prefix, ok := ing.Annotations[annotationPrefix+"/rewrite-add-prefix"]; ok {
		if !strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, "?#{}") {
			return nil, fmt.Errorf("invalid rewrite-add-prefix %q", prefix)
		}
		input.Route.HandlersRaw = append(input.Route.HandlersRaw, caddyconfig.JSONModuleObject(rewrite.Rewrite{URI: prefix + "{http.request.uri.path}"}, "handler", "rewrite", nil))
	}
	return input.Route, nil
}

func init() { converter.RegisterPlugin(RoutePolicyPlugin{}) }

var _ converter.IngressMiddleware = RoutePolicyPlugin{}

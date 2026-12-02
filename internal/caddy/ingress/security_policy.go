package ingress

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/encode"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/encode/gzip"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp/encode/zstd"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/requestbody"
	"golang.org/x/net/http/httpguts"
)

// PolicyPlugin applies explicitly configured per-ingress response and request policies.
type PolicyPlugin struct{}

func (PolicyPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{Name: "ingress.security_policy", Priority: 100, New: func() converter.Plugin { return new(PolicyPlugin) }}
}

func (PolicyPlugin) IngressHandler(input converter.IngressMiddlewareInput) (*caddyhttp.Route, error) {
	annotations := input.Ingress.Annotations
	var handlers []json.RawMessage
	if value, ok := annotations[annotationPrefix+"/security-headers"]; ok {
		var values map[string]string
		if err := json.Unmarshal([]byte(value), &values); err != nil || len(values) == 0 {
			return nil, fmt.Errorf("security-headers must be a non-empty JSON object of header names to strings")
		}
		set := make(http.Header, len(values))
		var removeServer bool
		for name, v := range values {
			canonical := http.CanonicalHeaderKey(name)
			if canonical == "Server" {
				if removeServer || v != "" {
					return nil, fmt.Errorf("security-headers: Server may only be specified once with an empty value")
				}
				removeServer = true
				continue
			}
			switch canonical {
			case "Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy":
			default:
				return nil, fmt.Errorf("security-headers: unsupported header %q", name)
			}
			if !httpguts.ValidHeaderFieldValue(v) || strings.ContainsAny(v, "{}") || strings.TrimSpace(v) == "" {
				return nil, fmt.Errorf("security-headers: invalid value for %q", name)
			}
			if _, exists := set[canonical]; exists {
				return nil, fmt.Errorf("security-headers: duplicate header %q", name)
			}
			set[canonical] = []string{v}
		}
		ops := &headers.HeaderOps{Set: set}
		if removeServer {
			ops.Delete = []string{"Server"}
		}
		handlers = append(handlers, caddyconfig.JSONModuleObject(headers.Handler{Response: &headers.RespHeaderOps{HeaderOps: ops, Deferred: true}}, "handler", "headers", nil))
	}
	if value, ok := annotations[annotationPrefix+"/request-body-max-bytes"]; ok {
		size, err := strconv.ParseInt(value, 10, 64)
		if err != nil || size <= 0 {
			return nil, fmt.Errorf("request-body-max-bytes must be a positive integer")
		}
		handlers = append(handlers, caddyconfig.JSONModuleObject(requestbody.RequestBody{MaxSize: size}, "handler", "request_body", nil))
	}
	if value, ok := annotations[annotationPrefix+"/compression"]; ok {
		if value != "true" && value != "false" {
			return nil, fmt.Errorf("compression must be true or false")
		}
		if value == "true" {
			handlers = append(handlers, caddyconfig.JSONModuleObject(encode.Encode{EncodingsRaw: caddy.ModuleMap{"zstd": json.RawMessage(`{}`), "gzip": json.RawMessage(`{}`)}, Prefer: []string{"zstd", "gzip"}}, "handler", "encode", nil))
		}
	}
	input.Route.HandlersRaw = append(input.Route.HandlersRaw, handlers...)
	return input.Route, nil
}

func init() { converter.RegisterPlugin(PolicyPlugin{}) }

var _ converter.IngressMiddleware = PolicyPlugin{}

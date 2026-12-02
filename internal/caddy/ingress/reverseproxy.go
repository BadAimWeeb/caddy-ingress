package ingress

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"k8s.io/apimachinery/pkg/util/validation"
)

type ReverseProxyPlugin struct{}

func (p ReverseProxyPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{
		Name: "ingress.reverseproxy",
		// Should always go last by default
		Priority: -10,
		New:      func() converter.Plugin { return new(ReverseProxyPlugin) },
	}
}

// IngressHandler Add a reverse proxy handler to the route
func (p ReverseProxyPlugin) IngressHandler(input converter.IngressMiddlewareInput) (*caddyhttp.Route, error) {
	path := input.Path
	ing := input.Ingress
	protocol := strings.ToLower(getAnnotation(ing, backendProtocol))
	if protocol != "" && protocol != "http" && protocol != "https" {
		return nil, fmt.Errorf("invalid backend protocol %q", protocol)
	}
	trustedProxiesAnnotation := strings.ToLower(getAnnotation(ing, trustedProxies))

	// TODO :-
	// when setting the upstream url we should bypass kube-dns and get the ip address of
	// the pod for the deployment we are proxying to so that we can proxy to that ip address port.
	// this is good for session affinity and increases performance.
	service := path.Backend.Service
	if service == nil {
		return nil, fmt.Errorf("reverse proxy requires a service backend")
	}
	if service.Port.Name != "" || service.Port.Number < 1 || service.Port.Number > 65535 {
		return nil, fmt.Errorf("service %q requires a numeric port between 1 and 65535; named ports cannot be resolved", service.Name)
	}
	clusterHostName := fmt.Sprintf("%v.%v.svc.cluster.local:%d", service.Name, ing.Namespace, service.Port.Number)

	transport := &reverseproxy.HTTPTransport{}
	serverName, hasServerName := ing.Annotations[annotationPrefix+"/backend-tls-server-name"]
	caFile, hasCAFile := ing.Annotations[annotationPrefix+"/backend-tls-ca-file"]
	skipVerify, hasSkipVerify := ing.Annotations[annotationPrefix+"/"+insecureSkipVerify]
	if protocol != "https" && (hasServerName || hasCAFile || hasSkipVerify) {
		return nil, fmt.Errorf("backend TLS annotations require backend-protocol https")
	}
	if protocol == "https" {
		tlsConfig := &reverseproxy.TLSConfig{}
		if hasSkipVerify {
			switch skipVerify {
			case "true":
				tlsConfig.InsecureSkipVerify = true
			case "false":
			default:
				return nil, fmt.Errorf("invalid insecure-skip-verify value %q: expected true or false", skipVerify)
			}
		}
		if hasServerName {
			if errs := validation.IsDNS1123Subdomain(serverName); len(errs) != 0 {
				return nil, fmt.Errorf("invalid backend-tls-server-name %q: %s", serverName, strings.Join(errs, ", "))
			}
			tlsConfig.ServerName = serverName
		}
		if hasCAFile {
			if strings.TrimSpace(caFile) == "" {
				return nil, fmt.Errorf("backend-tls-ca-file must not be empty")
			}
			tlsConfig.CARaw = caddyconfig.JSONModuleObject(caddytls.FileCAPool{TrustedCACertPEMFiles: []string{caFile}}, "provider", "file", nil)
		}
		transport.TLS = tlsConfig
	}

	var err error
	var parsedProxies []string
	if trustedProxiesAnnotation != "" {
		trustedProxies := strings.Split(trustedProxiesAnnotation, ",")
		parsedProxies, err = parseTrustedProxies(trustedProxies)
		if err != nil {
			return nil, err
		}
	}

	handler := reverseproxy.Handler{
		TransportRaw: caddyconfig.JSONModuleObject(transport, "protocol", "http", nil),
		Upstreams: reverseproxy.UpstreamPool{
			{Dial: clusterHostName},
		},
		TrustedProxies: parsedProxies,
	}

	handlerModule := caddyconfig.JSONModuleObject(
		handler,
		"handler",
		"reverse_proxy",
		nil,
	)
	input.Route.HandlersRaw = append(input.Route.HandlersRaw, handlerModule)
	return input.Route, nil
}

// Copied from https://github.com/caddyserver/caddy/blob/21af88fefc9a8239a024f635f1c6fdd9defd7eb7/modules/caddyhttp/reverseproxy/reverseproxy.go#L270-L286
func parseTrustedProxies(trustedProxies []string) (parsedProxies []string, err error) {
	for _, trustedProxy := range trustedProxies {
		trustedProxy = strings.TrimSpace(trustedProxy)
		if strings.Contains(trustedProxy, "/") {
			ipNet, err := netip.ParsePrefix(trustedProxy)
			if err != nil {
				return nil, fmt.Errorf("failed to parse IP: %q", trustedProxy)
			}
			parsedProxies = append(parsedProxies, ipNet.String())
		} else {
			ipAddr, err := netip.ParseAddr(trustedProxy)
			if err != nil {
				return nil, fmt.Errorf("failed to parse IP: %q", trustedProxy)
			}
			ipNew := netip.PrefixFrom(ipAddr, ipAddr.BitLen())
			parsedProxies = append(parsedProxies, ipNew.String())
		}
	}
	return parsedProxies, nil
}

func init() {
	converter.RegisterPlugin(ReverseProxyPlugin{})
}

// Interface guards
var (
	_ = converter.IngressMiddleware(ReverseProxyPlugin{})
)

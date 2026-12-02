package ingress

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTrustedProxesConvertToCaddyConfig(t *testing.T) {
	rpp := ReverseProxyPlugin{}

	tests := []struct {
		name               string
		annotations        map[string]string
		expectedConfigPath string
	}{
		{
			name: "ipv4 trusted proxies",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "192.168.1.0, 10.0.0.1",
			},
			expectedConfigPath: "test_data/reverseproxy_trusted_proxies_ipv4.json",
		},
		{
			name: "ipv4 trusted proxies wit subnet",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "192.168.1.0/16,10.0.0.1/8",
			},
			expectedConfigPath: "test_data/reverseproxy_trusted_proxies_ipv4_subnet.json",
		},
		{
			name: "ipv6 trusted proxies",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "2001:db8::1, 2001:db8::5",
			},
			expectedConfigPath: "test_data/reverseproxy_trusted_proxies_ipv6.json",
		},
		{
			name: "ipv6 trusted proxies",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "2001:db8::1/36,2001:db8::5/60",
			},
			expectedConfigPath: "test_data/reverseproxy_trusted_proxies_ipv6_subnet.json",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := converter.IngressMiddlewareInput{
				Ingress: &networkingv1.Ingress{
					ObjectMeta: metav1.ObjectMeta{
						Annotations: test.annotations,
						Namespace:   "namespace",
					},
				},
				Path: networkingv1.HTTPIngressPath{
					Backend: networkingv1.IngressBackend{
						Service: &networkingv1.IngressServiceBackend{
							Name: "svcName",
							Port: networkingv1.ServiceBackendPort{Number: 80},
						},
					},
				},
				Route: &caddyhttp.Route{},
			}

			route, err := rpp.IngressHandler(input)
			require.NoError(t, err)

			expectedCfg, err := os.ReadFile(test.expectedConfigPath)
			require.NoError(t, err)

			cfgJSON, err := json.Marshal(&route)
			require.NoError(t, err)

			require.JSONEq(t, string(expectedCfg), string(cfgJSON))
		})
	}
}

func TestMisconfiguredTrustedProxiesConvertToCaddyConfig(t *testing.T) {
	rpp := ReverseProxyPlugin{}

	tests := []struct {
		name          string
		annotations   map[string]string
		expectedError string
	}{
		{
			name: "invalid ipv4 trusted proxy",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "999.999.999.999",
			},
			expectedError: `failed to parse IP: "999.999.999.999"`,
		},
		{
			name: "invalid ipv4 with subnet trusted proxy",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "999.999.999.999/32",
			},
			expectedError: `failed to parse IP: "999.999.999.999/32"`,
		},
		{
			name: "invalid subnet for ipv4 trusted proxy",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "10.0.0.0/100",
			},
			expectedError: `failed to parse IP: "10.0.0.0/100"`,
		},
		{
			name: "invalid ipv6 trusted proxy",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "2001:db8::g",
			},
			expectedError: `failed to parse IP: "2001:db8::g"`,
		},
		{
			name: "invalid ipv6 with subnet trusted proxy",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "2001:db8::g/128",
			},
			expectedError: `failed to parse IP: "2001:db8::g/128"`,
		},
		{
			name: "invalid subnet for ipv6 trusted proxy",
			annotations: map[string]string{
				"caddy.ingress.kubernetes.io/trusted-proxies": "2001:db8::/200",
			},
			expectedError: `failed to parse IP: "2001:db8::/200"`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := converter.IngressMiddlewareInput{
				Ingress: &networkingv1.Ingress{
					ObjectMeta: metav1.ObjectMeta{
						Annotations: test.annotations,
						Namespace:   "namespace",
					},
				},
				Path: networkingv1.HTTPIngressPath{
					Backend: networkingv1.IngressBackend{
						Service: &networkingv1.IngressServiceBackend{
							Name: "svcName",
							Port: networkingv1.ServiceBackendPort{Number: 80},
						},
					},
				},
				Route: &caddyhttp.Route{},
			}

			route, err := rpp.IngressHandler(input)
			require.EqualError(t, err, test.expectedError)

			cfgJSON, err := json.Marshal(&route)
			require.NoError(t, err)

			require.JSONEq(t, string(cfgJSON), "null")
		})
	}
}

func TestReverseProxyBackendTLS(t *testing.T) {
	const prefix = "caddy.ingress.kubernetes.io/"
	tests := []struct {
		name        string
		annotations map[string]string
		port        networkingv1.ServiceBackendPort
		wantTLS     string
		wantError   string
	}{
		{name: "verified by default", annotations: map[string]string{prefix + "backend-protocol": "https"}, port: networkingv1.ServiceBackendPort{Number: 443}, wantTLS: `{}`},
		{name: "explicit verification", annotations: map[string]string{prefix + "backend-protocol": "https", prefix + "insecure-skip-verify": "false"}, port: networkingv1.ServiceBackendPort{Number: 8443}, wantTLS: `{}`},
		{name: "explicit insecure opt out", annotations: map[string]string{prefix + "backend-protocol": "https", prefix + "insecure-skip-verify": "true"}, port: networkingv1.ServiceBackendPort{Number: 443}, wantTLS: `{"insecure_skip_verify":true}`},
		{name: "custom identity and CA", annotations: map[string]string{prefix + "backend-protocol": "https", prefix + "backend-tls-server-name": "backend.example.com", prefix + "backend-tls-ca-file": "/etc/caddy/backend-ca.pem"}, port: networkingv1.ServiceBackendPort{Number: 443}, wantTLS: `{"server_name":"backend.example.com","ca":{"provider":"file","pem_files":["/etc/caddy/backend-ca.pem"]}}`},
		{name: "invalid opt out", annotations: map[string]string{prefix + "backend-protocol": "https", prefix + "insecure-skip-verify": "yes"}, port: networkingv1.ServiceBackendPort{Number: 443}, wantError: "invalid insecure-skip-verify"},
		{name: "empty CA", annotations: map[string]string{prefix + "backend-protocol": "https", prefix + "backend-tls-ca-file": ""}, port: networkingv1.ServiceBackendPort{Number: 443}, wantError: "backend-tls-ca-file must not be empty"},
		{name: "invalid server name", annotations: map[string]string{prefix + "backend-protocol": "https", prefix + "backend-tls-server-name": "{host}"}, port: networkingv1.ServiceBackendPort{Number: 443}, wantError: "invalid backend-tls-server-name"},
		{name: "TLS annotation without HTTPS", annotations: map[string]string{prefix + "insecure-skip-verify": "true"}, port: networkingv1.ServiceBackendPort{Number: 80}, wantError: "backend TLS annotations require"},
		{name: "invalid protocol", annotations: map[string]string{prefix + "backend-protocol": "htps"}, port: networkingv1.ServiceBackendPort{Number: 443}, wantError: "invalid backend protocol"},
		{name: "named port", port: networkingv1.ServiceBackendPort{Name: "https"}, wantError: "named ports cannot be resolved"},
		{name: "missing port", wantError: "numeric port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := converter.IngressMiddlewareInput{
				Ingress: &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "namespace", Annotations: tt.annotations}},
				Path:    networkingv1.HTTPIngressPath{Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "backend", Port: tt.port}}},
				Route:   &caddyhttp.Route{},
			}
			route, err := (ReverseProxyPlugin{}).IngressHandler(input)
			if tt.wantError != "" {
				require.ErrorContains(t, err, tt.wantError)
				require.Nil(t, route)
				return
			}
			require.NoError(t, err)
			var handler struct {
				Transport struct {
					TLS json.RawMessage `json:"tls"`
				} `json:"transport"`
				Upstreams []struct {
					Dial string `json:"dial"`
				} `json:"upstreams"`
			}
			require.NoError(t, json.Unmarshal(route.HandlersRaw[0], &handler))
			require.Equal(t, "backend.namespace.svc.cluster.local:"+fmt.Sprint(tt.port.Number), handler.Upstreams[0].Dial)
			require.JSONEq(t, tt.wantTLS, string(handler.Transport.TLS))
		})
	}
}

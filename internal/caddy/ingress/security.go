package ingress

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/butlergroup/caddy-ingress/pkg/converter"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/crypto/bcrypt"
	"k8s.io/apimachinery/pkg/util/validation"
)

// SecurityPlugin installs CORS before authentication so permitted preflights do
// not require credentials. Authentication secrets are always namespace-local.
type SecurityPlugin struct{}

func (SecurityPlugin) IngressPlugin() converter.PluginInfo {
	return converter.PluginInfo{Name: "ingress.security", Priority: 1000, New: func() converter.Plugin { return new(SecurityPlugin) }}
}

func init() {
	converter.RegisterPlugin(SecurityPlugin{})
	caddy.RegisterModule(SecurityHandler{})
}

type SecurityHandler struct {
	Deny        bool              `json:"deny,omitempty"`
	Accounts    map[string]string `json:"accounts,omitempty"`
	Origins     []string          `json:"origins,omitempty"`
	Methods     []string          `json:"methods,omitempty"`
	Headers     []string          `json:"headers,omitempty"`
	Credentials bool              `json:"credentials,omitempty"`
	MaxAge      *int              `json:"max_age,omitempty"`
}

func (SecurityHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.ingress_security", New: func() caddy.Module { return new(SecurityHandler) }}
}

func (SecurityPlugin) IngressHandler(input converter.IngressMiddlewareInput) (*caddyhttp.Route, error) {
	h := SecurityHandler{}
	a := input.Ingress.Annotations
	prefix := annotationPrefix + "/"
	secret, secretConfigured := a[prefix+"auth-secret"]
	authType, typeConfigured := a[prefix+"auth-type"]
	authConfigured := secretConfigured || typeConfigured
	if authConfigured {
		if !secretConfigured || (typeConfigured && authType != "basic") || len(validation.IsDNS1123Subdomain(secret)) != 0 || input.Store == nil || input.Store.AuthSecret == nil {
			h.Deny = true
		} else if s, err := input.Store.AuthSecret(input.Ingress.Namespace, secret); err != nil || s == nil {
			h.Deny = true
		} else {
			data, users := s.Data["users"]
			auth, legacy := s.Data["auth"]
			if users && legacy {
				h.Deny = true
			} else {
				if legacy {
					data = auth
				}
				if h.Accounts, err = parseHTPasswd(data); err != nil {
					h.Deny = true
				}
			}
		}
	}
	if err := configureCORS(&h, a, prefix); err != nil {
		h.Deny = true
	}
	if !authConfigured && len(h.Origins) == 0 && !h.Deny {
		return input.Route, nil
	}
	raw := caddyconfig.JSONModuleObject(h, "handler", "ingress_security", nil)
	// Prepend even when the user has configured an explicit plugin order.
	input.Route.HandlersRaw = append([]json.RawMessage{raw}, input.Route.HandlersRaw...)
	return input.Route, nil
}

func parseHTPasswd(data []byte) (map[string]string, error) {
	accounts := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		user, hash, ok := strings.Cut(line, ":")
		if !ok || user == "" || strings.ContainsAny(user, "\r\n\x00") || hash == "" {
			return nil, fmt.Errorf("invalid htpasswd entry")
		}
		if _, exists := accounts[user]; exists {
			return nil, fmt.Errorf("duplicate htpasswd user")
		}
		switch {
		case strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$"):
			if _, err := bcrypt.Cost([]byte(hash)); err != nil || len(hash) != 60 {
				return nil, fmt.Errorf("invalid bcrypt hash")
			}
		case strings.HasPrefix(hash, "$apr1$"):
			parts := strings.Split(hash, "$")
			if len(parts) != 4 || len(parts[2]) < 1 || len(parts[2]) > 8 || len(parts[3]) != 22 || !cryptChars(parts[2]) || !cryptChars(parts[3]) {
				return nil, fmt.Errorf("invalid apr1 hash")
			}
		case strings.HasPrefix(hash, "{SHA}"):
			b, err := base64.StdEncoding.DecodeString(hash[5:])
			if err != nil || len(b) != sha1.Size {
				return nil, fmt.Errorf("invalid sha hash")
			}
		default:
			return nil, fmt.Errorf("unsupported htpasswd hash")
		}
		accounts[user] = hash
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("empty htpasswd")
	}
	return accounts, nil
}

func cryptChars(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", c) {
			return false
		}
	}
	return true
}

func configureCORS(h *SecurityHandler, a map[string]string, prefix string) error {
	keys := []string{"cors-allow-origin", "cors-allow-methods", "cors-allow-headers", "cors-allow-credentials", "cors-max-age"}
	configured := false
	for _, key := range keys {
		if _, ok := a[prefix+key]; ok {
			configured = true
		}
	}
	if !configured {
		return nil
	}
	var err error
	if h.Origins, err = splitValues(a[prefix+keys[0]], false); err != nil {
		return err
	}
	for _, origin := range h.Origins {
		if origin == "*" {
			continue
		}
		u, e := url.Parse(origin)
		if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != origin {
			return fmt.Errorf("invalid origin")
		}
	}
	h.Methods = []string{"GET", "HEAD"}
	if v, ok := a[prefix+keys[1]]; ok {
		if h.Methods, err = splitValues(v, true); err != nil {
			return err
		}
	}
	if v, ok := a[prefix+keys[2]]; ok {
		if h.Headers, err = splitValues(v, true); err != nil {
			return err
		}
	}
	if v, ok := a[prefix+keys[3]]; ok {
		if v != "true" && v != "false" {
			return fmt.Errorf("invalid credentials")
		}
		h.Credentials = v == "true"
	}
	if h.Credentials && contains(h.Origins, "*", false) {
		return fmt.Errorf("wildcard origin with credentials")
	}
	if v, ok := a[prefix+keys[4]]; ok {
		n, e := strconv.Atoi(v)
		if e != nil || n < 0 {
			return fmt.Errorf("invalid max age")
		}
		h.MaxAge = &n
	}
	return nil
}

func splitValues(s string, token bool) ([]string, error) {
	if s == "" {
		return nil, fmt.Errorf("empty CORS value")
	}
	values := strings.Split(s, ",")
	for i, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil, fmt.Errorf("empty CORS value")
		}
		if token {
			for _, c := range v {
				if !strings.ContainsRune("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", c) {
					return nil, fmt.Errorf("invalid CORS token")
				}
			}
		}
		values[i] = v
	}
	return values, nil
}
func contains(values []string, value string, fold bool) bool {
	for _, v := range values {
		if v == value || (fold && strings.EqualFold(v, value)) {
			return true
		}
	}
	return false
}

func (h SecurityHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if h.Deny {
		w.WriteHeader(http.StatusForbidden)
		return nil
	}
	origin := r.Header.Get("Origin")
	preflight := r.Method == http.MethodOptions && origin != "" && r.Header.Get("Access-Control-Request-Method") != ""
	if len(h.Origins) > 0 {
		w.Header().Add("Vary", "Origin")
		allowed := origin != "" && (contains(h.Origins, origin, false) || contains(h.Origins, "*", false))
		if preflight {
			w.Header().Add("Vary", "Access-Control-Request-Method")
			w.Header().Add("Vary", "Access-Control-Request-Headers")
			if !allowed || !contains(h.Methods, r.Header.Get("Access-Control-Request-Method"), false) {
				w.WriteHeader(http.StatusForbidden)
				return nil
			}
			if requested := r.Header.Get("Access-Control-Request-Headers"); requested != "" {
				headers, err := splitValues(requested, true)
				if err != nil {
					w.WriteHeader(http.StatusForbidden)
					return nil
				}
				for _, header := range headers {
					if !contains(h.Headers, "*", false) && !contains(h.Headers, header, true) {
						w.WriteHeader(http.StatusForbidden)
						return nil
					}
				}
			}
		}
		if allowed {
			if contains(h.Origins, "*", false) {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}
			if h.Credentials {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			if preflight {
				w.Header().Set("Access-Control-Allow-Methods", strings.Join(h.Methods, ", "))
				if contains(h.Headers, "*", false) {
					if requested := r.Header.Get("Access-Control-Request-Headers"); requested != "" {
						w.Header().Set("Access-Control-Allow-Headers", requested)
					}
				} else {
					w.Header().Set("Access-Control-Allow-Headers", strings.Join(h.Headers, ", "))
				}
				if h.MaxAge != nil {
					w.Header().Set("Access-Control-Max-Age", strconv.Itoa(*h.MaxAge))
				}
				w.WriteHeader(http.StatusNoContent)
				return nil
			}
		}
	}
	if h.Accounts != nil {
		user, password, ok := r.BasicAuth()
		hash, found := h.Accounts[user]
		if !ok || !found || !checkPassword(hash, password) {
			w.Header().Set("WWW-Authenticate", `Basic realm="restricted"`)
			w.WriteHeader(http.StatusUnauthorized)
			return nil
		}
		r.Header.Del("Authorization")
	}
	return next.ServeHTTP(w, r)
}

func checkPassword(hash, password string) bool {
	if strings.HasPrefix(hash, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	}
	var calculated string
	if strings.HasPrefix(hash, "{SHA}") {
		sum := sha1.Sum([]byte(password))
		calculated = "{SHA}" + base64.StdEncoding.EncodeToString(sum[:])
	} else {
		calculated = apr1(password, strings.Split(hash, "$")[2])
	}
	return subtle.ConstantTimeCompare([]byte(hash), []byte(calculated)) == 1
}

// apr1 implements the Apache MD5-crypt format used by htpasswd.
func apr1(password, salt string) string {
	p, s := []byte(password), []byte(salt)
	alt := md5.Sum(append(append(append([]byte{}, p...), s...), p...))
	ctx := md5.New()
	ctx.Write(p)
	ctx.Write([]byte("$apr1$"))
	ctx.Write(s)
	for n := len(p); n > 0; n -= 16 {
		k := n
		if k > 16 {
			k = 16
		}
		ctx.Write(alt[:k])
	}
	for n := len(p); n > 0; n >>= 1 {
		if n&1 != 0 {
			ctx.Write([]byte{0})
		} else {
			ctx.Write(p[:1])
		}
	}
	sum := ctx.Sum(nil)
	for i := range 1000 {
		ctx = md5.New()
		if i&1 != 0 {
			ctx.Write(p)
		} else {
			ctx.Write(sum)
		}
		if i%3 != 0 {
			ctx.Write(s)
		}
		if i%7 != 0 {
			ctx.Write(p)
		}
		if i&1 != 0 {
			ctx.Write(sum)
		} else {
			ctx.Write(p)
		}
		sum = ctx.Sum(nil)
	}
	alphabet := "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var out strings.Builder
	encode := func(v uint32, n int) {
		for range n {
			out.WriteByte(alphabet[v&63])
			v >>= 6
		}
	}
	encode(uint32(sum[0])<<16|uint32(sum[6])<<8|uint32(sum[12]), 4)
	encode(uint32(sum[1])<<16|uint32(sum[7])<<8|uint32(sum[13]), 4)
	encode(uint32(sum[2])<<16|uint32(sum[8])<<8|uint32(sum[14]), 4)
	encode(uint32(sum[3])<<16|uint32(sum[9])<<8|uint32(sum[15]), 4)
	encode(uint32(sum[4])<<16|uint32(sum[10])<<8|uint32(sum[5]), 4)
	encode(uint32(sum[11]), 2)
	return "$apr1$" + salt + "$" + out.String()
}

var _ converter.IngressMiddleware = SecurityPlugin{}
var _ caddyhttp.MiddlewareHandler = SecurityHandler{}

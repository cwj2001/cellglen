package datagateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestGatewayScopedPortCookieConfig(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	path := filepath.Join(t.TempDir(), "gateway.json")
	load := func(raw []byte) (Config, error) {
		t.Helper()
		must(t, os.WriteFile(path, raw, 0o600))
		return Load(path)
	}
	raw, err := json.Marshal(cfg)
	must(t, err)
	got, err := load(raw)
	must(t, err)
	if got.AllowScopedPortCookie || got.ScopedPortCookieSameSite != "lax" {
		t.Fatal("omitted cookie configuration must remain opt-out with Lax default")
	}
	cfg.AllowScopedPortCookie, cfg.ScopedPortCookieSameSite = true, "none"
	raw, err = json.Marshal(cfg)
	must(t, err)
	got, err = load(raw)
	must(t, err)
	if !got.AllowScopedPortCookie || got.ScopedPortCookieSameSite != "none" {
		t.Fatal("strict gateway loader discarded negotiated cookie configuration")
	}
	if _, err := load([]byte(`{"scopedPortCookieInsecure":true}`)); err == nil {
		t.Fatal("serialized gateway configuration enabled insecure browser credentials")
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"missing public TLS", func(c *Config) { c.PublicTLS = PublicTLS{} }},
		{"incomplete public TLS", func(c *Config) { c.PublicTLS.KeyFile = "" }},
		{"unsupported SameSite", func(c *Config) { c.ScopedPortCookieSameSite = "strict" }},
		{"insecure test cookie", func(c *Config) { c.ScopedPortCookieInsecure = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			tc.change(&bad)
			if _, err := NormalizeConfigFields(bad); err == nil || !strings.Contains(err.Error(), "scopedPortCookieSameSite") {
				t.Fatalf("unsafe cookie configuration accepted: %v", err)
			}
		})
	}
}

func TestScopedPortCookieNoneRequiresActualTLS(t *testing.T) {
	const id, port = "sandbox", 8080
	token, err := guestproxy.MintScopedPortToken("sandbox-key", id, port, time.Now().Add(time.Hour))
	must(t, err)
	resolve := func(string) (DataTarget, error) {
		t.Error("plain HTTP must not reach the node in SameSite=None mode")
		return nil, nil
	}
	h := NewHandlerWithOptions(resolve, HandlerOptions{SandboxDomain: "apps.example.com", AllowScopedPortCookie: true, ScopedPortCookieSameSite: "none"})
	for _, path := range []string{guestproxy.PortCookieBootstrapPath, "/preview"} {
		r := httptest.NewRequest(http.MethodGet, "http://8080-sandbox.apps.example.com"+path, nil)
		r.Header.Add("X-Forwarded-Proto", "https")
		if path == guestproxy.PortCookieBootstrapPath {
			r.Header.Set("X-Access-Token", token)
		} else {
			r.AddCookie(&http.Cookie{Name: "__Host-cellglen_port_token", Value: token})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("%s: plain HTTP returned %d", path, w.Code)
		}
	}
}

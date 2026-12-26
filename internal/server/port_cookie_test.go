package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestControllerScopedPortCookieConfig(t *testing.T) {
	cfg := Config{
		Listen: "127.0.0.1:0", ManagementBodyTimeoutSeconds: 2, TemplateID: "test",
		DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, MaxInstances: 1, PortMin: 40000, PortMax: 40099,
		Worker:       worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2},
		APIKeySHA256: strings.Repeat("a", 64), SandboxDomain: "apps.example.com", AllowScopedPortCookie: true,
		ControllerIdentity: "controller",
	}
	for _, tc := range []struct {
		name, site string
		tls        *nodeagent.TLSFiles
		insecure   bool
		want       string
	}{
		{name: "default lax on HTTP", want: "lax"},
		{name: "lax test cookie", insecure: true, want: "lax"},
		{name: "None with TLS", site: "none", tls: &nodeagent.TLSFiles{CertFile: "/tls/cert", KeyFile: "/tls/key", CAFile: "/tls/ca"}, want: "none"},
		{name: "None without TLS", site: "none"},
		{name: "None with incomplete TLS", site: "none", tls: &nodeagent.TLSFiles{CertFile: "/tls/cert"}},
		{name: "None without Secure", site: "none", tls: &nodeagent.TLSFiles{CertFile: "/tls/cert", KeyFile: "/tls/key"}, insecure: true},
		{name: "invalid SameSite", site: "strict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			c.ScopedPortCookieSameSite, c.TLS, c.ScopedPortCookieInsecure = tc.site, tc.tls, tc.insecure
			got, err := NormalizeConfigFields(c)
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), "scopedPortCookieSameSite") {
					t.Fatalf("unsafe controller cookie configuration: %v", err)
				}
				return
			}
			if err != nil || got.ScopedPortCookieSameSite != tc.want {
				t.Fatalf("normalized SameSite = %q, err = %v", got.ScopedPortCookieSameSite, err)
			}
		})
	}
	if _, err := DecodeConfig([]byte(`{"scopedPortCookieInsecure":true}`)); err == nil {
		t.Fatal("controller accepted a serialized insecure cookie setting")
	}
	decoded, err := DecodeConfig([]byte(`{"sandboxDomain":"apps.example.com","allowScopedPortCookie":true,"scopedPortCookieSameSite":"lax","managementBodyTimeoutSeconds":2}`))
	if err != nil {
		t.Fatal(err)
	}
	s := &sandboxGateway{cfg: decoded}
	r := httptest.NewRequest(http.MethodPut, "https://8080-sandbox.apps.example.com"+guestproxy.PortCookieBootstrapPath, nil)
	w := httptest.NewRecorder()
	s.initDataHandler().ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, POST" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("controller did not install the opted-in bootstrap policy: %d", w.Code)
	}
}

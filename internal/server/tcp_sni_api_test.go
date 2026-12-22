package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestMintTCPEndpointAndRelay(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			backend, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			go func() {
				for {
					c, err := backend.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						c.SetDeadline(time.Now().Add(5 * time.Second))
						b := make([]byte, 4)
						if _, err := io.ReadFull(c, b); err != nil {
							return
						}
						c.Write(b)
						data, err := io.ReadAll(c)
						if err == nil {
							c.Write(data)
						}
					}()
				}
			}()
			cfg, engine := newJournalHTTPNode(t, "base", 5)
			cfg.HTTPPorts = []int{6379, 6380}
			cfg.PortMin = backend.Addr().(*net.TCPAddr).Port
			cfg.PortMax = cfg.PortMin + 2
			f := newJournalHTTPFixture(t, cfg, engine, remote, httptest.NewServer)
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"tcpPorts":[6379,9000]}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			mux := http.NewServeMux()
			mux.HandleFunc("POST /v2/sandboxes/{id}/tcp-endpoint", f.app.mintTCPEndpoint)
			api := httptest.NewServer(mux)
			defer api.Close()
			type result struct {
				Host              string
				Port, SandboxPort int
				TLS               bool
				ExpiresAt         time.Time
			}
			mint := func(sid, key, body string, status int) result {
				t.Helper()
				r, err := http.NewRequest("POST", api.URL+"/v2/sandboxes/"+sid+"/tcp-endpoint", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-API-KEY", key)
				res, err := api.Client().Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				b, err := io.ReadAll(res.Body)
				if err != nil || res.StatusCode != status || strings.Contains(string(b), token) || res.Header.Get("Cache-Control") != "no-store" {
					t.Fatalf("mint: %d want %d: %v", res.StatusCode, status, err)
				}
				var got result
				if err := json.Unmarshal(b, &got); err != nil {
					t.Fatal(err)
				}
				if status != 200 && got.Host != "" {
					t.Fatal("rejection leaked bearer host")
				}
				return got
			}
			const valid = `{"port":6379}`
			mint(id, "bad", valid, 401)
			mint(id, f.key, valid, 503)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ca := newControllerCA(t)
			files := ca.identity(t, "public-tcp")
			f.app.cfg.TCPTLS = &datagateway.PublicTLS{CertFile: files.CertFile, KeyFile: files.KeyFile}
			f.app.cfg.TCPTLSListen = listener.Addr().String()
			mint("missing", f.key, valid, 404)
			for _, body := range []string{`{}`, `{"port":0}`, `{"port":49983}`, `{"port":65536}`, `{"port":6379,"ttlSeconds":9}`, `{"port":6379,"ttlSeconds":3601}`, `{"port":6379,"extra":1}`} {
				mint(id, f.key, body, 400)
			}
			mint(id, f.key, `{"port":6380}`, 403)
			mint(id, f.key, `{"port":9000}`, 403)
			for _, ttl := range []int{10, 3600} {
				e := mint(id, f.key, fmt.Sprintf(`{"port":6379,"ttlSeconds":%d}`, ttl), 200)
				if left := time.Until(e.ExpiresAt); left <= time.Duration(ttl-3)*time.Second || left > time.Duration(ttl)*time.Second {
					t.Fatal("wrong signed lifetime")
				}
			}
			e := mint(id, f.key, valid, 200)
			auth, err := guestproxy.ParseTCPSNIHost(e.Host, "apps.example", time.Now())
			if err != nil || guestproxy.VerifyTCPSNI(token, auth, time.Now()) != nil || auth.SandboxID != id || auth.Port != 6379 || !e.TLS || e.Port != listener.Addr().(*net.TCPAddr).Port || e.SandboxPort != 6379 || e.ExpiresAt.Unix() != auth.ExpUnix || time.Until(e.ExpiresAt) < 297*time.Second {
				t.Fatal("invalid native endpoint")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- f.app.ServeTCPTLSListener(ctx, listener) }()
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(ca.root)
			dial := func(host string) *tls.Conn {
				t.Helper()
				// The existing fixture certificate pins loopback; send the signed
				// SNI while verifying that fixture identity against its test CA.
				c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{ServerName: host, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
					_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"})
					return err
				}})
				if err != nil {
					t.Fatal(err)
				}
				c.SetDeadline(time.Now().Add(4 * time.Second))
				return c
			}
			closed := func(c *tls.Conn) {
				t.Helper()
				defer c.Close()
				var b [1]byte
				_, err := c.Read(b[:])
				var netErr net.Error
				if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
					t.Fatalf("expected prompt tunnel teardown: %v", err)
				}
			}
			forged, err := guestproxy.MintTCPSNIHost("invalid", id, 6379, "apps.example", e.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			closed(dial(forged))
			live := func() *tls.Conn {
				t.Helper()
				c := dial(e.Host)
				if _, err := io.WriteString(c, "PING"); err != nil {
					t.Fatal(err)
				}
				var b [4]byte
				if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "PING" {
					t.Fatalf("TLS-first relay failed: %v", err)
				}
				return c
			}
			c := live()
			defer c.Close()
			const payload = "\x00\xffbinary\r\n"
			if _, err := io.WriteString(c, payload); err != nil {
				t.Fatal(err)
			}
			if err := c.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(c); err != nil || string(b) != payload {
				t.Fatalf("reply after TLS FIN: %q %v", b, err)
			}
			c = live()
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			closed(c)
			mint(id, f.key, valid, 404)
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("listener did not stop")
			}
		})
	}
}

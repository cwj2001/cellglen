// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRegistryDialNetworkPolicy(t *testing.T) {
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, raw := range []string{
		"0.0.0.0", "::", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "::ffff:192.0.2.2", "fe80::1%eth0",
		"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "10.200.0.0", "10.200.42.1", "10.200.255.255",
		"172.30.0.0", "172.30.0.1", "172.30.0.2", "172.30.0.3",
	} {
		for _, grants := range [][]netip.Prefix{nil, all} {
			d := registryDialer{allowPrivate: true, allowed: grants}
			if d.permits(netip.MustParseAddr(raw)) {
				t.Errorf("unconditional exclusion %s was grantable", raw)
			}
		}
	}
	for _, raw := range []string{
		"127.0.0.1", "127.255.254.253", "::1", "169.254.1.1", "fe80::1", "febf::1", "10.42.0.1",
		"172.16.0.1", "172.31.255.254", "172.30.0.4", "192.168.0.1", "fc00::1", "fdab::1",
	} {
		ip := netip.MustParseAddr(raw)
		d := registryDialer{}
		if d.permits(ip) {
			t.Errorf("%s reachable by default", raw)
		}
		d.allowed = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
		if !d.permits(ip) {
			t.Errorf("%s not granted by exact CIDR", raw)
		}
		d.allowed = nil
		d.allowPrivate = true
		if !d.permits(ip) {
			t.Errorf("%s not granted by private opt-in", raw)
		}
		d.allowed = []netip.Prefix{netip.MustParsePrefix("192.168.42.0/24")}
		if d.permits(ip) {
			t.Errorf("private opt-in bypassed narrow allowlist for %s", raw)
		}
	}
	for _, grant := range []netip.Prefix{{}, netip.MustParsePrefix("::ffff:127.0.0.0/104"), netip.MustParsePrefix("10.1.1.1/8")} {
		if _, err := NewClient(Options{AllowedCIDRs: []netip.Prefix{grant}}); err == nil {
			t.Errorf("accepted bad grant %v", grant)
		}
	}
}

func TestRegistryDialRejectsMixedDNSAndPinsCheckedIPs(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")
	for _, bad := range []string{"127.0.0.1", "10.200.1.1", "::ffff:192.0.2.1", "fd00:ec2::254"} {
		d := registryDialer{
			lookup: func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{v4, v6, netip.MustParseAddr(bad)}, nil
			},
			dial: func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("dialed before checking all IPs")
				return nil, nil
			},
		}
		if _, err := d.dialContext(t.Context(), "tcp", "registry.example:443"); !errors.Is(err, ErrDestinationNotPermitted) {
			t.Errorf("mixed response with %s: %v", bad, err)
		}
	}
	var lookups int
	var sockets []string
	d := registryDialer{
		lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			lookups++
			if network != "ip" || host != "registry.example" || lookups > 1 {
				t.Fatalf("unexpected second or partial DNS lookup: %s %s", network, host)
			}
			return []netip.Addr{v6, v4}, nil
		},
		dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			sockets = append(sockets, addr)
			if len(sockets) == 1 {
				return nil, errors.New("no IPv6 route")
			}
			client, server := net.Pipe()
			server.Close()
			return client, nil
		},
	}
	conn, err := d.dialContext(t.Context(), "tcp", "registry.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if lookups != 1 || !slices.Equal(sockets, []string{"[2001:db8::2]:8443", "192.0.2.1:8443"}) {
		t.Fatalf("lookups=%d dials=%q", lookups, sockets)
	}
	if _, err := d.dialContext(t.Context(), "tcp", "[::ffff:127.0.0.1]:443"); !errors.Is(err, ErrDestinationNotPermitted) || len(sockets) != 2 {
		t.Fatal("mapped literal bypassed dial policy")
	}
}

func TestRegistryPrivateNetworkOptInAndConfigMapRoots(t *testing.T) {
	f := registryImage(t, false, "amd64")
	var hits atomic.Int32
	host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); f.serve(w, r) })
	dir := t.TempDir()
	if err := os.Symlink(filepath.Dir(opts.CAFile), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..data", filepath.Base(opts.CAFile)), filepath.Join(dir, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	opts.CAFile = filepath.Join(dir, "ca.pem")
	opts.AllowPrivateNetworks = false
	if _, err := testClient(t, opts).Resolve(t.Context(), host+"/team/app"); !errors.Is(err, ErrDestinationNotPermitted) || hits.Load() != 0 {
		t.Fatalf("default client reached loopback: %v", err)
	}
	opts.AllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	c := testClient(t, opts)
	opts.AllowedCIDRs[0] = netip.MustParsePrefix("192.168.0.0/16")
	if got, err := c.Resolve(t.Context(), host+"/team/app"); err != nil || got.Reference.Digest != f.child.Digest {
		t.Fatalf("CIDR grant with projected CA: %v", err)
	}
}

func TestRegistryCARejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := NewClient(Options{CAFile: fifo}); result <- err }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("accepted FIFO as CA bundle")
		}
	case <-time.After(2 * time.Second):
		if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			unix.Close(fd)
		}
		t.Fatal("blocked opening a FIFO without a writer")
	}
}

func TestRegistryPrivateCADoesNotFollowUntrustedOrigins(t *testing.T) {
	for _, kind := range []string{"issuer", "blob"} {
		for _, scope := range []string{"origin-only", "listed-origin", "public-to-private"} {
			t.Run(kind+"/"+scope, func(t *testing.T) {
				f := registryImage(t, false, "amd64")
				var foreign, challenged atomic.Int32
				other, _ := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) { foreign.Add(1); w.WriteHeader(418) })
				host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
					if kind == "issuer" {
						challenged.Add(1)
						w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+other+`/token"`)
						w.WriteHeader(401)
						return
					}
					if strings.HasSuffix(r.URL.Path, f.layer.Digest) {
						challenged.Add(1)
						http.Redirect(w, r, "https://"+other+"/blob", 307)
						return
					}
					f.serve(w, r)
				})
				switch scope {
				case "listed-origin":
					opts.CAHosts = []string{host}
				case "public-to-private":
					opts.CAHosts = []string{other}
				}
				c := testClient(t, opts)
				if scope == "public-to-private" {
					// Give the local public-origin fixture a trusted certificate.
					// Both servers have the same test cert: the origin policy,
					// not an accidental certificate mismatch, must block this hop.
					c.http.Transport.(*http.Transport).TLSClientConfig.RootCAs = c.privateHTTP.Transport.(*http.Transport).TLSClientConfig.RootCAs
				}
				_, err := c.Pull(t.Context(), host+"/team/app", t.TempDir())
				if err == nil || errors.Is(err, ErrDestinationNotPermitted) != (scope == "public-to-private") || challenged.Load() != 1 || foreign.Load() != 0 {
					t.Fatalf("cross-origin private trust: err=%v challenges=%d foreign=%d", err, challenged.Load(), foreign.Load())
				}
			})
		}
	}
}

func TestRegistryClientReleasesIdleConnections(t *testing.T) {
	f := registryImage(t, false, "amd64")
	closed := make(chan struct{}, 2)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	srv.StartTLS()
	defer srv.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	c := testClient(t, Options{CAFile: testFile(t, cert, 0600), AllowPrivateNetworks: true})
	for i := range 2 {
		if _, err := c.Resolve(t.Context(), strings.TrimPrefix(srv.URL, "https://")+"/team/app"); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			c.CloseIdleConnections()
		} else if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Fatal("idle TLS connection left open")
		}
	}
}

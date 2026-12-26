// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRegistryCanonicalAuthority(t *testing.T) {
	for raw, want := range map[string]string{
		"HARBOR.CORP:443": "harbor.corp", "harbor.corp:0443": "harbor.corp", "harbor.corp:8443": "harbor.corp:8443",
		"index.docker.io:443": "docker.io", "registry-1.docker.io:443": "docker.io", "[2001:0db8::1]:443": "[2001:db8::1]", "[::1]:5000": "[::1]:5000",
	} {
		ref, err := ParseReference(raw + "/project/app")
		if err != nil || ref.Registry != want {
			t.Errorf("registry %q: %q, %v", raw, ref.Registry, err)
		}
	}
	for _, host := range []string{"[::ffff:127.0.0.1]", "[::ffff:7f00:1]:443", "[::ffff:192.0.2.1]:5000", "[fe80::1%eth0]"} {
		if _, err := ParseReference(host + "/app"); err == nil {
			t.Errorf("accepted invalid authority %q", host)
		}
		if _, err := NewClient(Options{CredentialsFile: registryCredentials(t, host)}); !errors.Is(err, errCredentials) {
			t.Errorf("credential authority %q: %v", host, err)
		}
	}
}

func TestHTTPAuthenticationChallenges(t *testing.T) {
	const bearer = `Bearer realm="https:\/\/registry.example\/token",service="foo\'s\, \"quoted\" \\service", scope="repository:team/app:pull,push"`
	for _, headers := range [][]string{
		{`Negotiate YWJj==`, `Unknown realm="unterminated`, bearer},
		{`Bearer realm="bad" junk`, `Basic realm="elsewhere", ` + bearer},
		{`Negotiate YWJj==, ` + bearer + `, Basic realm="fallback"`},
		{`Bearer realm="duplicate", REALM="bad"`, bearer},
		{`Bearer realm="trailing\`, bearer},
		{`Bearer realm="not a URL"`, `Bearer realm="http://wrong.example/token"`, bearer},
	} {
		realm, p, err := challenge(headers)
		if err != nil || realm == nil || realm.String() != "https://registry.example/token" || p["service"] != `foo's, "quoted" \service` || p["scope"] != "repository:team/app:pull,push" {
			t.Errorf("headers %q parsed as %v, %#v, %v", headers, realm, p, err)
		}
	}
	for _, header := range []string{`Negotiate YWJj==`, `Bearer realm="unterminated`, `Bearer realm="a" trailing`, "Bearer realm=\"bad\\\r\"", "Bearer realm=\"bad\x7f\""} {
		if _, _, err := challenge([]string{header}); err == nil {
			t.Errorf("accepted malformed challenge %q", header)
		}
	}
}

func TestBearerIssuerDefaultHTTPSPort(t *testing.T) {
	f := registryImage(t, false, "amd64")
	var tokenHits atomic.Int32
	host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			u, p, ok := r.BasicAuth()
			if !ok || u != "test-only-account" || p != testPassword {
				t.Error("lost credential on equivalent default-port issuer")
				w.WriteHeader(403)
				return
			}
			tokenHits.Add(1)
			_, _ = w.Write([]byte(`{"token":"fixture-default-port"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer fixture-default-port" {
			w.Header().Add("WWW-Authenticate", `Negotiate aGVsbG8=`)
			w.Header().Add("WWW-Authenticate", `Bearer realm="https:\/\/127.0.0.1:443\/token"`)
			w.WriteHeader(401)
			return
		}
		f.serve(w, r)
	})
	opts.CredentialsFile = registryCredentials(t, "127.0.0.1:443")
	opts.CAHosts = []string{"127.0.0.1:443"}
	c := testClient(t, opts)
	// Keep the HTTPS authority and SNI intact; direct the validated socket
	// to the ephemeral port rather than binding a privileged port in tests.
	tr := c.privateHTTP.Transport.(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "127.0.0.1:443" {
			return nil, errors.New("unexpected authority")
		}
		return dial(ctx, network, host)
	}
	resolved, err := c.Resolve(t.Context(), "127.0.0.1/team/app")
	if err != nil || resolved.Reference.Digest != f.child.Digest || tokenHits.Load() != 1 {
		t.Fatalf("default-port token exchange: %v, requests=%d", err, tokenHits.Load())
	}
}

func TestRegistryCredentialsAreScopedPerHost(t *testing.T) {
	f := registryImage(t, false, "amd64")
	serve := func(account string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok {
				w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
				w.WriteHeader(401)
				return
			}
			if account == "" || user != account || pass != account+"-password" {
				t.Error("cross-registry credential disclosure")
				w.WriteHeader(403)
				return
			}
			f.serve(w, r)
		}
	}
	a, opts := tlsRegistry(t, serve("alpha"))
	b, _ := tlsRegistry(t, serve("beta"))
	other, _ := tlsRegistry(t, serve(""))
	opts.CredentialsFile = testFile(t, registryJSON(t, map[string]any{"registries": map[string]any{
		a: map[string]string{"username": "alpha", "password": "alpha-password"},
		b: map[string]string{"username": "beta", "password": "beta-password"},
	}}), 0600)
	c := testClient(t, opts)
	for _, host := range []string{a, b, other} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			got, err := c.Resolve(t.Context(), host+"/team/app")
			if host == other {
				if err == nil {
					t.Error("authenticated against unconfigured registry")
				}
				return
			}
			if err != nil || got.Reference.Digest != f.child.Digest {
				t.Fatalf("scoped credential failed: %v", err)
			}
		})
	}
}

func TestRegistryCredentialsRejectAmbiguousRecords(t *testing.T) {
	for _, raw := range []string{
		`{"registries":{}}`,
		`{"registry":"one.example","registries":{"one.example":{"username":"u","password":"hidden"}}}`,
		`{"registries":{"one.example":{"username":"u","password":"hidden"},"ONE.EXAMPLE:443":{"username":"v","password":"hidden"}}}`,
		`{"registries":{"one.example":{"username":"u","password":"hidden","tokenHost":"bad host"}}}`,
		`{"registries":{"one.example":{"username":"u","password":"hidden"},"two.example":{"username":"v"}}}`,
	} {
		if _, err := NewClient(Options{CredentialsFile: testFile(t, []byte(raw), 0600)}); !errors.Is(err, errCredentials) || strings.Contains(err.Error(), "hidden") {
			t.Error("accepted or echoed invalid credentials")
		}
	}
}

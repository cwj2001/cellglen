// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testPassword = "test-only-private:value"

func registryCredentials(t *testing.T, host string) string {
	t.Helper()
	return testFile(t, registryJSON(t, map[string]string{"registry": host, "username": "test-only-account", "password": testPassword}), 0600)
}

func TestRegistryBasicAndPrivateBearer(t *testing.T) {
	for _, method := range []string{"basic", "bearer"} {
		t.Run(method, func(t *testing.T) {
			f := registryImage(t, true, "amd64")
			var accepted atomic.Int32
			host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
				user, pass, basic := r.BasicAuth()
				if basic && (user != "test-only-account" || pass != testPassword) {
					t.Error("invalid basic credentials")
					w.WriteHeader(403)
					return
				}
				if method == "bearer" {
					if r.URL.Path == "/token" {
						if !basic {
							t.Error("missing private token credentials")
							w.WriteHeader(403)
							return
						}
						_, _ = w.Write([]byte(`{"token":"test-only-token"}`))
						return
					}
					if r.Header.Get("Authorization") != "Bearer test-only-token" {
						w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+r.Host+`/token"`)
						w.WriteHeader(401)
						return
					}
				} else if !basic {
					w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
					w.WriteHeader(401)
					return
				}
				accepted.Add(1)
				f.serve(w, r)
			})
			opts.CredentialsFile = registryCredentials(t, host)
			c := testClient(t, opts)
			got, err := c.Pull(t.Context(), host+"/team/app", filepath.Join(t.TempDir(), "root"))
			if err != nil || got.Reference.Digest != f.child.Digest || accepted.Load() != 4 {
				t.Fatalf("authenticated pull: %+v, %v, %d requests", got, err, accepted.Load())
			}
		})
	}
}

func TestRegistryCredentialsFileHotReload(t *testing.T) {
	const account = "rotation-account"
	f := registryImage(t, false, "amd64")
	var expected atomic.Value
	host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		password := expected.Load().(string)
		if r.URL.Path == "/token" {
			u, p, ok := r.BasicAuth()
			if !ok || u != account || p != password {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"token":"bearer-` + password + `"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer bearer-"+password {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+r.Host+`/token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.serve(w, r)
	})
	record := func(password string) []byte {
		return registryJSON(t, map[string]string{"registry": host, "username": account, "password": password})
	}
	stamp := time.Unix(1_700_000_000, 0)
	setStamp := func(path string, modTime time.Time) {
		t.Helper()
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}
	path := testFile(t, record("rotation-v1"), 0600)
	setStamp(path, stamp)
	opts.CredentialsFile = path
	client := testClient(t, opts)
	resolve := func(stage, password string) {
		t.Helper()
		expected.Store(password)
		image, err := client.Resolve(t.Context(), host+"/team/app")
		if err != nil || image.Reference.Digest != f.child.Digest {
			t.Fatalf("%s: authenticated resolution failed: %v", stage, err)
		}
	}
	resolve("initial", "rotation-v1")

	// The replacement preserves size and mtime, but not inode.
	replacement := testFile(t, record("rotation-v2"), 0600)
	setStamp(replacement, stamp)
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	resolve("atomic rotation", "rotation-v2")

	var warnings bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&warnings, nil)))
	defer slog.SetDefault(previous)

	// Repair the corrupt write without changing its metadata again.
	rewrite := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		setStamp(path, stamp.Add(time.Second))
	}
	corrupt := record("rotation-v3")
	corrupt[0] = '['
	rewrite(corrupt)
	resolve("corrupt update", "rotation-v2")
	logged := warnings.String()
	if !strings.Contains(logged, "level=WARN") || !strings.Contains(logged, "credential reload failed") {
		t.Fatal("missing credential reload warning")
	}
	for _, secret := range []string{account, "rotation-v2", "rotation-v3"} {
		if strings.Contains(logged, secret) {
			t.Fatal("credential reload warning disclosed credentials")
		}
	}
	rewrite(record("rotation-v3"))
	resolve("repaired update", "rotation-v3")
}

func TestRegistryCredentialsArePrivateAndErrorsRedacted(t *testing.T) {
	for _, tc := range []string{"public", "symlink", "malformed", "wrong-registry", "bad-ca", "denied", "bad-realm", "token-endpoint", "bad-token"} {
		t.Run(tc, func(t *testing.T) {
			var authenticated atomic.Bool
			host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					authenticated.Store(true)
				}
				if r.URL.Path == "/token" {
					if tc == "bad-token" {
						_, _ = w.Write([]byte(`{"token":"test-only-token\n"}`))
						return
					}
					http.Error(w, testPassword, 403)
					return
				}
				challenge := `Basic realm="registry"`
				switch tc {
				case "bad-realm":
					challenge = `Bearer realm="http://` + r.Host + `/token?secret=` + testPassword + `"`
				case "token-endpoint", "bad-token":
					challenge = `Bearer realm="https://` + r.Host + `/token?secret=` + testPassword + `"`
				}
				w.Header().Set("WWW-Authenticate", challenge)
				http.Error(w, testPassword+" "+r.Header.Get("Authorization"), 401)
			})
			p := registryCredentials(t, host)
			switch tc {
			case "public":
				if err := os.Chmod(p, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(p, p+".link"); err != nil {
					t.Fatal(err)
				}
				p += ".link"
			case "malformed":
				p = testFile(t, []byte(testPassword), 0600)
			case "wrong-registry":
				p = registryCredentials(t, "other.test")
			case "bad-ca":
				opts.CAFile = testFile(t, []byte(testPassword), 0600)
			}
			opts.CredentialsFile = p
			c, err := NewClient(opts)
			if err == nil {
				defer c.CloseIdleConnections()
				switch tc {
				case "public", "symlink", "malformed", "bad-ca":
					t.Fatal("invalid client file accepted")
				}
				_, err = c.Resolve(t.Context(), host+"/team/app")
			}
			if err == nil {
				t.Fatal("accepted bad authentication")
			}
			if errors.Is(err, ErrUnauthorized) != (tc != "bad-ca") {
				t.Fatalf("wrong authorization error classification: %v", err)
			}
			for _, secret := range []string{testPassword, "test-only-account", "test-only-token", base64.StdEncoding.EncodeToString([]byte("test-only-account:" + testPassword))} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("authentication error disclosed a credential")
				}
			}
			if authenticated.Load() != (tc == "denied" || tc == "token-endpoint" || tc == "bad-token") {
				t.Fatal("credentials sent to wrong scope or handshake did not reach protected endpoint")
			}
		})
	}
}

func TestRegistryRedirectAndIssuerDoNotInheritCredentials(t *testing.T) {
	f := registryImage(t, false, "amd64")
	var tokenHits, blobHits atomic.Int32
	other, _ := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			t.Error("credential or signed URL forwarded to another origin")
		}
		if r.URL.Path == "/token" {
			tokenHits.Add(1)
			_, _ = w.Write([]byte(`{"token":"other-issuer-token"}`))
			return
		}
		blobHits.Add(1)
		_, _ = w.Write(f.data["blobs/"+f.layer.Digest])
	})
	host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer other-issuer-token" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+other+`/token"`)
			w.WriteHeader(401)
			return
		}
		if strings.HasSuffix(r.URL.Path, f.layer.Digest) {
			http.Redirect(w, r, "https://"+other+"/blob?signature=test-only", http.StatusTemporaryRedirect)
			return
		}
		f.serve(w, r)
	})
	opts.CredentialsFile = registryCredentials(t, host)
	opts.CAHosts = []string{host, other}
	_, err := testClient(t, opts).Pull(t.Context(), host+"/team/app", t.TempDir())
	if err != nil || tokenHits.Load() != 1 || blobHits.Load() != 1 {
		t.Fatalf("cross-origin pull: %v, token=%d, blob=%d", err, tokenHits.Load(), blobHits.Load())
	}
}

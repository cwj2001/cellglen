// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func writeSystemCAFixture(t *testing.T, path, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func linkSystemCAFixture(t *testing.T, path, target string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func assertSystemCAFixture(t *testing.T, path, want string, mode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s contents differ from expected bundle: %v", path, err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode {
		t.Fatalf("%s is not a regular file with mode %04o: %v (%v)", path, mode, info, err)
	}
}

func TestBrokerCASystemStoreSymlinkLifecycle(t *testing.T) {
	for _, distro := range []string{"debian", "debian-compat", "rhel", "custom"} {
		t.Run(distro, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			link := filepath.Join(root, defaultSystemCABundlePath)
			if distro == "rhel" {
				link = filepath.Join(root, rhelSystemCABundlePath)
			} else if distro == "custom" {
				link = filepath.Join(root, "custom-ca.crt")
			}
			middle := filepath.Join(filepath.Dir(link), "bundle-alias.pem")
			target := filepath.Join(filepath.Dir(link), "real-ca-bundle.pem")
			firstHop := filepath.Base(middle)
			mode := os.FileMode(0o640)
			pristine, _ := generateTestCAPEM(t, "Pristine distro CA")
			if distro == "debian-compat" {
				target = filepath.Join(root, "etc/ssl/cert.pem")
				middle = filepath.Join(filepath.Dir(target), filepath.Base(middle))
				firstHop = "../" + filepath.Base(middle)
			} else if distro == "rhel" {
				target = filepath.Join(root, rhelExtractedCABundlePath)
				middle = filepath.Join(filepath.Dir(target), filepath.Base(middle))
				var err error
				firstHop, err = filepath.Rel(filepath.Dir(link), middle)
				if err != nil {
					t.Fatal(err)
				}
				pristine = "# RHEL system root CA\n" + pristine
				mode = 0o644
			} else if distro == "custom" {
				pristine = "trusted custom CA data without newline"
				mode = 0o644
			}
			writeSystemCAFixture(t, target, pristine, mode)
			linkSystemCAFixture(t, link, firstHop)
			linkSystemCAFixture(t, middle, target)
			if distro != "custom" {
				if got := systemCABundle(root); got != link {
					t.Fatalf("systemCABundle(%q) = %q, want %q", root, got, link)
				}
			}
			brokerDir := filepath.Join(root, "broker")
			srv := NewServer(Config{IsNotFC: true, BrokerCADir: brokerDir, SystemCABundlePath: link})
			defer srv.Close()
			ca1, _ := generateTestCAPEM(t, "First broker CA")
			ca2, _ := generateTestCAPEM(t, "Second broker CA")
			assertLinks := func() {
				t.Helper()
				for path, want := range map[string]string{link: firstHop, middle: target} {
					if got, err := os.Readlink(path); err != nil || got != want {
						t.Fatalf("symlink %s changed: got %q, want %q (%v)", path, got, want, err)
					}
				}
			}
			prefix := pristine
			if !strings.HasSuffix(prefix, "\n") {
				prefix += "\n"
			}
			for _, ca := range []string{ca1, ca2} {
				if err := srv.installBrokerCA([]byte(ca), nil); err != nil {
					t.Fatal(err)
				}
				assertLinks()
				assertSystemCAFixture(t, target, prefix+ca, mode)
				assertSystemCAFixture(t, filepath.Join(brokerDir, "ca-bundle.pem"), prefix+ca, 0o444)
				assertSystemCAFixture(t, filepath.Join(brokerDir, "system-ca.pem"), pristine, 0o444)
			}
			if err := srv.removeBrokerCA(); err != nil {
				t.Fatal(err)
			}
			assertLinks()
			assertSystemCAFixture(t, target, pristine, mode)
		})
	}
}

func TestBrokerCASystemStoreUnsafePaths(t *testing.T) {
	for _, bad := range []string{"outside", "outside-hop", "inside-not-certificates", "parent-link", "cycle", "fifo", "oversize"} {
		t.Run(bad, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			bundlePath := filepath.Join(root, defaultSystemCABundlePath)
			bundleDir := filepath.Dir(bundlePath)
			outside := filepath.Join(root, "private", "private.pem")
			inside := filepath.Join(bundleDir, "backing.pem")
			const privateData = "not a certificate bundle; never append me to public trust"
			writeSystemCAFixture(t, outside, privateData, 0o600)
			switch bad {
			case "outside":
				linkSystemCAFixture(t, bundlePath, outside)
			case "outside-hop":
				linkSystemCAFixture(t, bundlePath, filepath.Base(inside))
				linkSystemCAFixture(t, inside, outside)
			case "inside-not-certificates":
				ca, _ := generateTestCAPEM(t, "Unrelated mixed PEM file")
				writeSystemCAFixture(t, inside, ca+privateData, 0o600)
				linkSystemCAFixture(t, bundlePath, filepath.Base(inside))
			case "parent-link":
				outsideBundle := filepath.Join(filepath.Dir(outside), filepath.Base(bundlePath))
				writeSystemCAFixture(t, outsideBundle, privateData, 0o600)
				linkSystemCAFixture(t, bundleDir, filepath.Dir(outside))
			case "cycle":
				linkSystemCAFixture(t, bundlePath, filepath.Base(inside))
				linkSystemCAFixture(t, inside, filepath.Base(bundlePath))
			case "fifo", "oversize":
				linkSystemCAFixture(t, bundlePath, filepath.Base(inside))
				if bad == "fifo" {
					if err := unix.Mkfifo(inside, 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					writeSystemCAFixture(t, inside, "", 0o600)
					if err := os.Truncate(inside, maxSystemCABundleBytes+1); err != nil {
						t.Fatal(err)
					}
				}
			}
			// An unresolvable Debian candidate must not mask a valid RHEL bundle.
			if bad != "inside-not-certificates" {
				rhel := filepath.Join(root, rhelSystemCABundlePath)
				writeSystemCAFixture(t, rhel, "RHEL", 0o644)
				if got := systemCABundle(root); got != rhel {
					t.Fatalf("unsafe Debian candidate masked RHEL bundle: got %q", got)
				}
			}
			brokerDir := filepath.Join(root, "broker")
			srv := NewServer(Config{IsNotFC: true, BrokerCADir: brokerDir, SystemCABundlePath: bundlePath})
			defer srv.Close()
			ca, _ := generateTestCAPEM(t, "Broker CA")
			if err := srv.installBrokerCA([]byte(ca), nil); err != nil {
				t.Fatal(err)
			}
			assertSystemCAFixture(t, filepath.Join(brokerDir, "ca-bundle.pem"), ca, 0o444)
			if _, err := os.Lstat(filepath.Join(brokerDir, "system-ca.pem")); !os.IsNotExist(err) {
				t.Fatalf("unsafe system CA was backed up: %v", err)
			}
			if err := srv.removeBrokerCA(); err != nil {
				t.Fatal(err)
			}
			assertSystemCAFixture(t, outside, privateData, 0o600)
			if bad == "parent-link" {
				assertSystemCAFixture(t, filepath.Join(filepath.Dir(outside), filepath.Base(bundlePath)), privateData, 0o600)
			} else if info, err := os.Lstat(bundlePath); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("unsafe symlink was replaced: %v (%v)", info, err)
			}
		})
	}
}

func TestBrokerCASystemStoreRetargetedAfterInstall(t *testing.T) {
	root := t.TempDir()
	bundlePath := filepath.Join(root, defaultSystemCABundlePath)
	target := filepath.Join(filepath.Dir(bundlePath), "original-ca.pem")
	other := filepath.Join(filepath.Dir(bundlePath), "other-ca.pem")
	pristine, _ := generateTestCAPEM(t, "Pristine system root")
	otherPEM, _ := generateTestCAPEM(t, "Unrelated root")
	writeSystemCAFixture(t, target, pristine, 0o640)
	writeSystemCAFixture(t, other, otherPEM, 0o640)
	linkSystemCAFixture(t, bundlePath, filepath.Base(target))
	brokerDir := filepath.Join(root, "broker")
	srv := NewServer(Config{IsNotFC: true, BrokerCADir: brokerDir, SystemCABundlePath: bundlePath})
	defer srv.Close()
	ca1, _ := generateTestCAPEM(t, "Initial broker CA")
	ca2, _ := generateTestCAPEM(t, "Rotated broker CA")
	if err := srv.installBrokerCA([]byte(ca1), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bundlePath); err != nil {
		t.Fatal(err)
	}
	linkSystemCAFixture(t, bundlePath, filepath.Base(other))
	if err := srv.installBrokerCA([]byte(ca2), nil); err != nil {
		t.Fatal(err)
	}
	assertSystemCAFixture(t, other, otherPEM, 0o640)
	assertSystemCAFixture(t, filepath.Join(brokerDir, "ca-bundle.pem"), pristine+ca2, 0o444)
	if err := srv.removeBrokerCA(); err != nil {
		t.Fatal(err)
	}
	assertSystemCAFixture(t, other, otherPEM, 0o640)
	if got, err := os.Readlink(bundlePath); err != nil || got != filepath.Base(other) {
		t.Fatalf("retargeted alias was replaced: %q (%v)", got, err)
	}
	if err := os.Remove(bundlePath); err != nil {
		t.Fatal(err)
	}
	linkSystemCAFixture(t, bundlePath, filepath.Base(target))
	// The old system store can become available again after a best-effort
	// skip, even though the current broker CA file has already been removed.
	if err := srv.removeBrokerCA(); err != nil {
		t.Fatal(err)
	}
	assertSystemCAFixture(t, target, pristine, 0o640)
}

func TestSystemCABundleDefaultAndPreference(t *testing.T) {
	root := t.TempDir()
	debian := filepath.Join(root, defaultSystemCABundlePath)
	if got := systemCABundle(root); got != debian {
		t.Fatalf("missing CA stores: got %q, want Debian default %q", got, debian)
	}
	writeSystemCAFixture(t, filepath.Join(root, rhelSystemCABundlePath), "RHEL", 0o644)
	writeSystemCAFixture(t, debian, "Debian", 0o644)
	if got := systemCABundle(root); got != debian {
		t.Fatalf("both CA stores present: got %q, want Debian default %q", got, debian)
	}
}

func TestInitProtectsBrokerCAEnvKeys(t *testing.T) {
	for _, broker := range []bool{false, true} {
		name := "without-broker-ca"
		if broker {
			name = "with-broker-ca"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			brokerDir := filepath.Join(root, "broker")
			srv := NewServer(Config{IsNotFC: true, BrokerCADir: brokerDir, SystemCABundlePath: filepath.Join(root, "missing.crt")})
			defer srv.Close()
			h := srv.Handler()
			untrusted := map[string]string{"E2B_SANDBOX": "untrusted", "CUSTOM_INIT_VAR": "ok"}
			inherited := make(map[string]string)
			for _, key := range brokerCAEnvKeys {
				untrusted[key] = "/untrusted/ca.pem"
				if v, ok := srv.defEnvs[key]; ok {
					inherited[key] = v
				}
			}
			body := map[string]any{"accessToken": testTokenA, "envVars": untrusted}
			if broker {
				ca, _ := generateTestCAPEM(t, "Broker CA")
				body["brokerCA"] = ca
				extra := map[string]string{"E2B_SANDBOX": "untrusted extra", "CUSTOM_BROKER_VAR": "broker"}
				for _, key := range brokerCAEnvKeys {
					extra[key] = "/untrusted/extra.pem"
				}
				body["brokerEnvVars"] = extra
			}
			payload, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			resp := doReq(t, h, http.MethodPost, "/init", "", bytes.NewReader(payload), nil)
			if resp.Code != http.StatusNoContent {
				t.Fatalf("/init returned %d: %s", resp.Code, resp.Body.String())
			}
			resp = doReq(t, h, http.MethodGet, "/envs", testTokenA, nil, nil)
			var envs map[string]string
			if err := json.Unmarshal(resp.Body.Bytes(), &envs); resp.Code != http.StatusOK || err != nil {
				t.Fatalf("/envs returned %d: %s (%v)", resp.Code, resp.Body.String(), err)
			}
			if envs["E2B_SANDBOX"] != "false" || envs["CUSTOM_INIT_VAR"] != "ok" {
				t.Fatal("/init lost the protected sandbox flag or the unrelated user default")
			}
			if broker && envs["CUSTOM_BROKER_VAR"] != "broker" {
				t.Fatal("/init did not install unreserved broker environment variables")
			}
			for _, key := range brokerCAEnvKeys {
				want, exists := inherited[key]
				if broker {
					name := "ca-bundle.pem"
					if key == "NODE_EXTRA_CA_CERTS" {
						name = "ca.pem"
					}
					want, exists = filepath.Join(brokerDir, name), true
				}
				if got, ok := envs[key]; ok != exists || got != want {
					t.Fatalf("%s = %q (exists: %t), want %q (exists: %t)", key, got, ok, want, exists)
				}
			}
		})
	}
}

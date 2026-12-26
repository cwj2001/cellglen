// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package guestinit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/oci"
)

func TestInitDispatch(t *testing.T) {
	for _, tc := range []struct {
		pid   int
		argv0 string
		init  bool
	}{
		{1, "/usr/local/bin/envd", true}, {1, "/init.sh", true}, {1, "", true},
		{2, "/sbin/init", true}, {42, "init", true}, {77, "/cellglen-init", true},
		{2, "cellglen-envd", false}, {42, "/bin/init.sh", false}, {15, "/root/not-init", false}, {2, "init/cellglen", false},
	} {
		if IsInit(tc.pid, tc.argv0) != tc.init {
			t.Errorf("dispatch pid=%d argv0=%q, want init=%v", tc.pid, tc.argv0, tc.init)
		}
	}
}

func runtimeRoot(t *testing.T) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestImageDefaultsProtectBootTrust(t *testing.T) {
	root := runtimeRoot(t)
	spec := oci.ImageRuntimeSpec{User: "65532:1000", WorkingDir: "../out", Env: map[string]string{
		"A": "image", "PATH": "/app/bin", "EMPTY": "", "BASH_ENV": "/untrusted", "no_proxy": "*",
		"E2B_SANDBOX": "override", "aws_ca_bundle": "/untrusted",
	}}
	inherited := []string{"A=kernel", "B=boot=default", "PATH=/bin", "EMPTY=boot", "MALFORMED"}
	protected := []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "NO_PROXY"}
	for _, key := range protected {
		inherited = append(inherited, key+"=platform")
		spec.Env[key] = "untrusted"
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(oci.RuntimeSpecFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Defaults(root, inherited)
	if err != nil {
		t.Fatal(err)
	}
	if got.User != spec.User || got.WorkingDir != "/out" || got.Env["A"] != "image" || got.Env["B"] != "boot=default" || got.Env["PATH"] != "/app/bin" || got.Env["EMPTY"] != "" || got.Env["BASH_ENV"] != "/run/cellglen-rollout.sh" {
		t.Fatalf("incorrect workload defaults: %+v", got)
	}
	for _, key := range protected {
		if got.Env[key] != "platform" {
			t.Errorf("protected %s overridden", key)
		}
	}
	for _, key := range []string{"MALFORMED", "E2B_SANDBOX", "no_proxy", "aws_ca_bundle"} {
		if _, exists := got.Env[key]; exists {
			t.Errorf("image injected %s", key)
		}
	}
}

func TestLegacyAndScratchDefaults(t *testing.T) {
	root := runtimeRoot(t)
	spec, err := Defaults(root, nil)
	if err != nil || spec.User != "1000:1000" || spec.WorkingDir != "/" || !strings.Contains(spec.Env["PATH"], "/usr/bin") {
		t.Fatalf("scratch: %+v, %v", spec, err)
	}
	if err := root.Mkdir("etc", 0755); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("etc/passwd", []byte("user:x:1000:1000::/home/user:/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	spec, err = Defaults(root, nil)
	if err != nil || spec.User != "" || spec.WorkingDir != "" {
		t.Fatalf("legacy boot supplanted worker defaults: %+v, %v", spec, err)
	}
	if err := root.WriteFile(oci.RuntimeSpecFile, []byte(`{"entrypoint":null,"cmd":null,"env":null}`), 0600); err != nil {
		t.Fatal(err)
	}
	spec, err = Defaults(root, nil)
	if err != nil || spec.User != "0" || spec.WorkingDir != "/" || spec.Entrypoint != nil || spec.Cmd != nil {
		t.Fatalf("OCI defaults: %+v, %v", spec, err)
	}
}

func TestRejectInvalidGuestHandoff(t *testing.T) {
	root := runtimeRoot(t)
	if err := root.WriteFile("other", []byte(`{"user":"0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"other", "missing"} {
		if err := root.Symlink(target, oci.RuntimeSpecFile); err != nil {
			t.Fatal(err)
		}
		if _, err := Defaults(root, nil); err == nil {
			t.Fatalf("accepted handoff symlink to %q", target)
		}
		if err := root.Remove(oci.RuntimeSpecFile); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{
		`{"workingDir":"/a\u0000/.."}`, `{"workingDir":"relative\tpath"}`,
		`{"user":"1000:+1"}`, `{"user":"4294967295"}`, `{"exposedPorts":{"65536/tcp":{}}}`,
		`{"entrypoint":["run", null]}`, `{"cmd":[null]}`, `{"env":{"K":null}}`,
		`{"env":{"broken=key":"bad"}}`, `{`,
	} {
		if err := root.WriteFile(oci.RuntimeSpecFile, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Defaults(root, nil); err == nil {
			t.Fatalf("accepted bad handoff %s", invalid)
		}
	}
}

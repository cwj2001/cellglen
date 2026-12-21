// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	restoreEndpoint = "/bootstrap/restore-v1"
	restoreExports  = "export CELLGLEN_ROLLOUT_SEED=42\nexport CELLGLEN_FIXED_CLOCK_UNIX=1725000000\nexport CELLGLEN_ROLLOUT_BRANCH=0\n"
)

func frozenRestoreGuest(t *testing.T) (*networkTestGuest, *runtimeSyncGuest) {
	t.Helper()
	g, sync := newNetworkTestGuest(t), newRuntimeSyncGuest(t)
	s := sync.Server
	s.networkRootDir = g.root
	s.networkExpectedOwner = g.server.networkExpectedOwner
	s.networkIPRunner = g.server.networkIPRunner
	s.brokerCADir = g.path("run/broker")
	s.systemCABundlePath = g.path("etc/system-ca.pem")
	s.cgroups = newCgroupManager(g.path("cgroups"))
	g.server = s
	sync.init(t)
	sync.post(t, "/freeze", testTokenA, "", 204)
	return g, sync
}

func (g *networkTestGuest) checkThaw(value string) {
	g.t.Helper()
	for _, name := range []string{"user", "pty"} {
		if got := readRuntimeID(g.t, g.path("cgroups/"+name+"/cgroup.freeze")); got != value {
			g.t.Fatalf("%s cgroup.freeze = %q, want %q", name, got, value)
		}
	}
}

func TestRestoreBootstrapFork(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("guest identity rotation is Linux-only")
	}
	g, sync := frozenRestoreGuest(t)
	w := g.request("GET", "/health", "", "", "", "", 204)
	checkNetworkHeaders(t, w, map[string]string{"X-Envd-Restore-Bootstrap": "restore-v1", "X-Envd-Version": DefaultVersion})
	g.mkdir("run/platform-network", 0700)
	g.file(networkWitness, "2001:db8:1::2/64\n", 0600)
	for _, name := range []string{"accept_ra", "autoconf", "accept_dad", "disable_ipv6"} {
		g.file(networkEth0+name, "1\n", 0644)
	}
	g.file("etc/system-ca.pem", "original\n", 0644)
	requireNetworkOK(t, os.WriteFile(sync.machineIDPath, []byte("parent"), 0600))
	clock := sync.setWallClock
	sync.setWallClock = func(ns int64) error {
		g.checkThaw("1")
		g.checkFile(networkDNS, "options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\n", 0644)
		if !sync.tokens.Equals(testTokenB) {
			t.Fatal("runtime sync started before token rotation")
		}
		return clock(ns)
	}
	ca, _ := generateTestCAPEM(t, "fork")
	body, err := json.Marshal(map[string]any{
		"guestNetwork": map[string]any{"resolvMode": "replace", "resolvers": []string{"172.30.0.1"}, "restored": true,
			"ipv6": map[string]string{"address": "2001:db8:2::2/64", "gateway": "2001:db8:2::1"}},
		"rotateAccessToken": testTokenB,
		"runtimeSync":       map[string]any{"timestampUnixNano": int64(1725000000000000000), "entropySeedBase64": "AQID", "rotateIdentity": true},
		"rolloutExports":    restoreExports,
		"brokerCA":          map[string]any{"caPem": ca, "envVars": map[string]string{"API_KEY": "placeholder"}},
		"unfreeze":          true,
	})
	requireNetworkOK(t, err)
	w = g.request("POST", restoreEndpoint, string(body), testTokenA, "root", "", 204)
	checkNetworkHeaders(t, w, map[string]string{"X-Envd-Restore-Bootstrap": "applied-v1", "X-Envd-Version": DefaultVersion, "Cache-Control": "no-store"})
	g.checkThaw("0")
	if len(g.calls) != 3 || strings.Join(g.calls[2], " ") != "-6 route replace default via 2001:db8:2::1 dev eth0" {
		t.Fatalf("guest IP operations: %v", g.calls)
	}
	g.checkFile(networkWitness, "2001:db8:2::2/64\n", 0600)
	if sync.clock != 1725000000000000000 || !slices.Equal(sync.calls, []string{"clock", "entropy", "bind"}) || readRuntimeID(t, sync.machineIDPath) == "parent" {
		t.Fatalf("runtime not synchronized: clock=%d calls=%v", sync.clock, sync.calls)
	}
	sync.checkSeed(t, []byte{1, 2, 3})
	g.checkFile("run/cellglen-rollout.sh", restoreExports, 0644)
	g.checkFile("run/broker/ca.pem", ca, 0444)
	g.request("GET", "/envs", "", testTokenA, "", "", 401)
	g.request("POST", restoreEndpoint, string(body), testTokenA, "root", "", 401)
	g.request("POST", "/identity/rotate", `{}`, testTokenA, "", "", 401)
	w = g.request("GET", "/envs", "", testTokenB, "", "", 200)
	var envs map[string]string
	requireNetworkOK(t, json.Unmarshal(w.Body.Bytes(), &envs))
	if envs["API_KEY"] != "placeholder" || envs["SSL_CERT_FILE"] != g.path("run/broker/ca-bundle.pem") {
		t.Fatal("broker environment not installed")
	}
	rotated, _ := generateTestCAPEM(t, "rotated")
	update, err := json.Marshal(map[string]any{"brokerCA": map[string]string{"caPem": rotated}})
	requireNetworkOK(t, err)
	g.request("POST", restoreEndpoint, string(update), testTokenB, "root", "", 204)
	g.checkFile("run/broker/ca.pem", rotated, 0444)
	g.request("POST", restoreEndpoint, `{"brokerCA":{"clear":true}}`, testTokenB, "root", "", 204)
	g.checkFile("etc/system-ca.pem", "original\n", 0644)
	if _, err := os.Stat(g.path("run/broker/ca.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("broker CA survived purge: %v", err)
	}
	w = g.request("GET", "/envs", "", testTokenB, "", "", 200)
	if strings.Contains(w.Body.String(), `"SSL_CERT_FILE"`) || strings.Contains(w.Body.String(), `"API_KEY"`) {
		t.Fatal("stale broker env survived purge")
	}
}

func TestRestoreBootstrapRejectsInvalidRequestsBeforeExecution(t *testing.T) {
	g, sync := frozenRestoreGuest(t)
	g.request("GET", restoreEndpoint, "", testTokenA, "root", "", 405)
	for _, auth := range [][3]string{{"", "root", ""}, {testTokenB, "root", ""}, {testTokenA, "", ""}, {testTokenA, "root", "pw"}, {testTokenA, "user", ""}} {
		g.request("POST", restoreEndpoint, `{"unfreeze":true}`, auth[0], auth[1], auth[2], 401)
	}
	g.request("POST", restoreEndpoint, strings.Repeat(" ", maxRestoreBootstrapBodyBytes+1), testTokenA, "root", "", 413)
	for _, bad := range []string{"", "null", `{} {}`, `{"rotateAccessToken":""}`, `{"rotateAccessToken":"short"}`, `{"rotateAccessToken":"` + testTokenA + `"}`} {
		g.request("POST", restoreEndpoint, bad, testTokenA, "root", "", 400)
	}
	const prefix = `{"rotateAccessToken":"` + testTokenB + `","unfreeze":true,`
	for _, field := range []string{
		`"typo":true`, `"runtimeSync":{"typo":1}`, `"runtimeSync":{"entropySeedBase64":"!!"}`, `"runtimeSync":{"timestampUnixNano":-1}`,
		`"guestNetwork":{"resolvMode":"replace","resolvers":["bad"]}`, `"brokerCA":{"caPem":"bad"}`,
		`"brokerCA":{"clear":true,"envVars":{"X":"Y"}}`, `"brokerCA":{"clear":true,"caPem":"bad"}`, `"brokerCA":{}`,
	} {
		g.request("POST", restoreEndpoint, prefix+field+"}", testTokenA, "root", "", 400)
	}
	for _, bad := range []string{
		strings.Replace(restoreExports, "42", "042", 1), strings.Replace(restoreExports, "42", "-1", 1),
		strings.Replace(restoreExports, "42", "$(id)", 1), strings.Replace(restoreExports, "42", "42;id", 1),
		strings.Replace(restoreExports, "42", "18446744073709551616", 1), strings.Replace(restoreExports, "CELLGLEN_ROLLOUT_SEED", "PATH", 1),
		restoreExports + "exec sh\n", "unset PATH\n", "export CELLGLEN_ROLLOUT_SEED=1\r\n",
	} {
		value, err := json.Marshal(bad)
		requireNetworkOK(t, err)
		g.request("POST", restoreEndpoint, prefix+`"runtimeSync":{"timestampUnixNano":1},"rolloutExports":`+string(value)+"}", testTokenA, "root", "", 400)
	}
	if len(sync.calls) != 0 {
		t.Fatal("ran runtime sync before validation")
	}
	g.checkThaw("1")
	g.request("GET", "/envs", "", testTokenA, "", "", 200)
	g.request("GET", "/envs", "", testTokenB, "", "", 401)
	if _, err := os.Stat(g.path("run/cellglen-rollout.sh")); !os.IsNotExist(err) {
		t.Fatalf("wrote rejected rollout exports: %v", err)
	}
}

func TestRestoreBootstrapFailureKeepsWorkloadsFrozen(t *testing.T) {
	ca, _ := generateTestCAPEM(t, "restore")
	body, err := json.Marshal(map[string]any{
		"guestNetwork":      map[string]string{"resolvMode": "replace"},
		"rotateAccessToken": testTokenB,
		"runtimeSync":       map[string]any{"timestampUnixNano": 17, "entropySeedBase64": "AQID"},
		"rolloutExports":    restoreExports,
		"brokerCA":          map[string]string{"caPem": ca},
		"unfreeze":          true,
	})
	requireNetworkOK(t, err)
	for _, step := range []string{"guestNetwork", "runtimeSync", "rolloutExports", "brokerCA"} {
		t.Run(step, func(t *testing.T) {
			g, sync := frozenRestoreGuest(t)
			switch step {
			case "guestNetwork":
				g.mkdir(networkDNS, 0700)
			case "runtimeSync":
				sync.injectEntropy = func([]byte) error { return errors.New("entropy unavailable") }
			case "rolloutExports":
				g.mkdir("run/cellglen-rollout.sh", 0700)
			case "brokerCA":
				g.file("run/broker", "not a directory", 0600)
			}
			g.request("POST", restoreEndpoint, string(body), testTokenA, "root", "", 500)
			g.checkThaw("1")
			if step == "guestNetwork" {
				g.request("GET", "/envs", "", testTokenA, "", "", 200)
				g.request("GET", "/envs", "", testTokenB, "", "", 401)
				if len(sync.calls) != 0 {
					t.Fatal("runtime sync ran after network failure")
				}
				return
			}
			g.checkFile(networkDNS, networkFallbackDNS, 0644)
			g.request("GET", "/envs", "", testTokenA, "", "", 401)
			g.request("GET", "/envs", "", testTokenB, "", "", 200)
			if sync.clock != 17 {
				t.Fatal("restore did not reach runtime sync")
			}
			if step == "brokerCA" {
				g.checkFile("run/cellglen-rollout.sh", restoreExports, 0644)
			}
		})
	}
}

func TestRestoreBootstrapRechecksTokenAfterBody(t *testing.T) {
	g, _ := frozenRestoreGuest(t)
	r, writer := io.Pipe()
	defer r.Close()
	defer writer.Close()
	req := httptest.NewRequest("POST", restoreEndpoint, r)
	req.SetBasicAuth("root", "")
	req.Header.Set(accessTokenHeader, testTokenA)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.server.Handler().ServeHTTP(w, req)
	}()
	// A successful synchronous pipe write proves the first auth check passed.
	_, err := io.WriteString(writer, `{"unfreeze":true`)
	requireNetworkOK(t, err)
	g.request("POST", restoreEndpoint, `{"rotateAccessToken":"`+testTokenB+`"}`, testTokenA, "root", "", 204)
	_, err = io.WriteString(writer, "}")
	requireNetworkOK(t, err)
	requireNetworkOK(t, writer.Close())
	<-done
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("stale request returned %d", w.Code)
	}
	g.checkThaw("1")
	g.request("POST", "/unfreeze", "", testTokenB, "", "", 204)
	g.checkThaw("0")
}

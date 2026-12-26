package nodeagent

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestNodeAgentReadinessProbe(t *testing.T) {
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	root := t.TempDir()
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(root, "resources"), MemoryPoolBytes: 1 << 30,
	}, batchCPUs(4))
	mustOK(t, err)
	t.Cleanup(func() { _ = resources.Close() })

	device, helper := filepath.Join(root, "private-kvm"), filepath.Join(root, "private-helper")
	mustOK(t, os.WriteFile(device, nil, 0600))
	mustOK(t, os.WriteFile(helper, []byte("not actually runnable"), 0700))
	h := newHarnessConfig(t, resources, 12000, 12003)
	h.cfg.Conditions = &NodeConditionConfig{KVMDevicePath: device, CheckHelperBinary: true}
	h.cfg.Worker.Helper = helper
	h.engine.cfg = h.cfg.Worker
	svc, err := NewLocal(h.cfg, h.engine, resources)
	mustOK(t, err)
	a := svc.(*Agent)
	t.Cleanup(func() { _ = a.Close() })
	handler := a.Handler()
	waitBalloonCapacity(t, a)

	check := func(ready, workerOK, admission, kvm, helper bool) {
		t.Helper()
		assertVerboseProbe(t, handler, "/readyz?verbose", ready, map[string]bool{
			"worker": workerOK, "admission": admission, "kvm": kvm, "vmm_helper": helper,
		})
	}
	check(true, true, true, true, true)
	mustOK(t, os.Chmod(helper, 0600))
	check(false, true, true, true, false)
	mustOK(t, os.Chmod(helper, 0700))
	mustOK(t, os.Remove(device))
	check(false, true, true, false, true)
	mustOK(t, os.WriteFile(device, nil, 0600))

	fail := func() error { return errors.New("sensitive dependency detail") }
	a.SetConditionProbes(fail, nil)
	check(false, true, true, false, true)
	a.SetConditionProbes(nil, fail)
	check(false, true, true, true, false)
	a.SetConditionProbes(nil, nil)
	check(true, true, true, true, true)

	a.mu.Lock()
	a.egressAdmissionFence = "private fence detail"
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	check(false, true, false, true, false)
	a.mu.Lock()
	a.egressAdmissionFence = ""
	a.bootFencePending = true
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	check(false, true, false, true, true) // Controller verification is not a helper failure.
	a.mu.Lock()
	a.bootFencePending = false
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	check(true, true, true, true, true)

	dir, err := os.MkdirTemp("/tmp", "cg-ready-")
	mustOK(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "helper.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	mustOK(t, err)
	defer ln.Close()
	ln.SetUnlinkOnClose(false)
	t.Setenv(firecracker.HelperDaemonSocketEnv, socket)

	// In production only a root listener qualifies. Even when this test
	// runs unprivileged, it still verifies an attempted connection and EOF.
	rootPeer := os.Geteuid() == 0
	check(rootPeer, true, true, true, rootPeer)
	mustOK(t, ln.SetDeadline(time.Now().Add(time.Second)))
	conn, err := ln.AcceptUnix()
	mustOK(t, err)
	defer conn.Close()
	mustOK(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	var buf [1]byte
	if n, err := conn.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("readiness must close without sending a helper command: read %d bytes, %v", n, err)
	}

	mustOK(t, ln.Close())
	if fi, err := os.Lstat(socket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected stale socket at %s: %v", socket, err)
	}
	check(false, true, true, true, false)
	assertVerboseProbe(t, handler, "/livez?verbose", true, map[string]bool{"process": true})
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	check(true, true, true, true, true)

	mustOK(t, resources.Close())
	check(false, false, true, true, true)
	mustOK(t, a.Close())
	check(false, false, false, true, true)

	unexpected := func() error {
		t.Fatal("liveness ran a dependency check")
		return nil
	}
	a.SetConditionProbes(unexpected, unexpected)
	assertVerboseProbe(t, handler, "/livez?verbose", true, map[string]bool{"process": true})
}

func TestNodeAgentProbePreservesRouting(t *testing.T) {
	a := &Agent{}
	for _, tt := range []struct {
		name, method, path string
		headers            http.Header
	}{
		{name: "head", method: http.MethodHead, path: "/livez"},
		{name: "post", method: http.MethodPost, path: "/readyz?verbose"},
		{name: "escaped", method: http.MethodGet, path: "/%6civez"},
		{name: "trailing-slash", method: http.MethodGet, path: "/readyz/"},
		{name: "execution", method: http.MethodGet, path: "/v1/executions/sandbox/livez"},
		{name: "commands", method: http.MethodPost, path: "/v1/commands"},
		{name: "guest-selector", method: http.MethodGet, path: "/livez?verbose", headers: http.Header{"E2b-Sandbox-Id": {""}}},
		{name: "public-app", method: http.MethodGet, path: "/readyz", headers: http.Header{http.CanonicalHeaderKey(HeaderPublicApp): {"1"}}},
		{name: "tunnel", method: http.MethodGet, path: "/livez", headers: http.Header{
			"Connection": {"Upgrade"}, "Upgrade": {guestproxy.TCPTunnelUpgradeProtocol},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.headers != nil {
				r.Header = tt.headers
			}
			fallback := http.HandlerFunc(func(w http.ResponseWriter, got *http.Request) {
				if got != r {
					t.Fatal("wrapper replaced the delegated request")
				}
				w.WriteHeader(http.StatusForbidden)
			})
			w := httptest.NewRecorder()
			a.WithProbes(fallback).ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("probe intercepted fallback: status=%d body=%s", w.Code, w.Body)
			}
		})
	}
}

func TestWriteProbeFormats(t *testing.T) {
	for _, tt := range []struct {
		path   string
		checks map[string]bool
		status int
		body   string
	}{
		{"/livez", nil, http.StatusOK, "ok\n"},
		{"/readyz", map[string]bool{"worker": false}, http.StatusServiceUnavailable, "not ready\n"},
	} {
		w := httptest.NewRecorder()
		WriteProbe(w, httptest.NewRequest(http.MethodGet, tt.path, nil), tt.checks)
		if w.Code != tt.status || w.Body.String() != tt.body || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status=%d headers=%v body=%q", tt.path, w.Code, w.Header(), w.Body.String())
		}
	}
	assertVerboseProbe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteProbe(w, r, nil)
	}), "/livez?verbose", true, map[string]bool{})
}

func assertVerboseProbe(t *testing.T, h http.Handler, path string, ready bool, checks map[string]bool) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	wantStatus := http.StatusOK
	if !ready {
		wantStatus = http.StatusServiceUnavailable
	}
	if w.Code != wantStatus || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%s: status=%d want=%d headers=%v body=%s", path, w.Code, wantStatus, w.Header(), w.Body)
	}
	var got struct {
		Ready  bool            `json:"ready"`
		Checks map[string]bool `json:"checks"`
	}
	d := json.NewDecoder(w.Body)
	d.DisallowUnknownFields()
	mustOK(t, d.Decode(&got))
	if err := d.Decode(new(any)); err != io.EOF {
		t.Fatalf("%s: unexpected data after probe response: %v", path, err)
	}
	if got.Ready != ready || got.Checks == nil || !maps.Equal(got.Checks, checks) {
		t.Fatalf("%s: ready=%t checks=%v; want ready=%t checks=%v", path, got.Ready, got.Checks, ready, checks)
	}
}

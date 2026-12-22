package worker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func fcServeVsockHTTP(ln net.Listener) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	if line, err := r.ReadString('\n'); err != nil || line != "CONNECT 49983\n" {
		return fmt.Errorf("unexpected vsock handshake %q: %v", line, err)
	}
	if _, err := io.WriteString(conn, "OK 1024\n"); err != nil {
		return err
	}
	req, err := http.ReadRequest(r)
	if err != nil {
		return err
	}
	defer req.Body.Close()
	if req.Method != http.MethodGet || req.URL.Path != "/health" {
		return fmt.Errorf("unexpected request %s %s", req.Method, req.URL)
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nready")
	return err
}

type fcVsockListener struct{ net.Listener }

func (ln fcVsockListener) Accept() (net.Conn, error) {
	conn, err := ln.Listener.Accept()
	if err != nil {
		return nil, err
	}
	var hello [len("CONNECT 49983\n")]byte
	if _, err = io.ReadFull(conn, hello[:]); err == nil && string(hello[:]) == "CONNECT 49983\n" {
		if _, err = io.WriteString(conn, "OK 1234\n"); err == nil {
			return conn, nil
		}
	}
	conn.Close()
	return nil, fmt.Errorf("unexpected vsock handshake %q: %v", hello, err)
}

func TestFCVsockProvisionPauseAndRemove(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	fcMust(t, f.Remove(ctx, i))
	fcMust(t, os.Remove(os.Getenv("N1_CALLS")))
	f.validatedTemplate.Vsock = true
	f.jailStateDir = t.TempDir()
	path, err := firecracker.HostVsockUDSPath(f.jailStateDir, i.ID)
	fcMust(t, err)
	fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
	dir, err := os.Open(filepath.Dir(path))
	fcMust(t, err)
	defer dir.Close()
	ln, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path)))
	fcMust(t, err)
	var initialized, synced atomic.Bool
	i.EnvVars = map[string]string{"CELLGLEN_ROLLOUT_SEED": "3", "CELLGLEN_FIXED_CLOCK_UNIX": "1700000000"}
	i.Metadata = map[string]string{"cellglen.io/fixed-clock-unix": "1700000000"}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.Header().Set("X-Envd-Guest-Network", "native-v1")
		case "/init":
			var req struct {
				EnvVars      map[string]string
				GuestNetwork json.RawMessage
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.GuestNetwork != nil || req.EnvVars["CELLGLEN_ROLLOUT_SEED"] != "3" {
				t.Error("incorrect no-NIC guest initialization")
			}
			initialized.Store(true)
			w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
		case "/bootstrap/runtime-sync-v1":
			var req guestRuntimeSync
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !initialized.Load() || req.TimestampUnixNano != 1700000000000000000 {
				t.Error("fixed guest clock was not synchronized after init")
			}
			synced.Store(true)
		case "/files":
			w.WriteHeader(http.StatusOK)
			return
		case "/freeze":
			io.WriteString(w, `{"frozen":2,"failed":0,"notFrozen":0,"unobservable":0,"requested":2,"mode":"legacy"}`)
			return
		case "/unfreeze":
		default:
			t.Errorf("unexpected guest operation %s", r.URL)
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go srv.Serve(fcVsockListener{ln})
	defer srv.Close()
	tr := firecracker.NewSlotPeerHTTPTransport()
	tr.DisableKeepAlives = true
	f.configureGuestTransport(tr)
	f.w.client = &http.Client{Transport: tr, Timeout: 2 * time.Second}
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	if !synced.Load() || d.input.Vsock == nil || d.input.Vsock.GuestCID != 3 || d.input.Vsock.UDSPath != firecracker.JailVsockSock {
		t.Fatalf("vsock startup: %+v", d.input.Vsock)
	}
	first, err := f.VsockTransport(i.ID)
	fcMust(t, err)
	pause := SuspensionIntent{OperationKey: "pause", FreezeKey: "pause", Origin: "ready"}
	fcMust(t, f.PauseResident(ctx, i, pause))
	if _, err := first.DialContext(ctx, "tcp", "vsock:49983"); err == nil {
		t.Fatal("suspension retained the old vsock pool")
	}
	fcMust(t, f.ResumeResident(ctx, i, core.Storage{}, SuspensionIntent{OperationKey: "wake", FreezeKey: "pause", Origin: "paused"}))
	next, err := f.VsockTransport(i.ID)
	fcMust(t, err)
	if next == nil || next == first {
		t.Fatal("wake did not create an independent vsock pool")
	}
	fcMust(t, f.Remove(ctx, i))
	if _, err := next.DialContext(ctx, "tcp", "vsock:49983"); err == nil {
		t.Fatal("removal retained a dialable mux")
	}
	if _, err := os.Stat(os.Getenv("N1_CALLS")); !os.IsNotExist(err) {
		t.Fatal("vsock-only lifecycle invoked the network helper")
	}
}

func TestFirecrackerAirGappedVsock(t *testing.T) {
	policy, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	i := core.Instance{ID: "guest", StorageMode: "none", Egress: policy, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}, netByID: map[string]int{i.ID: 7}}
	if !f.AirGappedEligible(i) {
		t.Fatal("pure deny with only envd should be eligible")
	}
	for _, tc := range []struct {
		name      string
		cid, want uint32
	}{{"direct", 5, 5}, {"explicit", 11, 11}, {"per-jail", 0, firecracker.VsockMinGuestCID}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vsock.sock")
			ln, err := net.Listen("unix", path)
			fcMust(t, err)
			defer ln.Close()
			var tr *http.Transport
			var mux *firecracker.VsockMux
			opt := firecracker.WithVsockHandshakeTimeout(2 * time.Second)
			if tc.name == "direct" {
				tr, mux, err = NewVsockHTTPTransport(path, tc.cid, opt)
			} else {
				tr, mux, err = f.DialAirGappedVsockTransport(i, path, tc.cid, opt)
			}
			fcMust(t, err)
			defer mux.Close()
			done := make(chan error, 1)
			go func() { done <- fcServeVsockHTTP(ln) }()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				if addr := info.Conn.RemoteAddr(); addr != (firecracker.VsockAddr{CID: tc.want, Port: 49983}) {
					t.Errorf("unexpected vsock peer %v", addr)
				}
			}})
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, firecracker.VsockEnvdURL(0)+"/health", nil)
			fcMust(t, err)
			resp, err := tr.RoundTrip(req)
			fcMust(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			fcMust(t, err)
			fcMust(t, <-done)
			if resp.StatusCode != http.StatusOK || string(body) != "ready" {
				t.Fatalf("vsock response: %s %q", resp.Status, body)
			}
		})
	}

	allow, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allow}, egress.Request{Native: &egress.Selection{Mode: egress.Allow}})
	fcMust(t, err)
	broker, err := egress.Resolve(egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny, CredentialRoutes: []string{"route"}}, egress.Request{CredentialRoutes: []string{"route"}})
	fcMust(t, err)
	for name, instance := range map[string]core.Instance{
		"allow":      {Egress: allow},
		"storage":    {Egress: policy, StorageMode: "s3"},
		"guest port": {Egress: policy, Ports: []core.PortMapping{{GuestPort: 80}}},
		"broker":     {Egress: broker},
		"uncaptured": {},
	} {
		spec := f.AirGappedSpec(instance)
		ok, reason := firecracker.ClassifyAirGapped(spec)
		tr, mux, err := f.DialAirGappedVsockTransport(instance, "/vsock.sock", 0)
		if ok || f.AirGappedEligible(instance) || err == nil || !strings.Contains(err.Error(), reason) || tr != nil || mux != nil {
			t.Errorf("%s: expected refusal before slot lookup (%s), got %v", name, reason, err)
		}
		if instance.Egress.HasBroker() && len(spec.CredentialBrokerPorts) == 0 {
			t.Error("missing credential broker requirement")
		}
	}
	i.ID = "missing"
	if tr, mux, err := f.DialAirGappedVsockTransport(i, "/vsock.sock", 0); err == nil || tr != nil || mux != nil {
		t.Fatal("opened a transport without a slot reservation")
	}
	if tr, mux, err := NewVsockHTTPTransport("/vsock.sock", firecracker.VsockHostCID); err == nil || tr != nil || mux != nil {
		t.Fatal("accepted host CID as a guest")
	}
}

func TestFCSharedFSBothNetworkModes(t *testing.T) {
	home := t.TempDir()
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, jailStateDir: t.TempDir()}
	ctx := t.Context()
	specs := []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/workspace/shared"}}
	fcMust(t, f.startSharedFSForVM(ctx, "networked", nil))
	if err := f.startSharedFSForVM(ctx, "networked", specs); !errors.Is(err, sharedfs.ErrDisabled) {
		t.Fatalf("implicit grant: %v", err)
	}
	manager, err := sharedfs.NewManager(sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{{
		Name: "data", HostPath: t.TempDir(), MaxBytes: 1024,
	}}})
	fcMust(t, err)
	fcMust(t, f.SetSharedFSManager(manager))
	defer f.SetSharedFSManager(nil)
	if err := f.startSharedFSForVM(ctx, "../other", specs); err == nil {
		t.Fatal("accepted VM path traversal")
	}
	f.markVsockLocked("offline")
	connect := func(id string, ro bool) *sharedfs.Client {
		t.Helper()
		path, err := f.SharedFSUDSPath(id)
		fcMust(t, err)
		if want := filepath.Join(home, "vms", id, "sharedfs.sock"); path != want {
			t.Fatalf("host listener path = %s, want %s", path, want)
		}
		fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
		specs[0].ReadOnly = ro
		fcMust(t, f.startSharedFSForVM(ctx, id, specs))
		dir, err := os.Open(filepath.Dir(path))
		fcMust(t, err)
		defer dir.Close()
		conn, err := net.Dial("unix", fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path)))
		fcMust(t, err)
		c := sharedfs.NewClient(conn)
		t.Cleanup(func() { c.Close() })
		got, err := c.Hello("data")
		fcMust(t, err)
		if got != ro {
			t.Fatalf("read-only = %v for %s", got, id)
		}
		return c
	}
	a, b := connect("offline", false), connect("networked", true)
	if !f.usesVsock("offline") || f.usesVsock("networked") {
		t.Fatal("sharedfs changed the envd transport")
	}
	h, _, err := a.Create("shared", sharedfs.OpenFlagRdWr, 0600)
	fcMust(t, err)
	_, err = a.Write(h, 0, []byte("same export"))
	fcMust(t, err)
	fcMust(t, f.stopSharedFSForVM("offline"))
	fcMust(t, f.stopSharedFSForVM("offline"))
	if _, err := a.Statfs(); err == nil {
		t.Fatal("stopped VM retained a live session")
	}
	h, err = b.Open("shared", sharedfs.OpenFlagRdOnly)
	fcMust(t, err)
	data, err := b.Read(h, 0, 32)
	fcMust(t, err)
	if string(data) != "same export" {
		t.Fatalf("networked VM read %q", data)
	}
	fcMust(t, f.SetSharedFSManager(nil))
	if _, err := b.Statfs(); err == nil {
		t.Fatal("detached manager left a live session")
	}
	for _, id := range []string{"offline", "networked"} {
		path, err := f.SharedFSUDSPath(id)
		fcMust(t, err)
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("socket cleanup for %s: %v", id, err)
		}
	}
}

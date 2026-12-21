package worker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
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
	}{{"direct", 5, 5}, {"explicit", 11, 11}, {"slot", 0, 9}} {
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
		t.Fatal("derived CID without a slot reservation")
	}
	if tr, mux, err := NewVsockHTTPTransport("/vsock.sock", firecracker.VsockHostCID); err == nil || tr != nil || mux != nil {
		t.Fatal("accepted host CID as a guest")
	}
}

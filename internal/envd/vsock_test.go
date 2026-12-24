// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenListeners(t *testing.T) {
	const tcp = "127.0.0.1:0"
	if _, err := OpenListeners(tcp, 0, true); err == nil || err.Error() != "-vsock-only requires vsock port" {
		t.Fatalf("vsock-only without port: %v", err)
	}
	if _, err := OpenListeners(tcp, VsockPortAny, false); !errors.Is(err, ErrInvalidVsockPort) {
		t.Fatalf("wildcard vsock port: %v", err)
	}
	if _, err := OpenListeners("", 0, false); !errors.Is(err, errNoListeners) {
		t.Fatalf("no transports: %v", err)
	}
	listeners, err := OpenListeners(tcp, 0, false)
	if err != nil || len(listeners) != 1 || listeners[0].Addr().Network() != "tcp" {
		t.Fatalf("TCP only: %v, %v", listeners, err)
	}
	addr := listeners[0].Addr().String()
	port := uint32(listeners[0].Addr().(*net.TCPAddr).Port) + 1<<16
	listeners[0].Close()

	listeners, err = OpenListeners(addr, port, false)
	if err == nil {
		if len(listeners) != 2 || listeners[0].Addr().String() != addr || listeners[1].Addr().(VsockAddr).Port != port {
			t.Fatalf("TCP + vsock: %v", listeners)
		}
		listeners[0].Close()
		listeners[1].Close()
		only, err := OpenListeners("not a TCP address", port, true)
		if err != nil || len(only) != 1 || only[0].Addr().Network() != "vsock" {
			t.Fatalf("vsock only: %v, %v", only, err)
		}
		defer only[0].Close()
		if _, err := OpenListeners(addr, port, false); !errors.Is(err, unix.EADDRINUSE) {
			t.Fatalf("occupied vsock port: %v", err)
		}
	} else if !IsVsockUnsupported(err) && !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	// A failed second bind must release the first socket.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("TCP listener leaked after vsock failure: %v", err)
	}
	ln.Close()
}

func TestVsockFallback(t *testing.T) {
	_, missing := ProbeVsockDevice(filepath.Join(t.TempDir(), "vsock"))
	if !errors.Is(missing, os.ErrNotExist) || !errors.Is(missing, ErrVsockUnsupported) {
		t.Fatalf("missing device: %v", missing)
	}
	if _, err := ProbeVsockDevice("/dev/null"); !errors.Is(err, unix.ENOTTY) || IsVsockUnsupported(err) {
		t.Fatalf("unexpected ioctl failure: %v", err)
	}
	for _, tc := range []struct {
		err         error
		unsupported bool
	}{
		{unix.EAFNOSUPPORT, true}, {unix.EPROTONOSUPPORT, true}, {unix.ENOSYS, true},
		{unix.ENODEV, true}, {unix.ENXIO, true}, {ErrVsockUnsupported, true}, {missing, true},
		{unix.EADDRINUSE, false}, {unix.EACCES, false}, {unix.EPERM, false}, {unix.EMFILE, false},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			listen := func(port uint32) (net.Listener, error) {
				return listenVsockWith(VsockCIDAny, port, func(int, int, int) (int, error) { return -1, tc.err })
			}
			try := func(port uint32) (net.Listener, bool, error) {
				return tryListenVsockWith(port, listen)
			}
			if _, err := listen(DefaultVsockPort); !errors.Is(err, tc.err) || errors.Is(err, ErrVsockUnsupported) != tc.unsupported || IsVsockUnsupported(tc.err) != tc.unsupported {
				t.Fatalf("classification of %v: %v", tc.err, err)
			}
			ln, ok, err := try(DefaultVsockPort)
			if ln != nil || ok || (err == nil) != tc.unsupported || (!tc.unsupported && !errors.Is(err, tc.err)) {
				t.Fatalf("try: %v, %v, %v", ln, ok, err)
			}
			called := false
			ln, used, err := listenVsockOrFallbackWith(DefaultVsockPort, try, func() (net.Listener, error) {
				called = true
				return net.Listen("tcp4", "127.0.0.1:0")
			})
			if ln != nil {
				defer ln.Close()
			}
			if used || called != tc.unsupported {
				t.Fatalf("usedVsock=%v, fallback called=%v", used, called)
			}
			if tc.unsupported {
				if err != nil || ln == nil || ln.Addr().Network() != "tcp" {
					t.Fatalf("TCP fallback: %v, %v", ln, err)
				}
			} else if ln != nil || !errors.Is(err, tc.err) {
				t.Fatalf("lost real error: %v, %v", ln, err)
			}
		})
	}
	if ln, err := ListenVsockCID(1, 0); ln != nil || !errors.Is(err, ErrInvalidVsockPort) {
		t.Fatalf("listen on zero: %v, %v", ln, err)
	}
	if ln, ok, err := TryListenVsock(0); ln != nil || ok || !errors.Is(err, ErrInvalidVsockPort) {
		t.Fatalf("try zero: %v, %v, %v", ln, ok, err)
	}
	ln, used, err := ListenVsockOrFallback(0, func() (net.Listener, error) {
		t.Fatal("fallback invoked for invalid port")
		return nil, nil
	})
	if ln != nil || used || !errors.Is(err, ErrInvalidVsockPort) {
		t.Fatalf("fallback on zero: %v, %v, %v", ln, used, err)
	}
}

// Connect to the kernel's local transport, not a hypervisor or a TCP proxy.
func dialLocalVsock(port uint32) (net.Conn, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	peer := &unix.SockaddrVM{CID: unix.VMADDR_CID_LOCAL, Port: port}
	if err = unix.Connect(fd, peer); err == nil {
		err = unix.SetNonblock(fd, true)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	local, err := localVsockAddr(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &vsockConn{File: os.NewFile(uintptr(fd), "vsock-loopback"), local: local, remote: VsockAddr{peer.CID, port}}, nil
}

func TestVsockLinux(t *testing.T) {
	ln, err := ListenVsock(VsockPortAny)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			if IsVsockUnsupported(err) {
				t.Fatalf("permission error treated as unsupported: %v", err)
			}
			t.Skipf("AF_VSOCK access denied by runner: %v", err)
		}
		if !IsVsockUnsupported(err) || !errors.Is(err, ErrVsockUnsupported) {
			t.Fatalf("listen: %v", err)
		}
		if l, ok, err := TryListenVsock(VsockPortAny); l != nil || ok || err != nil {
			t.Fatalf("unsupported try: %v, %v, %v", l, ok, err)
		}
		l, used, err := ListenVsockOrFallback(VsockPortAny, func() (net.Listener, error) {
			return net.Listen("tcp4", "127.0.0.1:0")
		})
		if err != nil || used || l == nil || l.Addr().Network() != "tcp" {
			t.Fatalf("unsupported fallback: %v, %v, %v", l, used, err)
		}
		l.Close()
		t.Log("AF_VSOCK unsupported; verified TCP fallback")
		return
	}
	addr := ln.Addr().(VsockAddr)
	if addr.Network() != "vsock" || addr.Port == 0 || addr.Port == VsockPortAny || addr.String() != fmt.Sprintf("%d:%d", addr.CID, addr.Port) {
		ln.Close()
		t.Fatalf("kernel-assigned address: %v", addr)
	}
	t.Run("close wakes acceptors", func(t *testing.T) {
		const n = 4
		results := make(chan error, n)
		var ready sync.WaitGroup
		ready.Add(n)
		for range n {
			go func() {
				ready.Done()
				_, err := ln.Accept()
				results <- err
			}()
		}
		ready.Wait()
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		for range n {
			select {
			case err := <-results:
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("Accept after Close: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("blocked Accept did not wake")
			}
		}
	})

	ln, used, err := ListenVsockOrFallback(VsockPortAny, func() (net.Listener, error) {
		t.Fatal("fallback invoked on a vsock host")
		return nil, nil
	})
	if err != nil || !used || ln == nil {
		t.Fatalf("listen: %v, %v, %v", ln, used, err)
	}
	defer ln.Close()
	port := ln.Addr().(VsockAddr).Port
	client, err := dialLocalVsock(port)
	if err != nil {
		if IsVsockUnsupported(err) {
			t.Skipf("AF_VSOCK available without local transport: %v", err)
		}
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	t.Run("half close", func(t *testing.T) {
		c := server.(*vsockConn)
		if c.LocalAddr().(VsockAddr).Port != port || c.RemoteAddr().(VsockAddr).Port != client.LocalAddr().(VsockAddr).Port {
			t.Fatalf("accepted addresses: %v -> %v", c.RemoteAddr(), c.LocalAddr())
		}
		deadline := time.Now().Add(3 * time.Second)
		if err := client.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected read timeout, got %v", err)
		} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("expected net.Error timeout, got %T (%v)", err, err)
		}
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, "message"); err != nil {
			t.Fatal(err)
		}
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(client); err != nil || string(b) != "message" {
			t.Fatalf("read through EOF: %q, %v", b, err)
		}
		if _, err := io.WriteString(client, "ack"); err != nil {
			t.Fatal(err)
		}
		var b [3]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ack" {
			t.Fatalf("read after CloseWrite: %q, %v", b, err)
		}
		if err := c.CloseRead(); err != nil {
			t.Fatal(err)
		}
	})

	envd := NewServer(Config{IsNotFC: true})
	defer envd.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- envd.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve envd: %v", err)
		}
	}()
	for _, major := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP%d", major), func(t *testing.T) {
			tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return dialLocalVsock(port)
			}}
			if major == 2 {
				tr.Protocols = new(http.Protocols)
				tr.Protocols.SetUnencryptedHTTP2(true)
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, err := client.Get("http://vsock/health")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.ProtoMajor != major || resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-Envd-Version") != DefaultVersion {
				t.Fatalf("health: %s %s %v", resp.Proto, resp.Status, resp.Header)
			}
		})
	}
}

type singleConnListener struct {
	ch     chan net.Conn
	addr   net.Addr
	once   sync.Once
	closed chan struct{}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }

// Regression test for net/http connReader.abortPendingRead(): *os.File returns
// *fs.PathError (missing Temporary()), which fails err.(net.Error) and cancels
// the pooled HTTP/1.1 keep-alive connection unless vsockConn wraps errors in
// *net.OpError.
func TestVsockConnHTTP1KeepAliveReuse(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	serverConn := &vsockConn{
		File:   os.NewFile(uintptr(fds[0]), "vsock-srv"),
		local:  VsockAddr{CID: 3, Port: DefaultVsockPort},
		remote: VsockAddr{CID: 2, Port: 40001},
	}
	clientConn := &vsockConn{
		File:   os.NewFile(uintptr(fds[1]), "vsock-cli"),
		local:  VsockAddr{CID: 2, Port: 40001},
		remote: VsockAddr{CID: 3, Port: DefaultVsockPort},
	}
	defer clientConn.Close()

	// Verify deadline timeout implements net.Error directly.
	if err := serverConn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := serverConn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %T (%v)", err, err)
	}
	if err := serverConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	ln := &singleConnListener{
		ch:     make(chan net.Conn, 1),
		addr:   serverConn.local,
		closed: make(chan struct{}),
	}
	ln.ch <- serverConn

	guest := NewServer(Config{IsNotFC: true})
	defer guest.Close()
	guestHandler := guest.Handler()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/echo" {
			guestHandler.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Context().Err() != nil {
			http.Error(w, "context canceled", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		<-done
	}()

	var dials int
	tr := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials++
			if dials > 1 {
				return nil, errors.New("keep-alive connection was unexpectedly dropped")
			}
			return clientConn, nil
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	checkHealth := func(wantReady string) {
		t.Helper()
		resp, err := client.Get("http://vsock/health")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("vsock health: %s", resp.Status)
		}
		for name, want := range map[string]string{
			"X-Envd-Version": DefaultVersion, "X-Envd-Guest-Network": "native-v1", "X-Envd-Process-Env-Mode": "explicit-v1",
			"X-Envd-Init-Ready": wantReady,
		} {
			got := resp.Header.Values(name)
			if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
				t.Errorf("vsock health %s = %q, want %q", name, got, want)
			}
		}
	}
	checkHealth("init-ready-v1")
	resp, err := client.Post("http://vsock/init", "application/json", bytes.NewBufferString(`{"accessToken":"vsock-test-token"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Values("X-Envd-Init-Ready"); resp.StatusCode != http.StatusNoContent || len(got) != 1 || got[0] != "ready-v1" {
		t.Fatalf("vsock init status %d, readiness %q", resp.StatusCode, got)
	}
	checkHealth("")

	for i := range 10 {
		payload := fmt.Sprintf("keepalive-req-%d", i)
		resp, err := client.Post("http://vsock/echo", "text/plain", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(got) != payload {
			t.Fatalf("request %d: status=%d got=%q want=%q err=%v", i, resp.StatusCode, got, payload, err)
		}
	}
	if dials != 1 {
		t.Fatalf("expected 1 pooled keep-alive dial, got %d", dials)
	}
}

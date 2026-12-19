package worker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const testSlotOneEnvd = "10.200.0.3:49983"

// Network-independent envd fixtures begin with a slot already reserved.
func newTestPeerEngine(w *Worker, id string) *Firecracker {
	f := &Firecracker{w: w, netByID: map[string]int{id: 1}}
	w.guestAddr = f.directPeerEndpoint
	return f
}

func TestFirecrackerDirectPeerRecovery(t *testing.T) {
	w := &Worker{config: Config{Home: t.TempDir()}}
	if err := os.Mkdir(filepath.Join(w.config.Home, "networks"), 0700); err != nil {
		t.Fatal(err)
	}
	writer := &Firecracker{w: w}
	for _, id := range []string{"released", "held"} {
		if _, err := writer.reserveNetwork(id); err != nil {
			t.Fatal(err)
		}
	}
	reader := &Firecracker{w: w}
	want := netip.MustParseAddr("10.200.0.3")
	if got, err := reader.DirectPeerAddr("released"); err != nil || got != want {
		t.Fatalf("peer after restart = %s, %v; want %s", got, err, want)
	}
	if reader.netLoaded {
		t.Fatal("reading one slot marked all reservations as loaded")
	}
	if err := os.Remove(reader.netPath("released")); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.DirectPeerAddr("released"); err != nil || got != want {
		t.Fatalf("cached peer = %s, %v; want %s", got, err, want)
	}
	reader.releaseNetworkIndex("released", 1)
	if got, err := reader.DirectPeerAddr("released"); err == nil || got.IsValid() {
		t.Fatalf("released slot still resolves: %s, %v", got, err)
	}
	for _, tc := range []struct {
		id   string
		slot int
	}{{"replacement", 1}, {"new", 3}} {
		if got, err := reader.reserveNetwork(tc.id); err != nil || got.Index != tc.slot {
			t.Fatalf("reserve %s after partial lookup = %d, %v; want %d", tc.id, got.Index, err, tc.slot)
		}
	}
}

func TestFirecrackerConcurrentPeerLookupAndRelease(t *testing.T) {
	f := newTestPeerEngine(&Worker{config: Config{Home: t.TempDir()}}, "held")
	if err := os.Mkdir(filepath.Dir(f.netPath("moving")), 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.writeNetwork("moving", fcNetwork{Index: 2}); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var readers sync.WaitGroup
	want := netip.MustParseAddr("10.200.0.3")
	for range 16 {
		readers.Go(func() {
			<-start
			for range 64 {
				// Only the cached entry exists for held; moving starts cold.
				if peer, err := f.DirectPeerAddr("held"); err != nil || peer != want {
					t.Errorf("held peer = %v, %v", peer, err)
					return
				}
				if slot, err := f.slotForInstance("moving"); err != nil || (slot != 2 && slot != 3) {
					t.Errorf("moving slot = %d, %v", slot, err)
					return
				}
			}
		})
	}
	close(start)
	current := 2
	for n := range 16 {
		next := 3 - n%2
		if err := f.writeNetwork("moving", fcNetwork{Index: next}); err != nil {
			t.Error(err)
			break
		}
		f.releaseNetworkIndex("moving", current)
		current = next
		if slot, err := f.slotForInstance("moving"); err != nil || slot != next {
			t.Errorf("slot after release = %d, %v; want %d", slot, err, next)
			break
		}
	}
	readers.Wait()
	if err := os.Remove(f.netPath("moving")); err != nil {
		t.Fatal(err)
	}
	f.releaseNetworkIndex("moving", current)
	if got, err := f.DirectPeerAddr("moving"); err == nil || got.IsValid() {
		t.Fatalf("released peer still resolves: %v, %v", got, err)
	}
}

func TestFirecrackerDirectPeerRejectsInvalidRecord(t *testing.T) {
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
	if err := os.Mkdir(filepath.Dir(f.netPath("bad")), 0700); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{"{", `{"index":0}`, `{"index":-1}`, `{"index":32768}`} {
		if err := os.WriteFile(f.netPath("bad"), []byte(payload), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := f.DirectPeerAddr("bad"); err == nil || got.IsValid() {
			t.Errorf("invalid network record %q resolved to %s, %v", payload, got, err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.w.config.Home, "escape.json"), []byte(`{"index":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := f.DirectPeerAddr("../escape"); err == nil || got.IsValid() {
		t.Fatalf("invalid ID resolved to %s, %v", got, err)
	}
}

func TestGuestEnvdURL(t *testing.T) {
	i := core.Instance{ID: "envd", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	legacyWorker := &Worker{}
	f := newTestPeerEngine(&Worker{config: Config{Home: t.TempDir()}}, i.ID)
	if got, err := f.w.envdURL(i); err != nil || got != "http://"+testSlotOneEnvd {
		t.Fatalf("direct envd URL = %q, %v", got, err)
	}
	if got, err := legacyWorker.envdURL(i); err == nil || got != "" {
		t.Fatalf("direct instance resolved without peer support: %q, %v", got, err)
	}
	if got, err := f.directPeerEndpoint(i, 8080); err == nil || got.IsValid() {
		t.Fatalf("unpublished port resolved to %s, %v", got, err)
	}
	i.Ports[0].HostPort = 24983 // An instance accepted before the upgrade.
	if got, err := f.w.envdURL(i); err != nil || got != "http://"+testSlotOneEnvd {
		t.Fatalf("Firecracker did not ignore the legacy mapping: %q, %v", got, err)
	}
	if got, err := legacyWorker.envdURL(i); err != nil || got != "http://127.0.0.1:24983" {
		t.Fatalf("legacy envd URL = %q, %v", got, err)
	}
	i.ID = "no-peer"
	if got, err := f.w.envdURL(i); err == nil || got != "" {
		t.Fatalf("Firecracker fell back to the old proxy without a slot: %q, %v", got, err)
	}
}

func TestProvePortListenersDirectAndLegacy(t *testing.T) {
	for _, name := range []string{"direct", "legacy"} {
		t.Run(name, func(t *testing.T) {
			i := core.Instance{ID: "ready", Ports: []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}}
			listeners := make(map[int]*net.TCPListener, len(i.Ports))
			var unlisteningApp netip.AddrPort
			for n, port := range i.Ports {
				l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				if name == "direct" && port.GuestPort != core.EnvdPort {
					// Agent-mode sandboxes may start declared HTTP servers after create.
					unlisteningApp = l.Addr().(*net.TCPAddr).AddrPort()
					_ = l.Close()
					continue
				}
				defer l.Close()
				listeners[port.GuestPort] = l
				if name == "legacy" {
					i.Ports[n].HostPort = l.Addr().(*net.TCPAddr).Port
				}
			}
			w := &Worker{}
			if name == "direct" {
				w.guestAddr = func(_ core.Instance, port int) (netip.AddrPort, error) {
					if l, ok := listeners[port]; ok {
						return l.Addr().(*net.TCPAddr).AddrPort(), nil
					}
					if port == 8080 && unlisteningApp.IsValid() {
						return unlisteningApp, nil
					}
					return netip.AddrPort{}, errors.New("unpublished port")
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := w.provePortListeners(ctx, i, name == "legacy"); err != nil {
				t.Fatal(err)
			}
			for port, l := range listeners {
				deadline := time.Now().Add(time.Second)
				if err := l.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				c, err := l.AcceptTCP()
				if err != nil {
					t.Fatalf("readiness did not dial published port %d: %v", port, err)
				}
				defer c.Close()
				if err := c.SetReadDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if n, err := c.Read(b[:]); n != 0 || err != io.EOF {
					t.Fatalf("readiness did not close its probe connection for %d: n=%d err=%v", port, n, err)
				}
			}
		})
	}
}

func TestFreshDirectReadinessReusesEnvdProofOnly(t *testing.T) {
	w := &Worker{guestAddr: func(core.Instance, int) (netip.AddrPort, error) {
		t.Fatal("re-resolved a direct listener after successful /health and /init")
		return netip.AddrPort{}, nil
	}}
	i := core.Instance{Ports: []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := w.provePortListeners(ctx, i, true); err != nil {
		t.Fatal(err)
	}
	if err := w.provePortListeners(context.Background(), i, true); err == nil {
		t.Fatal("accepted unbounded readiness")
	}
	cancel()
	if err := w.provePortListeners(ctx, i, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("ignored cancellation: %v", err)
	}
	i.Ports = i.Ports[:1]
	if err := w.provePortListeners(ctx, i, true); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("skipped mapping validation: %v", err)
	}
}

func TestFirecrackerPortReadinessRequiresSlot(t *testing.T) {
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
	f.w.guestAddr = f.directPeerEndpoint
	i := core.Instance{ID: "absent", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := f.w.provePortListeners(ctx, i, false); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected lookup failure for missing slot, got %v", err)
	}
}

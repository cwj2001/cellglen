package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Only the kernel-facing operations are fake. Slot files, flocks, policy
// compilation, receipts and the daemon socket use the production paths.
type fakeSlotNetwork struct {
	mu     sync.Mutex
	next   uint64
	ns     map[int]uint64
	links  map[int]bool
	events []string
}

func newFakeSlotNetwork() *fakeSlotNetwork {
	return &fakeSlotNetwork{ns: make(map[int]uint64), links: make(map[int]bool)}
}

func (f *fakeSlotNetwork) event(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, name)
	return nil
}

func (f *fakeSlotNetwork) checkEvents(t *testing.T, want ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.events, want) {
		t.Fatalf("network events = %q, want %q", f.events, want)
	}
	f.events = nil
}

func (f *fakeSlotNetwork) ops() *netOps {
	return &netOps{
		netnsExists: func(n int) (bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.ns[n] != 0, nil
		},
		vethExists: func(n int) (bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.links[n], nil
		},
		netnsIdentity: func(n int) (uint64, uint64, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.ns[n] == 0 {
				return 0, 0, os.ErrNotExist
			}
			return 7, f.ns[n], nil
		},
		createHostVeth: func(n int, host string) (slotNetCreation, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.ns[n] != 0 || f.links[n] {
				return slotNetCreation{}, os.ErrExist
			}
			f.next++
			f.ns[n], f.links[n] = f.next, true
			f.events = append(f.events, fmt.Sprintf("create:%d", n))
			return slotNetCreation{netns: true, veth: true}, nil
		},
		deleteNetns: func(n int) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			delete(f.ns, n)
			f.events = append(f.events, fmt.Sprintf("delns:%d", n))
			return nil
		},
		deleteVeth: func(n int) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			delete(f.links, n)
			f.events = append(f.events, fmt.Sprintf("dellink:%d", n))
			return nil
		},
		setupBlankNS:      func(n int, host, peer string, uid int) error { return f.event("baseline") },
		configureHostIPv6: func(n int) error { return f.event("host6") },
		configureSlotNS: func(n int, warm bool, host, peer string, uid int, ipv6 bool, plan egress.RulesetPlan, nat namespaceNATIR) error {
			if _, err := lowerNamespaceIRNetlink(plan.IR, nat); err != nil {
				return err
			}
			return f.event(fmt.Sprintf("configure:warm=%t,ipv6=%t", warm, ipv6))
		},
		enableRouteLocalnet: func(n int) error { return f.event("localnet") },
		runHostNFT:          func(script string) error { return f.event(script) },
		computeDigest:       func(state, bool) (string, error) { return strings.Repeat("d", 64), nil },
		slotNFTRevision:     func(int, string) (uint32, error) { return 1, nil },
		hostAddresses: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		},
	}
}

func (f *fakeSlotNetwork) open(dir string) (*authority, error) {
	slots, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	cfg := testDaemonConfig(os.Geteuid())
	cfg.Slots = 8
	h := &authority{config: cfg, slots: slots, gid: os.Getegid(), bootID: "00112233-4455-6677-8899-aabbccddeeff",
		slotFileCheck: allowSlotFile, netOps: f.ops(), hostLocalChains: make(map[int]bool)}
	h.hostNATReady.Store(true) // startup has already reconciled the shared rule
	return h, nil
}

func slotNetworkFixture(t *testing.T) (*authority, *fakeSlotNetwork) {
	t.Helper()
	f := newFakeSlotNetwork()
	h, err := f.open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	return h, f
}

func testWarmPool(h *authority, watermark int) *netnsPool {
	h.netnsPool = newNetnsPool(h, func() (io.Closer, error) {
		return unprivLockPolicy(filepath.Join(h.slots.Name(), "policy"), false)
	}, watermark, time.Hour)
	return h.netnsPool
}

func TestWarmPoolWatermark(t *testing.T) {
	for _, tc := range []struct {
		slots int
		env   string
		want  int
	}{{1, "", 0}, {3, "", 1}, {15, "", 7}, {512, "", 256}, {1024, "", 256}, {1024, "400", 400},
		{8, "-1", 4}, {8, "invalid", 4}, {8, "5", 4}, {8, "99", 4}, {8, "0", 0}} {
		t.Setenv(warmPoolEnvVar, tc.env)
		if got := warmPoolWatermark(firecracker.JailConfig{Slots: tc.slots}); got != tc.want {
			t.Errorf("slots=%d env=%q: got %d, want %d", tc.slots, tc.env, got, tc.want)
		}
	}
	t.Setenv(warmPoolEnvVar, "")
	cfg := firecracker.JailConfig{Slots: 32, WarmPool: new(int)}
	if got := warmPoolWatermark(cfg); got != 0 {
		t.Fatalf("explicit JSON zero enabled pool: %d", got)
	}
	*cfg.WarmPool = 5
	if got := warmPoolWatermark(cfg); got != 5 {
		t.Fatalf("JSON warm pool: %d, want 5", got)
	}
	*cfg.WarmPool = 17
	if got := warmPoolWatermark(cfg); got != 16 {
		t.Fatalf("JSON warm pool exceeded slot bound: %d", got)
	}
	t.Setenv(warmPoolEnvVar, "3")
	if got := warmPoolWatermark(cfg); got != 3 {
		t.Fatalf("environment did not override JSON warm pool: %d", got)
	}
	t.Setenv(warmPoolEnvVar, "0")
	h, f := slotNetworkFixture(t)
	p := testWarmPool(h, warmPoolWatermark(h.config))
	p.Start()
	p.Notify()
	p.Close()
	f.checkEvents(t)
}

func TestWarmPoolRefillAndDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, f := slotNetworkFixture(t)
		h.config.Slots = 14
		if err := h.save(state{ID: "occupied", Index: 1}); err != nil {
			t.Fatal(err)
		}
		h.teardown = newAsyncTeardown(1, 1)
		defer h.teardown.Close(0)
		block := make(chan struct{})
		defer close(block)
		if err := h.teardown.Enqueue(2, func() error { <-block; return nil }, nil, nil); err != nil {
			t.Fatal(err)
		}
		f.ns[3], f.links[4] = 99, true
		p := testWarmPool(h, 2)
		p.Start()
		p.Start()
		synctest.Wait()
		f.checkEvents(t, "create:5", "baseline", "create:6", "baseline")
		if e, ok := p.Claim(5); !ok || e.slot != 5 || e.nsDev != 7 || e.nsIno != 1 {
			t.Fatalf("claim = %+v, %t", e, ok)
		}
		synctest.Wait()
		f.checkEvents(t, "create:7", "baseline")
		if p.Len() != 2 || !p.hasWarm(6) || !p.hasWarm(7) {
			t.Fatal("did not replenish the next free slot")
		}
		p.Close()
		p.Close()
		checkWarmDrainEvents(t, f, []int{6, 7})
		if !p.IsDrained() || p.Len() != 0 || f.ns[3] != 99 || !f.links[4] || f.ns[5] != 1 {
			t.Fatal("drain crossed custody or left warm entries")
		}
	})
}

func TestWarmPoolQuietWindowAndCursor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, f := slotNetworkFixture(t)
		h.config.Slots = 12
		p := testWarmPool(h, 4)
		p.Start()
		defer p.Close()
		synctest.Wait()
		f.checkEvents(t, "create:1", "baseline", "create:2", "baseline", "create:3", "baseline", "create:4", "baseline")

		// Keep the pool above its low watermark and let slot 5 be the latest request.
		endFirst := p.BeginUp(1)
		if _, ok := p.Claim(1); !ok {
			t.Fatal("slot 1 was not warm")
		}
		endUp := p.BeginUp(5)
		endFirst()
		p.Notify()
		synctest.Wait()
		f.checkEvents(t)
		time.Sleep(p.quietWindow)
		synctest.Wait()
		f.checkEvents(t)

		endUp()
		synctest.Wait()
		f.checkEvents(t)
		time.Sleep(p.quietWindow - time.Millisecond)
		synctest.Wait()
		f.checkEvents(t)
		time.Sleep(time.Millisecond)
		synctest.Wait()
		f.checkEvents(t, "create:6", "baseline")
	})
}

func TestWarmPoolRefillUnderPressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, f := slotNetworkFixture(t)
		h.config.Slots = 12
		p := testWarmPool(h, 4)
		p.Start()
		defer p.Close()
		synctest.Wait()
		f.checkEvents(t, "create:1", "baseline", "create:2", "baseline", "create:3", "baseline", "create:4", "baseline")

		var finish [13]func()
		for i := range finish {
			finish[i] = p.BeginUp(0)
		}
		for _, slot := range []int{1, 2, 3} {
			if _, ok := p.Claim(slot); !ok {
				t.Fatalf("slot %d was not warm", slot)
			}
		}
		p.Notify() // Force a pass above the pause threshold.
		synctest.Wait()
		f.checkEvents(t)
		finish[12]()
		p.Notify() // A pass at the threshold must also pause.
		synctest.Wait()
		f.checkEvents(t)

		finish[11]() // Crossing below 12 wakes refill while 11 net-ups remain.
		synctest.Wait()
		f.checkEvents(t, "create:5", "baseline") // Stop once depth reaches 2.

		if _, ok := p.Claim(4); !ok {
			t.Fatal("slot 4 was not warm")
		}
		synctest.Wait() // The claim itself wakes refill; no net-up has finished.
		f.checkEvents(t, "create:6", "baseline")
	})
}

func TestWarmPoolBusyRefillBudget(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	h.config.Slots = 80
	p := testWarmPool(h, 40)
	finish := p.BeginUp(0)
	defer finish()

	p.refillOnce()
	if got := p.Len(); got != 16 {
		t.Fatalf("first busy refill pass reached depth %d, want 16", got)
	}
	p.refillOnce()
	if got := p.Len(); got != 20 {
		t.Fatalf("second busy refill pass reached depth %d, want low watermark 20", got)
	}
}

func TestWarmPoolBusyMissCountsAgainstDeficit(t *testing.T) {
	h, f := slotNetworkFixture(t)
	f.ns[1] = 99 // The first candidate is occupied outside the warm pool.
	p := testWarmPool(h, 1)
	finish := p.BeginUp(0)
	defer finish()
	p.refillOnce()
	f.checkEvents(t)
	if f.ns[1] != 99 {
		t.Fatal("refill disturbed the existing namespace")
	}
	p.refillOnce()
	f.checkEvents(t, "create:2", "baseline")
}

func TestWarmPoolBusyMissPreservesForegroundCursor(t *testing.T) {
	h, f := slotNetworkFixture(t)
	f.ns[1] = 99
	p := testWarmPool(h, 1)
	finish := p.BeginUp(0)
	defer finish()
	exists := h.netOps.netnsExists
	h.netOps.netnsExists = func(n int) (bool, error) {
		if n == 1 {
			p.BeginUp(2)() // A newer request moves the cursor during the miss.
		}
		return exists(n)
	}
	p.refillOnce()
	f.checkEvents(t)
	p.refillOnce()
	f.checkEvents(t, "create:3", "baseline")
}

func TestWarmPoolRefillRechecksPressureBetweenSlots(t *testing.T) {
	h, f := slotNetworkFixture(t)
	p := testWarmPool(h, 4)
	setup := h.netOps.setupBlankNS
	h.netOps.setupBlankNS = func(n int, host, peer string, uid int) error {
		for range 12 {
			p.BeginUp(0) // A burst starts while the first namespace is in flight.
		}
		return setup(n, host, peer, uid)
	}
	p.refillOnce()
	f.checkEvents(t, "create:1", "baseline")
}

func TestWarmPoolBackoffAndIdle(t *testing.T) {
	h, f := slotNetworkFixture(t)
	p := testWarmPool(h, 1)
	attempts := 0
	lock := p.lockPolicy
	p.lockPolicy = func() (io.Closer, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("policy busy")
		}
		return lock()
	}
	p.refillOnce()
	if attempts != 1 || p.Len() != 0 {
		t.Fatal("policy contention did not stop refill")
	}
	setup := h.netOps.setupBlankNS
	h.netOps.setupBlankNS = func(int, string, string, int) error { return io.ErrUnexpectedEOF }
	p.refillOnce()
	f.checkEvents(t, "create:1", "delns:1", "dellink:1")
	h.netOps.setupBlankNS = setup
	p.refillOnce()
	p.refillOnce()
	if attempts != 3 || !p.hasWarm(1) {
		t.Fatalf("idle pool acquired policy lock or refill failed: %d attempts", attempts)
	}
}

func TestWarmPoolCloseDuringCreation(t *testing.T) {
	h, f := slotNetworkFixture(t)
	p := testWarmPool(h, 2)
	started, resume := make(chan struct{}), make(chan struct{})
	h.netOps.setupBlankNS = func(int, string, string, int) error {
		close(started)
		<-resume
		return nil
	}
	p.Start()
	<-started
	go p.Close()
	<-p.stop
	close(resume)
	p.Close()
	if !p.IsDrained() || p.Len() != 0 || len(f.ns)+len(f.links) != 0 {
		t.Fatal("refill published or leaked a namespace after close")
	}
}

func TestWarmPoolCloseRespectsClaimsAndCustody(t *testing.T) {
	h, f := slotNetworkFixture(t)
	p := testWarmPool(h, 3)
	p.refillOnce()
	unlock, err := h.lockSlot(1)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	f.ns[2] = 99
	if err := h.save(state{ID: "external", Index: 3}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	<-p.stop
	if got := p.preparedSlots(); got.Generation != p.generation || got.Slots == nil || len(got.Slots) != 0 {
		t.Fatalf("closed pool exposed hints during drain: %+v", got)
	}
	_, claimed := p.Claim(1)
	unlock()
	<-done
	if !claimed || p.Len() != 0 || f.ns[1] != 1 || f.ns[2] != 99 || f.ns[3] != 3 {
		t.Fatalf("drain lost a claim or destroyed an unowned namespace: %v", f.ns)
	}
}

func TestTryLockSlotSkipsBothKindsOfContention(t *testing.T) {
	h, f := slotNetworkFixture(t)
	other, err := f.open(h.slots.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	unlock, err := h.lockSlot(1)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for _, contender := range []*authority{h, other} {
		if release, ok, err := contender.tryLockSlot(1); release != nil || ok || err != nil {
			t.Fatalf("busy slot: acquired=%t err=%v", ok, err)
		}
	}
	unlock()
	release, ok, err := other.tryLockSlot(1)
	if err != nil || !ok {
		t.Fatalf("free slot: acquired=%t err=%v", ok, err)
	}
	release()
	release()
	if _, ok, err := h.tryLockSlot(0); ok || err == nil {
		t.Fatal("accepted invalid slot")
	}
}

func TestTeardownDetachesBatchBeforeCheckingLinks(t *testing.T) {
	q := newAsyncTeardown(1, 33)
	release := make(chan struct{})
	var detached, checked int
	for n := 1; n <= 33; n++ {
		err := q.Enqueue(n, func() error {
			<-release
			detached++
			if n == 33 && checked != 32 {
				t.Errorf("next batch began after only %d link checks", checked)
			}
			return nil
		}, func() error {
			if detached < 32 || !q.IsInFlight(n) {
				t.Errorf("slot %d checked after %d detaches or released early", n, detached)
			}
			checked++
			return nil
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	q.Close(0)
	if checked != 33 || q.IsInFlight(33) {
		t.Fatalf("incomplete teardown: %d links checked", checked)
	}
}

func TestTeardownBackpressureAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newAsyncTeardown(1, 1)
		defer q.Close(0)
		block := make(chan struct{})
		release := sync.OnceFunc(func() { close(block) })
		defer release()
		var finished []int
		for _, n := range []int{1, 2} {
			err := q.Enqueue(n, func() error { <-block; return nil }, nil, func(err error) {
				if err != nil {
					t.Errorf("successful slot %d completed with %v", n, err)
				}
				if q.IsInFlight(n) {
					t.Errorf("slot %d still in flight at completion", n)
				}
				finished = append(finished, n)
			})
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait() // One blocked worker and then one queued job.
		}
		inline := errors.New("inline failure")
		if err := q.Enqueue(3, func() error {
			if !q.IsInFlight(3) {
				t.Error("inline teardown not registered")
			}
			return inline
		}, nil, func(err error) {
			if err != inline {
				t.Errorf("inline teardown completed with %v, want %v", err, inline)
			}
			finished = append(finished, 3)
		}); err != inline || q.IsInFlight(3) || !slices.Equal(finished, []int{3}) {
			t.Fatalf("backpressure: err=%v, finished=%v", err, finished)
		}
		next := make(chan error, 1)
		go func() { next <- q.Enqueue(1, func() error { return inline }, nil, nil) }()
		synctest.Wait()
		if len(next) != 0 {
			t.Fatal("second teardown bypassed a pending teardown for the same slot")
		}
		q.Close(time.Second) // Bounded even while the worker is blocked.
		release()
		q.Close(0)
		if err := <-next; err != inline || !slices.Equal(finished, []int{3, 1, 2}) {
			t.Fatalf("drain: err=%v, finished=%v", err, finished)
		}
		for _, closed := range []*asyncTeardown{q, nil} {
			called := false
			err := closed.Enqueue(1, func() error { return inline }, nil, func(err error) { called = err == inline })
			if err != inline || !called || closed.IsInFlight(1) {
				t.Fatalf("synchronous teardown: err=%v, onDone=%t", err, called)
			}
		}
	})
}

func slotPlan(t *testing.T, h *authority, storage ...firecracker.StorageEndpoint) firecracker.NetworkPlan {
	t.Helper()
	inventory, err := h.listHostAddresses()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Storage: storage}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func upSlot(h *authority, id string, plan firecracker.NetworkPlan, out io.Writer) error {
	unlock, err := h.lockSlot(1)
	if err != nil {
		return err
	}
	defer unlock()
	return h.up(id, 1, nil, plan, out)
}

func downSlot(h *authority, id string) error {
	return h.withID(id, 1, func(s state) error { return h.down(s.ID, s.Index) })
}

func TestWarmUpAndFreshRefill(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("ipv6=%t", ipv6), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, f := slotNetworkFixture(t)
				h.config.Slots = 2
				h.config.Egress.Infrastructure = []egress.Rule{endpointRule("172.30.0.1", 8443), endpointRule("127.0.0.1", 8443)}
				if ipv6 {
					h.config.Egress.IPv6.Enabled = true
					h.config.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
				}
				h.teardown = newAsyncTeardown(1, 1)
				defer h.teardown.Close(0)
				p := testWarmPool(h, 1)
				p.Start()
				defer p.Close()
				synctest.Wait()
				f.checkEvents(t, "create:1", "baseline")
				plan := slotPlan(t, h, firecracker.StorageEndpoint{Address: "host", Port: 8443})
				var out bytes.Buffer
				if err := upSlot(h, "tenant", plan, &out); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				var result firecracker.NetworkResult
				if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Receipt.Validate() != nil || result.Guest.Validate(1, plan.Policy) != nil || result.Namespace != "cgvm-1" || result.Tap != "tap0" || result.GuestMAC != "06:00:ac:1e:00:02" {
					t.Fatalf("invalid network result: %s (%v)", out.Bytes(), err)
				}
				s, err := h.recordFor("tenant", 1)
				if err != nil || s.Receipt != result.Receipt || s.Receipt.NamespaceDevice != 7 || s.Receipt.NamespaceInode != 1 || p.Len() != 0 {
					t.Fatalf("bad claim or receipt: %+v, %v", s.Receipt, err)
				}
				want := []string{fmt.Sprintf("configure:warm=true,ipv6=%t", ipv6), "localnet", hostUpNFTScript(1, "cgv1", "10.200.0.2", []uint16{8443})}
				if ipv6 {
					want = append([]string{"host6"}, want...)
				}
				f.checkEvents(t, want...)
				// Down must destroy the claimed network before a virgin
				// namespace can replace it, without waiting for quiet.
				block := make(chan struct{})
				unblock := sync.OnceFunc(func() { close(block) })
				defer unblock()
				remove := h.netOps.deleteNetns
				h.netOps.deleteNetns = func(n int) error { <-block; return remove(n) }
				if err := downSlot(h, "tenant"); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				f.checkEvents(t, hostDownNFTScript(1))
				unblock()
				synctest.Wait()
				f.checkEvents(t, "delns:1", "dellink:1", "create:1", "baseline")
				if !p.hasWarm(1) || f.ns[1] == 0 || f.ns[1] == s.Receipt.NamespaceInode {
					t.Fatal("claimed network was reused or not replenished")
				}
			})
		})
	}
}

func TestWarmUpFallbackAndCustody(t *testing.T) {
	for _, tc := range []string{"vanished", "lost link", "foreign namespace", "foreign link", "duplicate id", "bad plan", "configure failed", "changed during up"} {
		t.Run(tc, func(t *testing.T) {
			h, f := slotNetworkFixture(t)
			p := testWarmPool(h, 1)
			p.refillOnce()
			f.checkEvents(t, "create:1", "baseline")
			plan := slotPlan(t, h)
			var wantErr string
			switch tc {
			case "vanished":
				delete(f.ns, 1)
				delete(f.links, 1)
			case "lost link":
				delete(f.links, 1)
			case "foreign namespace":
				f.ns[1] = 99
				if got := p.preparedSlots(); !slices.Equal(got.Slots, []int{1}) {
					t.Fatalf("prepared hints must not probe custody: %+v", got)
				}
				wantErr = "namespace already exists outside helper custody"
			case "foreign link":
				delete(f.ns, 1)
				wantErr = "veth already exists outside helper custody"
			case "duplicate id":
				if err := h.save(state{ID: "tenant", Index: 2}); err != nil {
					t.Fatal(err)
				}
				wantErr = "id already owns a slot"
			case "bad plan":
				plan.HostStoragePorts = []uint16{1234}
				wantErr = "storage translation exceeds captured policy"
			case "configure failed", "changed during up":
				wantErr = "network namespace identity mismatch"
				if tc == "configure failed" {
					wantErr = "configure failed"
				}
				h.netOps.configureSlotNS = func(int, bool, string, string, int, bool, egress.RulesetPlan, namespaceNATIR) error {
					if tc == "configure failed" {
						return errors.New("configure failed")
					}
					f.ns[1] = 99
					return nil
				}
			}
			err := upSlot(h, "tenant", plan, io.Discard)
			if (err == nil) != (wantErr == "") || err != nil && !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("up: %v, want %q", err, wantErr)
			}
			switch tc {
			case "vanished", "lost link":
				want := []string{"create:1", "configure:warm=false,ipv6=false", hostUpNFTScript(1, "cgv1", "10.200.0.2", nil)}
				if tc == "lost link" {
					want = append([]string{"delns:1"}, want...)
				}
				f.checkEvents(t, want...)
				s, err := h.recordFor("tenant", 1)
				if err != nil || s.Receipt.NamespaceInode != 2 {
					t.Fatalf("cold fallback: %+v, %v", s.Receipt, err)
				}
			case "bad plan":
				if !p.hasWarm(1) {
					t.Fatal("invalid input consumed a blank namespace")
				}
			case "duplicate id", "configure failed":
				if p.Len() != 0 || f.ns[1] != 0 || f.links[1] || !h.slotStateAbsent(1) {
					t.Fatal("failed up leaked a claimed network")
				}
			case "foreign link":
				f.checkEvents(t)
			default:
				if f.ns[1] != 99 || !f.links[1] {
					t.Fatal("touched a foreign network")
				}
			}
		})
	}
}

func TestWarmClaimProbeErrors(t *testing.T) {
	for _, step := range []string{"identity", "link", "cleanup"} {
		t.Run(step, func(t *testing.T) {
			h, f := slotNetworkFixture(t)
			p := testWarmPool(h, 1)
			p.refillOnce()
			failed := errors.New(step)
			switch step {
			case "identity":
				h.netOps.netnsIdentity = func(int) (uint64, uint64, error) { return 0, 0, failed }
			case "link":
				h.netOps.vethExists = func(int) (bool, error) { return false, failed }
			case "cleanup":
				delete(f.links, 1)
				h.netOps.deleteNetns = func(int) error { return failed }
			}
			if err := upSlot(h, "tenant", slotPlan(t, h), io.Discard); !errors.Is(err, failed) || !h.slotStateAbsent(1) || f.ns[1] != 1 {
				t.Fatalf("failed probe or cleanup allowed a cold create: %v", err)
			}
		})
	}
}

func TestCLIDownIsSynchronous(t *testing.T) {
	h, f := slotNetworkFixture(t)
	if err := upSlot(h, "cli", slotPlan(t, h), io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := downSlot(h, "cli"); err != nil {
		t.Fatal(err)
	}
	f.checkEvents(t, "create:1", "configure:warm=false,ipv6=false", hostUpNFTScript(1, "cgv1", "10.200.0.2", nil),
		"delns:1", "dellink:1", hostDownNFTScript(1))
	if !h.slotStateAbsent(1) {
		t.Fatal("CLI left slot state behind")
	}
}

func TestDaemonHostNATColdInitAndOrdinarySlots(t *testing.T) {
	h, f := slotNetworkFixture(t)
	h.teardown = newAsyncTeardown(1, 1)
	defer h.teardown.Close(0)
	h.hostNATReady.Store(false)
	run := h.netOps.runHostNFT
	h.netOps.runHostNFT = func(string) error { return io.ErrUnexpectedEOF }
	if err := h.ensureHostNATInitialized(true); !errors.Is(err, io.ErrUnexpectedEOF) || h.hostNATReady.Load() {
		t.Fatalf("failed initialization published readiness: %v", err)
	}
	h.netOps.runHostNFT = run
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if err := h.ensureHostNATInitialized(true); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	f.checkEvents(t, hostInitNFTScript())

	// An ordinary up/down must finish even while another slot holds a reader.
	plan := slotPlan(t, h)
	h.hostNFTMu.RLock()
	done := make(chan error, 1)
	go func() {
		if err := upSlot(h, "ordinary", plan, io.Discard); err != nil {
			done <- err
			return
		}
		done <- downSlot(h, "ordinary")
	}()
	select {
	case err := <-done:
		h.hostNFTMu.RUnlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		h.hostNFTMu.RUnlock()
		t.Fatalf("ordinary slot blocked on host NFT writer lock: %v", <-done)
	}
	h.teardown.WaitSlot(1)
	f.checkEvents(t, "create:1", "configure:warm=false,ipv6=false", "delns:1", "dellink:1")
}

func TestDaemonHostLocalChainTracking(t *testing.T) {
	h, f := slotNetworkFixture(t)
	h.teardown = newAsyncTeardown(1, 1)
	defer h.teardown.Close(0)
	local := state{Index: 1, HostStoragePorts: []uint16{8443}}
	plain := state{Index: 1}
	for _, down := range []bool{true, false} {
		if err := h.upHostNAT(true, local, "10.200.0.2"); err != nil {
			t.Fatal(err)
		}
		f.checkEvents(t, hostUpNFTScript(1, "cgv1", "10.200.0.2", local.HostStoragePorts))
		if down {
			if err := h.downHostNAT(true, plain); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, hostDownNFTScript(1))
		} else {
			if err := h.upHostNAT(true, plain, "10.200.0.2"); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, hostUpNFTScript(1, "cgv1", "10.200.0.2", nil))
		}
		if err := h.downHostNAT(true, plain); err != nil {
			t.Fatal(err)
		}
		f.checkEvents(t)
	}
	// A custody record with ports requires cleanup even without a map entry.
	if err := h.downHostNAT(true, local); err != nil {
		t.Fatal(err)
	}
	f.checkEvents(t, hostDownNFTScript(1))
}

func TestAsyncDownAndImmediateUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, f := slotNetworkFixture(t)
		h.teardown = newAsyncTeardown(1, 1)
		defer h.teardown.Close(0)
		h.config.Egress.Infrastructure = []egress.Rule{endpointRule("172.30.0.1", 8443), endpointRule("127.0.0.1", 8443)}
		local := slotPlan(t, h, firecracker.StorageEndpoint{Address: "host", Port: 8443})
		plan := slotPlan(t, h)
		if err := upSlot(h, "first", local, io.Discard); err != nil {
			t.Fatal(err)
		}
		f.checkEvents(t, "create:1", "configure:warm=false,ipv6=false", "localnet", hostUpNFTScript(1, "cgv1", "10.200.0.2", local.HostStoragePorts))
		hostNFT := h.netOps.runHostNFT
		h.netOps.runHostNFT = func(string) error { return io.ErrUnexpectedEOF }
		if err := downSlot(h, "first"); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("NAT failure: %v", err)
		}
		if _, err := h.load(1); err != nil || h.teardown.IsInFlight(1) {
			t.Fatalf("lost custody on failed NAT removal: %v", err)
		}
		h.netOps.runHostNFT = hostNFT
		block := make(chan struct{})
		release := sync.OnceFunc(func() { close(block) })
		defer release()
		remove := h.netOps.deleteNetns
		h.netOps.deleteNetns = func(n int) error { <-block; return remove(n) }
		if err := downSlot(h, "first"); err != nil {
			t.Fatal(err)
		}
		if _, err := h.load(1); !errors.Is(err, os.ErrNotExist) || !h.teardown.IsInFlight(1) {
			t.Fatalf("slot not freed while deletion pending: %v", err)
		}
		f.checkEvents(t, hostDownNFTScript(1))
		up := make(chan error, 1)
		go func() { up <- upSlot(h, "second", plan, io.Discard) }()
		synctest.Wait()
		if len(up) != 0 {
			t.Fatal("up returned before previous network was destroyed")
		}
		release()
		if err := <-up; err != nil {
			t.Fatal(err)
		}
		f.checkEvents(t, "delns:1", "dellink:1", "create:1", "configure:warm=false,ipv6=false")
	})
}

type trackedPolicyLock struct {
	io.Closer
	active *atomic.Int32
}

func (l trackedPolicyLock) Close() error {
	err := l.Closer.Close()
	l.active.Add(-1)
	return err
}

func waitForNetwork(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for network lifecycle transition")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDaemonWarmPoolReloadAndShutdown(t *testing.T) {
	t.Setenv(warmPoolEnvVar, "2")
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":1}`))
	slots := t.TempDir()
	f := newFakeSlotNetwork()
	d := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	d.peerCred = testDaemonNodePeer
	d.warmPoolEnabled, d.warmPoolInterval = true, time.Hour
	d.chownSocket = nil
	var active atomic.Int32
	d.lockPolicy = func(path string) (io.Closer, error) {
		lock, err := unprivLockPolicy(path, false)
		if err != nil {
			return nil, err
		}
		active.Add(1)
		return trackedPolicyLock{lock, &active}, nil
	}
	allowDelete := make(chan struct{}, 2)
	d.openAuth = func(*pidfdReaper) (*authority, error) {
		h, err := f.open(slots)
		if err != nil {
			return nil, err
		}
		h.config.NodeUID = testDaemonNodeUID()
		remove := h.netOps.deleteNetns
		h.netOps.deleteNetns = func(n int) error {
			if n == 3 {
				<-allowDelete
			}
			return remove(n)
		}
		return h, nil
	}
	ln, dev, ino, err := bindDaemonSocket(d.socketPath, os.Getegid(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer unlinkOwnedSocket(d.socketPath, dev, ino)
	d.teardown = newAsyncTeardown(1, 2)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := d.serve(ctx, ln); err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	defer func() { cancel(); close(allowDelete); <-stopped }()
	rpc := func(verb string, args []string, input []byte) {
		t.Helper()
		resp, out, err := rawDaemonRPC(d.socketPath, verb, args, input)
		if err != nil || !resp.OK || verb == "list" && strings.TrimSpace(string(out)) != "[]" {
			t.Fatalf("%s: %+v %q, %v", verb, resp, out, err)
		}
	}
	populated := func() *authority {
		t.Helper()
		d.mu.Lock()
		h := d.cached.auth
		d.mu.Unlock()
		p := h.netnsPool
		waitForNetwork(t, func() bool { return p.Len() == 2 && active.Load() == 0 })
		if !p.hasWarm(1) || !p.hasWarm(2) {
			t.Fatal("pool did not warm lowest slots")
		}
		entries, err := os.ReadDir(slots)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".lock") {
				t.Fatalf("warm slot left a custody record: %s", e.Name())
			}
		}
		return h
	}
	rpc("list", nil, nil)
	h := populated()
	f.checkEvents(t, "create:1", "baseline", "create:2", "baseline")
	lock, err := unprivLockPolicy(policyPath, true)
	if err != nil {
		t.Fatalf("idle pool blocked policy-apply: %v", err)
	}
	atomicWriteFile(t, policyPath, []byte(`{"gen":2}`))
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	rpc("list", nil, nil)
	if !h.netnsPool.IsDrained() {
		t.Fatal("new policy published before old pool drained")
	}
	h = populated()
	checkWarmDrainEvents(t, f, []int{1, 2}, "create:1", "baseline", "create:2", "baseline")

	// Keep slot 3's async deletion pending through both types of eviction.
	args := []string{"--id", "tenant", "--slot", "3"}
	input, err := json.Marshal(slotPlan(t, h))
	if err != nil {
		t.Fatal(err)
	}
	for _, shutdown := range []bool{false, true} {
		rpc("net-up", args, input)
		rpc("net-down", args, nil)
		rpc("list", nil, nil)
		done := stopped
		if shutdown {
			cancel()
		} else {
			done = make(chan struct{})
			go func() { d.reloadOnSIGHUP(); close(done) }()
		}
		waitForNetwork(t, h.netnsPool.IsDrained)
		if _, err := h.slots.Stat(); err != nil || !d.teardown.IsInFlight(3) {
			t.Fatalf("authority closed before teardown finished: %v", err)
		}
		allowDelete <- struct{}{}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("eviction did not complete")
		}
		if _, err := h.slots.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("retired authority left slots open: %v", err)
		}
		if !shutdown {
			h = populated()
		}
	}
	if len(f.ns)+len(f.links) != 0 || d.teardown.IsInFlight(3) {
		t.Fatalf("shutdown left namespaces=%v links=%v", f.ns, f.links)
	}
	if err := d.teardown.Enqueue(3, func() error { return io.ErrClosedPipe }, nil, nil); err != io.ErrClosedPipe {
		t.Fatal("shutdown left the teardown queue open")
	}
}

func TestBlankSlotFailureRemovesPartialNetwork(t *testing.T) {
	for _, step := range []string{"host configuration", "baseline", "identity"} {
		t.Run(step, func(t *testing.T) {
			h, f := slotNetworkFixture(t)
			failed := errors.New(step)
			switch step {
			case "host configuration":
				create := h.netOps.createHostVeth
				h.netOps.createHostVeth = func(n int, host string) (slotNetCreation, error) {
					created, err := create(n, host)
					return created, errors.Join(err, failed)
				}
			case "baseline":
				h.netOps.setupBlankNS = func(int, string, string, int) error { return failed }
			case "identity":
				h.netOps.netnsIdentity = func(int) (uint64, uint64, error) { return 0, 0, failed }
			}
			if _, _, err := h.createBlankSlotNet(1); !errors.Is(err, failed) || len(f.ns)+len(f.links) != 0 {
				t.Fatalf("creation error=%v, leftover namespaces=%v links=%v", err, f.ns, f.links)
			}
		})
	}
}

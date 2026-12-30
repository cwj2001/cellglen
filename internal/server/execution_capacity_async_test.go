package server

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

// A reservation is visible to placement before its SQLite batch commits. Hold
// replies at that boundary so the test controls which siblings a hint covers.
type capacityBurstOwner struct {
	*e2bCompatMockService
	limit, maxQueued int
	calls            atomic.Int32
	commit           chan struct{}
}

func (b *capacityBurstOwner) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	if calls := int(b.calls.Add(1)); calls > b.limit || q.Async && calls > b.maxQueued {
		return core.Instance{}, &nodeagent.Error{Code: "node_capacity", Cleaned: true}
	}
	<-b.commit
	if q.Async {
		return core.Instance{ID: q.ID, TemplateID: q.TemplateID, State: "queued", Owner: b.owner}, nil
	}
	return b.e2bCompatMockService.Create(ctx, q)
}

func (b *capacityBurstOwner) report(d *executionRouter, n *executionNode) {
	queued := int64(b.calls.Load())
	v := n.placement.info.Capacity.Values
	d.acceptPlacementHint(n, &nodeagent.PlacementCapacityHint{
		ResourceEpoch: n.placement.epoch, ResourceSequence: n.placement.sequence + 1, PolicyVersion: n.policyVersion,
		CreateGateOpen: queued < int64(b.limit), AvailableSlots: b.limit - int(queued), Waiting: queued,
		AvailableCPUMilli: max(0, *v.CapacityCPUMilli-queued*1000), AvailableMemoryBytes: *v.MemoryPoolBytes - queued*(128<<20),
	}, 0)
}

func capacityBurstController(t *testing.T, owners [2]*capacityBurstOwner, p2c bool) *controllerHTTPFixture {
	t.Helper()
	d, nodes := capacityTestRouter(t, 2)
	d.p2cDraw = func(int) int { return 0 }
	for i, n := range nodes {
		b := owners[i]
		if b.e2bCompatMockService == nil {
			b.e2bCompatMockService = &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}
		}
		if b.maxQueued == 0 {
			b.maxQueued = b.limit
		}
		n.service = b
		n.config.MaxInstances, n.info.MaxInstances = b.limit, b.limit
		n.config.PortMax = n.config.PortMin + b.limit - 1
		n.info.PortMax = n.config.PortMax
		capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
			*info.Placement.CreateGate.AvailableSlots = b.limit
			v := info.Placement.Capacity.Values
			*v.CapacityCPUMilli, *v.AvailableCPUMilli = 16000<<i, 16000<<i
			*v.MemoryPoolBytes, *v.AvailableMemoryBytes = 128<<30, 128<<30
			v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", b.maxQueued
		})
	}
	cfg := Config{PlacementProfile: "capacity-v1", PlacementP2C: p2c, TemplateID: "test", DefaultStorageMode: "none", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60}
	s := &Server{sandboxGateway: &sandboxGateway{router: d, cfg: cfg, apiKeyHash: sha256.Sum256([]byte("test-key"))}}
	s.handler = s.routes()
	return &controllerHTTPFixture{app: s, key: "test-key"}
}

func runCapacityBurst(t *testing.T, f *controllerHTTPFixture, count int, async bool, first int) (int, int) {
	t.Helper()
	d := f.app.router
	var owners [2]*capacityBurstOwner
	var before int
	for i, n := range d.placementOwners {
		owners[i] = n.service.(*capacityBurstOwner)
		owners[i].commit = make(chan struct{}, count)
		before += int(owners[i].calls.Load())
	}
	results := make(chan int, count)
	submit := func(size int) {
		for i := range size {
			go func() {
				path, prefer := "/v2/sandboxes", ""
				if async {
					if i%2 == 0 {
						prefer = "respond-async"
					} else {
						path += "?async=true"
					}
				}
				results <- submitAsync(f, path, prefer, "", `{}`).Code
			}()
		}
		synctest.Wait()
	}
	if first >= 0 {
		// One node reports mid-batch while its peer still advertises idle CPU.
		// Only half of the reflected RPCs return before more creates arrive.
		for i, size := range []int{count / 4, count / 2} {
			submit(size)
			index := (first + i) % 2
			b, n := owners[index], d.placementOwners[index]
			b.report(d, n)
			committed := n.outstanding / 2
			for range committed {
				b.commit <- struct{}{}
			}
			synctest.Wait()
			if n.waitingBaseline != int64(committed) || n.asyncOutstanding != n.outstanding {
				t.Errorf("%s: committed=%d, baseline=%d, pending=%d of %d", n.config.ID, committed, n.waitingBaseline, n.asyncOutstanding, n.outstanding)
			}
		}
		submit(count - count/4 - count/2)
	} else {
		submit(count)
	}
	for _, b := range owners {
		close(b.commit)
	}
	want := http.StatusCreated
	if async {
		want = http.StatusAccepted
	}
	for range count {
		if status := <-results; status != want {
			t.Fatalf("burst returned HTTP %d, want %d", status, want)
		}
	}
	small, large := int(owners[0].calls.Load()), int(owners[1].calls.Load())
	if small+large != before+count || small > owners[0].limit || large > owners[1].limit {
		t.Fatalf("%d prior + %d creates: attempts %d:%d, want no spillover", before, count, small, large)
	}
	checkCapacityBurstDrained(t, d)
	return small, large
}

func checkCapacityBurstDrained(t *testing.T, d *executionRouter) {
	t.Helper()
	if len(d.selections) != 0 || len(d.selectionIndex) != 0 {
		t.Fatal("burst retained selection tokens")
	}
	for _, n := range d.placementOwners {
		if n.outstanding != 0 || n.asyncOutstanding != 0 || n.outstandingDemand != (selectionDemandTotals{}) || n.asyncOutstandingDemand != (selectionDemandTotals{}) {
			t.Fatalf("%s retained selection counts or demand after the burst", n.config.ID)
		}
	}
}

func TestCapacityCreateBursts(t *testing.T) {
	for _, count := range []int{64, 128, 256, 512, 1000} {
		for _, tc := range []struct {
			name       string
			async, p2c bool
			first      int
		}{
			{"sync", false, true, -1},
			{"async/small-first", true, false, 0},
			{"async/large-first", true, false, 1},
			{"async/p2c/small-first", true, true, 0},
			{"async/p2c/large-first", true, true, 1},
		} {
			t.Run(fmt.Sprintf("c=%d/%s", count, tc.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					owners := [2]*capacityBurstOwner{{limit: 400}, {limit: 800}}
					small, large := runCapacityBurst(t, capacityBurstController(t, owners, tc.p2c), count, tc.async, tc.first)
					if large < 2*small-2 || large > 2*small+2 {
						t.Fatalf("burst distribution %d:%d, want approximately 1:2", small, large)
					}
				})
			})
		}
	}
}

func TestCapacityAsyncQueueLimitBeforeCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owners := [2]*capacityBurstOwner{{limit: 400, maxQueued: 1}, {limit: 800}}
		f := capacityBurstController(t, owners, true)
		// Hold every commit: the first owner's 16 idle cores cannot admit
		// another async request once its single queue entry is reserved.
		small, large := runCapacityBurst(t, f, 48, true, -1)
		if small != 1 || large != 47 {
			t.Fatalf("async attempts %d:%d, want 1:47", small, large)
		}
	})
}

func TestCapacityAsyncPriorQueueAndSaturation(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(fmt.Sprintf("second-controller=%t", foreign), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				owners := [2]*capacityBurstOwner{{limit: 400}, {limit: 800}}
				f := capacityBurstController(t, owners, true)
				if small, large := runCapacityBurst(t, f, 900, true, -1); small != 300 || large != 600 {
					t.Fatalf("prior queue %d:%d, want 300:600", small, large)
				}
				if foreign {
					f = capacityBurstController(t, owners, false)
				}
				// Neither prior queue is smaller than the entire second wave.
				// No second-wave selection is reflected in these hints.
				for i, n := range f.app.router.placementOwners {
					owners[i].report(f.app.router, n)
				}
				runCapacityBurst(t, f, 300, true, -1)
				// Still advertising the old positive gate: both owners now refuse.
				w := submitAsync(f, "/v2/sandboxes", "respond-async", "", `{}`)
				if w.Code != 503 || w.Header().Get("Retry-After") != "1" || owners[0].calls.Load() != 401 || owners[1].calls.Load() != 801 {
					t.Fatalf("saturation: HTTP %d %v, attempts %d:%d", w.Code, w.Header(), owners[0].calls.Load(), owners[1].calls.Load())
				}
				for _, n := range f.app.router.placementOwners {
					if n.asyncOutstanding != 0 || n.waitingBaseline != n.placement.hint.Waiting {
						t.Fatalf("%s: refusal changed the prior queue or leaked a selection", n.config.ID)
					}
				}
			})
		})
	}
}

func TestCapacityConcurrentControllersShareQueueHints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		commit := make(chan struct{})
		owners := [2]*capacityBurstOwner{{limit: 400, commit: commit}, {limit: 800, commit: commit}}
		controllers := []*controllerHTTPFixture{capacityBurstController(t, owners, true), capacityBurstController(t, owners, false)}
		const batch = 240
		results := make(chan int, 4*batch)
		submit := func() {
			for range batch {
				for _, f := range controllers {
					go func() { results <- submitAsync(f, "/v2/sandboxes?async=true", "", "", `{}`).Code }()
				}
			}
			synctest.Wait()
		}

		submit()
		// Both controllers have live RPCs on both owners. The same aggregate
		// hint covers all local siblings but must still count the peer's queue.
		r := capacityRequest{templateID: "test", async: true, storage: placementStorage{Mode: "none"}}
		for _, f := range controllers {
			d := f.app.router
			for i, n := range d.placementOwners {
				owners[i].report(d, n)
				queued := int(owners[i].calls.Load())
				rank, ok := d.rankCapacity(n, &r, time.Now())
				if !ok || n.asyncOutstanding == 0 || n.asyncOutstanding >= queued || rank.startup.inFlight != uint64(queued+1) {
					t.Errorf("%s: local=%d shared=%d startup=%+v", n.config.ID, n.asyncOutstanding, queued, rank.startup)
				}
			}
		}
		submit()
		close(commit)
		for range 4 * batch {
			if status := <-results; status != http.StatusAccepted {
				t.Fatalf("concurrent create returned HTTP %d", status)
			}
		}
		small, large := owners[0].calls.Load(), owners[1].calls.Load()
		if small+large != 4*batch || small > 400 || large > 800 {
			t.Fatalf("concurrent attempts %d:%d exceeded the burst or owner limits", small, large)
		}
		for _, f := range controllers {
			checkCapacityBurstDrained(t, f.app.router)
		}
	})
}

func TestCapacityProjectedInstanceAndQueueSlots(t *testing.T) {
	for _, mode := range []string{"reject", "queue"} {
		for _, async := range []bool{false, true} {
			for _, p2c := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/async=%t/p2c=%t", mode, async, p2c), func(t *testing.T) {
					checkCapacityProjectedSlots(t, mode, async, p2c)
				})
			}
		}
	}
}

func checkCapacityProjectedSlots(t *testing.T, mode string, async, p2c bool) {
	t.Helper()
	d, nodes := capacityTestRouter(t, 2)
	capacityObserve(t, d, nodes[0], func(info *nodeagent.NodeInfo) {
		*info.Placement.CreateGate.AvailableSlots = 2
		if mode == "queue" {
			*info.Placement.CreateGate.AvailableSlots = 8
			v := info.Placement.Capacity.Values
			v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 3
			*v.Waiting, *v.AvailableCPUMilli = 2, 1000 // one queue entry, plus one immediate start for sync only
		}
	})
	capacityObserve(t, d, nodes[1], func(info *nodeagent.NodeInfo) {
		*info.Placement.CreateGate.AvailableSlots = 8
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 8
		*v.AvailableCPUMilli, *v.AvailableMemoryBytes = 0, 128<<20
	})
	// Only the slot tier can move a selection to the RAM-pressured peer.
	wantOwners := []int{1, 0, 0, 1}
	if mode == "queue" && async {
		wantOwners = []int{1, 0, 1}
	}
	for i, want := range wantOwners {
		r := capacityRequest{templateID: "test", async: async, p2c: p2c, storage: placementStorage{Mode: "none"}}
		if i == 0 {
			r.labels = labelScores{nodes[1]: 1}
		}
		got, complete, err := d.capacityCandidate(t.Context(), &r)
		if err != nil || got != nodes[want] {
			t.Fatalf("selection %d: got %p, %v; want %s", i, got, err, nodes[want].config.ID)
		}
		defer complete()
	}
}

func TestCapacityQueueFitsEffectiveStartupCPUCeiling(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	r := capacityRequest{templateID: "test", async: true, storage: placementStorage{Mode: "none"}}
	for _, ceiling := range []int64{0, 999, 1000} {
		capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
			info.Heartbeat.CPUCapacityMilli = 8000
			v := info.Placement.Capacity.Values
			v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 8
			*v.CapacityCPUMilli, *v.AvailableCPUMilli = ceiling, 0
			*v.ClaimedCPUMilli, *v.ActiveStartupClaims = 1000, 1
		})
		rank, ok := d.rankCapacity(n, &r, time.Now())
		want := ceiling == 1000
		if ok != want || ok && (rank.immediateCPU || rank.startup.slots != 1) {
			t.Fatalf("ceiling=%d: got queue fit=%t, rank=%+v; want fit=%t", ceiling, ok, rank, want)
		}
	}
}

func TestCapacityHintUpdatesQueueStartupCPUCeiling(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	r := capacityRequest{templateID: "test", async: true, storage: placementStorage{Mode: "none"}}
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 8
		*v.CapacityCPUMilli, *v.AvailableCPUMilli = 2000, 0
	})
	hint := func(ceiling *int64, available int64, wantAccepted bool) {
		t.Helper()
		sequence := n.placement.sequence + 1
		d.acceptPlacementHint(n, &nodeagent.PlacementCapacityHint{
			ResourceEpoch: n.placement.epoch, ResourceSequence: sequence, PolicyVersion: n.policyVersion,
			CreateGateOpen: true, AvailableSlots: 1, CapacityCPUMilli: ceiling, AvailableCPUMilli: available,
			AvailableMemoryBytes: 128 << 20,
		}, 0)
		if accepted := n.placement.sequence == sequence; accepted != wantAccepted {
			t.Fatalf("hint accepted=%t, want %t", accepted, wantAccepted)
		}
	}
	check := func(wantSlots uint64) {
		t.Helper()
		rank, ok := d.rankCapacity(n, &r, time.Now())
		if ok != (wantSlots != 0) || ok && rank.startup.slots != wantSlots {
			t.Fatalf("want %d slots after feedback: fit=%t, rank=%+v", wantSlots, ok, rank)
		}
	}
	zero, restored := int64(0), int64(4000)
	hint(&zero, 1000, false)
	check(2)
	hint(&zero, 0, true)
	check(0)
	hint(nil, 0, true) // Legacy omission cannot erase an observed zero ceiling.
	check(0)
	hint(&restored, restored, true)
	check(4)
}

func TestCapacityUnknownSlotsCannotReopenGate(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	n.cooldownUntil = time.Now().Add(time.Minute)
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		info.Placement.CreateGate = &nodeagent.PlacementCreateGate{State: "unknown"}
	})
	if h := n.placement.headroom(); h.hasSlots || h.open || n.cooldownUntil.IsZero() {
		t.Fatalf("unknown gate supplied usable capacity: %+v", h)
	}
}

func TestCapacityPriorActiveClaimDoesNotCoverAsyncSelection(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 8
	})
	d.acceptPlacementHint(n, &nodeagent.PlacementCapacityHint{
		ResourceEpoch: n.placement.epoch, ResourceSequence: n.placement.sequence + 1, PolicyVersion: n.policyVersion,
		CreateGateOpen: true, AvailableSlots: 1, AvailableCPUMilli: 1000, AvailableMemoryBytes: 128 << 20,
		ActiveStartupClaims: 1,
	}, 0)
	r := capacityRequest{templateID: "test", async: true, storage: placementStorage{Mode: "none"}}
	pending := r
	_, complete, err := d.capacityCandidate(t.Context(), &pending)
	if err != nil {
		t.Fatal(err)
	}
	defer complete()
	rank, ok := d.rankCapacity(n, &r, time.Now())
	if !ok || rank.projectedSlotFit || rank.projectedCapacityFit || rank.projectedImmediateCPU || rank.startup.inFlight != 3 {
		t.Fatalf("prior active claim hid a new async selection: %+v", rank)
	}
}

func TestCapacityPinnedAsyncIntentDoesNotCoverOrdinarySelection(t *testing.T) {
	f, _, _ := asyncHTTPFixture(t, "node-a", 2, 0, false, false)
	holdAsyncSlot(t, f)
	d := f.app.router
	n := d.nodes()[0]
	observe := func() {
		t.Helper()
		if _, recorded, err := d.refreshNode(t.Context(), n, f.app.cfg.ClusterID, false); err != nil || !recorded {
			t.Fatalf("owner observation: recorded=%t, err=%v", recorded, err)
		}
	}
	observe()
	// Hold an ordinary async selection between placement and dispatch.
	r := capacityRequest{templateID: "test", async: true, storage: placementStorage{Mode: "none"}}
	d.mu.Lock()
	complete, err := d.trackSelectionDemand(n, selectionDemand{}, &r)
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer complete()

	body := asyncIntentBody(f, "pinned")
	for range 2 { // A journal replay must not advance the baseline again.
		w := submitAsync(f, "/v1/create-intents?async=true", "", "", body)
		if w.Code != http.StatusAccepted {
			t.Fatalf("pinned create: %d %s", w.Code, w.Body)
		}
	}
	observe()
	d.mu.RLock()
	defer d.mu.RUnlock()
	rank, ok := d.rankCapacity(n, &r, time.Now())
	if !ok || n.waitingBaseline != 1 || n.placement.headroom().waiting != 1 || rank.projectedSlotFit {
		t.Fatalf("pinned waiter hid ordinary demand: baseline=%d, rank=%+v", n.waitingBaseline, rank)
	}
}

func TestCapacityExtremeHintSaturatesAndRetiresSelections(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	r := capacityRequest{templateID: "test", storage: placementStorage{Mode: "none"}}
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		v := info.Placement.Capacity.Values
		*v.CapacityCPUMilli, *v.AvailableCPUMilli = math.MaxInt64, math.MaxInt64
		v.StartupCPUMilliPerVCPU = 1
		v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 1
	})
	if rank, ok := d.rankCapacity(n, &r, time.Now()); !ok || !rank.projectedSlotFit {
		t.Fatalf("sync immediate slots plus queue overflowed: %+v", rank)
	}

	// Reject mode has no queue-depth filter. A hint can carry both maxima
	// while an unacknowledged async selection is still live.
	capacityObserve(t, d, n, nil)
	r.async = true
	selectAsync := func() func() {
		t.Helper()
		req := r
		_, complete, err := d.capacityCandidate(t.Context(), &req)
		if err != nil {
			t.Fatal(err)
		}
		return complete
	}
	first := selectAsync()
	d.acceptPlacementHint(n, &nodeagent.PlacementCapacityHint{
		ResourceEpoch: n.placement.epoch, ResourceSequence: n.placement.sequence + 1, PolicyVersion: n.policyVersion,
		CreateGateOpen: true, AvailableSlots: 2, AvailableCPUMilli: 7000, AvailableMemoryBytes: 1 << 30,
		ActiveStartupClaims: math.MaxInt64, Waiting: math.MaxInt64,
	}, 0)
	second := selectAsync() // Rank under router.mu, then reacquire it to retire both tokens.
	if rank, ok := d.rankCapacity(n, &r, time.Now()); !ok || rank.startup.inFlight != math.MaxInt64 || !rank.projectedSlotFit {
		t.Fatalf("extreme hint: %+v", rank)
	}
	first()
	second()
	req := r
	if _, _, err := d.capacityCandidate(t.Context(), &req); err != nil {
		t.Fatal(err)
	}
	d.completeSelection(req.asyncToken, true)
	d.noteAsyncAccepted(n)
	if n.waitingBaseline != math.MaxInt64 || n.outstanding != 0 || n.asyncOutstanding != 0 {
		t.Fatalf("baseline=%d, outstanding=%d, async=%d", n.waitingBaseline, n.outstanding, n.asyncOutstanding)
	}
}

func holdCapacitySelection(t *testing.T, d *executionRouter, r capacityRequest) {
	t.Helper()
	_, complete, err := d.capacityCandidate(t.Context(), &r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(complete)
}

func TestCapacityReflectedAsyncPreservesLargeSyncDemand(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	d.defaultProfile.MemoryMB = 1024
	r := capacityRequest{templateID: "test", async: true, storage: placementStorage{Mode: "none"}}
	holdCapacitySelection(t, d, capacityRequest{profile: d.defaultProfile, storage: r.storage})
	holdCapacitySelection(t, d, r)
	// The node reports only the 128 MiB async waiter. All 1024 MiB of
	// the sync selection still need projecting against the 1 GiB pool.
	d.acceptPlacementHint(n, &nodeagent.PlacementCapacityHint{
		ResourceEpoch: n.placement.epoch, ResourceSequence: n.placement.sequence + 1, PolicyVersion: n.policyVersion,
		CreateGateOpen: true, AvailableSlots: 2, AvailableCPUMilli: 7000, AvailableMemoryBytes: 896 << 20, Waiting: 1,
	}, 0)
	rank, ok := d.rankCapacity(n, &r, time.Now())
	if !ok || rank.projectedCapacityFit || rank.projectedPressure != 11250 {
		t.Fatalf("reflected waiter diluted sync demand: %+v", rank)
	}
}

func TestCapacityImmediateSyncPreservesAsyncQueueEntry(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		*info.Placement.CreateGate.AvailableSlots = 8
		v := info.Placement.Capacity.Values
		*v.CapacityCPUMilli, *v.AvailableCPUMilli = 16000, 16000
		v.StartupOverflowMode, *v.StartupOverflowMaxQueued = "queue", 1
	})
	r := capacityRequest{templateID: "test", storage: placementStorage{Mode: "none"}}
	holdCapacitySelection(t, d, r)
	r.async = true
	if rank, ok := d.rankCapacity(n, &r, time.Now()); !ok || !rank.projectedSlotFit {
		t.Fatal("immediate sync start consumed the only async queue entry")
	}
	holdCapacitySelection(t, d, r)
	if rank, ok := d.rankCapacity(n, &r, time.Now()); !ok || rank.projectedSlotFit {
		t.Fatal("second async start bypassed the projected queue limit")
	}
	r.async = false
	if rank, ok := d.rankCapacity(n, &r, time.Now()); !ok || !rank.projectedSlotFit {
		t.Fatal("projected queue limit blocked an immediate sync start")
	}
}

func TestCapacityAsyncMixedClaimsAndQueueDrain(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	observe := func(waiting int64) {
		capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
			v := info.Placement.Capacity.Values
			v.StartupOverflowMode, *v.StartupOverflowMaxQueued, *v.Waiting = "queue", 16, waiting
			v.Disk = testPlacementDisk(8<<30, 8<<30, 256, 256, 1<<30)
		})
	}
	observe(4)
	r := capacityRequest{templateID: "test", storage: placementStorage{Mode: "none"}}
	for i := range 4 {
		req := r
		req.async = i < 2
		holdCapacitySelection(t, d, req)
	}
	hint := func(waiting int64) {
		d.acceptPlacementHint(n, &nodeagent.PlacementCapacityHint{
			ResourceEpoch: n.placement.epoch, ResourceSequence: n.placement.sequence + 1, PolicyVersion: n.policyVersion,
			CreateGateOpen: true, AvailableSlots: 2, AvailableCPUMilli: 2000, AvailableMemoryBytes: 1 << 30,
			ActiveStartupClaims: 1, Waiting: waiting,
		}, 0)
	}
	check := func(starts uint64, fit bool) {
		t.Helper()
		rank, ok := d.rankCapacity(n, &r, time.Now())
		// The hint can reconcile CPU and slots, but not the four local
		// inode demands against the full Info's zero active claims.
		if !ok || rank.startup.inFlight != starts || rank.projectedSlotFit != fit || rank.projectedImmediateCPU != fit || rank.projectedCapacityFit {
			t.Fatalf("rank=%+v, want %d starts, slot and CPU fit=%t, inode pressure", rank, starts, fit)
		}
	}
	hint(7) // Only two of the three new waiters can be local async siblings.
	check(10, true)
	hint(1)
	hint(2) // The prior queue drained to one, then grew by one.
	check(6, false)
	observe(0)
	hint(2) // A full Info can also lower the baseline.
	check(5, true)
}

func TestCapacityAsyncExpiredSuccessCannotRetireColdSelection(t *testing.T) {
	s, service := keyedCreateServer(t)
	s.cfg.PlacementProfile = "capacity-v1"
	d := s.router
	n := d.placementOwners[0]
	var complete func()
	n.service = &catchupReceiver{Service: observedCreateService{service.e2bCompatMockService, func(context.Context) {
		if n.asyncOutstanding != 1 {
			t.Fatalf("in-flight async selections = %d", n.asyncOutstanding)
		}
		d.mu.Lock()
		d.expireSelections(time.Now().Add(selectionHintLifetime))
		d.mu.Unlock()
		r := capacityRequest{async: true, storage: placementStorage{Mode: "none"}}
		spec := templatebuild.BuildSpec{TemplateID: "cold", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}
		var err error
		_, complete, err = d.candidateForProfile(t.Context(), spec, &r, nil)
		if err != nil {
			t.Fatal(err)
		}
	}}}
	f := &controllerHTTPFixture{app: s, key: "test-key"}
	w := submitAsync(f, "/v2/sandboxes?async=true", "", "", `{}`)
	if w.Code != 202 || n.outstanding != 1 || n.asyncOutstanding != 1 || n.waitingBaseline != 0 {
		t.Fatalf("late success: HTTP %d, outstanding=%d async=%d baseline=%d", w.Code, n.outstanding, n.asyncOutstanding, n.waitingBaseline)
	}
	complete()
	complete()
	checkCapacityBurstDrained(t, d)
}

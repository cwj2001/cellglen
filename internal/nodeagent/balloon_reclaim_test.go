package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Each guest has its own Unix socket. The guest acknowledges target changes
// immediately; tests can also supply a different actual size or guest sample.
type balloonTestVM struct {
	mu sync.Mutex
	t  *testing.T
	balloonVMState
}

type balloonVMState struct {
	stats           worker.FCBalloonStats
	requests        int
	patches         []int64
	intervalPatches []int
	interval        int
	reporting       bool
	failMethod      string
	gate            *balloonRequestGate
}

type balloonRequestGate struct {
	method  string
	arrived chan struct{}
	release chan struct{}
}

func (vm *balloonTestVM) snapshot() balloonVMState {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.balloonVMState // Request logs are append-only.
}

func (vm *balloonTestVM) sample(target, actual, availableMiB int64) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	vm.stats = worker.FCBalloonStats{TargetMiB: target, ActualMiB: actual, AvailableMemory: availableMiB << 20, TotalMemory: 1024 << 20}
}

func (vm *balloonTestVM) fail(method string) {
	vm.mu.Lock()
	vm.failMethod = method
	vm.mu.Unlock()
}

// Pause a single response after taking the sample or accepting the mutation,
// without holding the server lock while the test drives a concurrent operation.
func (vm *balloonTestVM) pause(method string) (<-chan struct{}, func()) {
	gate := &balloonRequestGate{method: method, arrived: make(chan struct{}), release: make(chan struct{})}
	vm.mu.Lock()
	vm.gate = gate
	vm.mu.Unlock()
	release := sync.OnceFunc(func() { close(gate.release) })
	vm.t.Cleanup(release)
	return gate.arrived, release
}

func (vm *balloonTestVM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Amount   *int64 `json:"amount_mib"`
		Interval *int   `json:"stats_polling_interval_s"`
	}
	if r.Method == "PATCH" {
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if err := d.Decode(&body); err != nil {
			vm.t.Errorf("bad balloon mutation: %+v, %v", body, err)
			w.WriteHeader(400)
			return
		}
	}
	vm.mu.Lock()
	vm.requests++
	status := http.StatusNoContent
	var response any
	switch r.Method + " " + r.RequestURI {
	case "GET /balloon":
		status = http.StatusOK
		response = worker.FCBalloonConfig{AmountMiB: vm.stats.TargetMiB, DeflateOnOOM: true, StatsPollingIntervalS: vm.interval, FreePageReporting: vm.reporting}
	case "GET /balloon/statistics":
		status = http.StatusOK
		response = vm.stats
	case "PATCH /balloon":
		if body.Amount == nil || *body.Amount < 0 || body.Interval != nil {
			vm.t.Errorf("invalid balloon target: %+v", body)
			status = 400
		} else {
			vm.patches = append(vm.patches, *body.Amount)
		}
	case "PATCH /balloon/statistics":
		if body.Interval == nil || *body.Interval <= 0 || body.Amount != nil {
			vm.t.Errorf("invalid balloon polling interval: %+v", body)
			status = 400
		} else {
			vm.intervalPatches = append(vm.intervalPatches, *body.Interval)
		}
	default:
		vm.t.Errorf("unexpected Firecracker operation %s %s", r.Method, r.RequestURI)
		status = 404
	}
	if r.Method == vm.failMethod {
		status = http.StatusInternalServerError
	}
	if status == 204 && body.Amount != nil {
		// Only pages actually transferred change guest memory. A pending
		// target may differ from the actual balloon size at the last poll.
		vm.stats.AvailableMemory += (vm.stats.ActualMiB - *body.Amount) << 20
		vm.stats.TargetMiB, vm.stats.ActualMiB = *body.Amount, *body.Amount
	}
	if status == 204 && body.Interval != nil {
		vm.interval = *body.Interval
	}
	gate := vm.gate
	if gate != nil && gate.method == r.Method {
		vm.gate = nil
		vm.mu.Unlock()
		close(gate.arrived)
		select {
		case <-gate.release:
		case <-r.Context().Done():
			return
		}
	} else {
		vm.mu.Unlock()
	}
	w.WriteHeader(status)
	switch status {
	case 200:
		json.NewEncoder(w).Encode(response)
	case 500:
		fmt.Fprint(w, `{"fault_message":"guest unavailable"}`)
	}
}

type balloonLab struct {
	*BalloonReclaimController
	vms   map[string]*balloonTestVM
	clock atomic.Int64
}

func (l *balloonLab) now() time.Time          { return time.Unix(1700000000, l.clock.Load()) }
func (l *balloonLab) advance(d time.Duration) { l.clock.Add(int64(d)) }

func newBalloonLab(t *testing.T, cfg BalloonReclaimConfig, ids ...string) *balloonLab {
	t.Helper()
	root := t.TempDir()
	resolve, err := worker.DirectFCSocketResolver(root)
	if err != nil {
		t.Fatal(err)
	}
	lab := &balloonLab{vms: make(map[string]*balloonTestVM, len(ids))}
	for _, id := range ids {
		vm := &balloonTestVM{t: t, balloonVMState: balloonVMState{interval: 1}}
		vm.sample(0, 0, 768)
		lab.vms[id] = vm
		dirName := filepath.Join(root, id)
		if err := os.Mkdir(dirName, 0700); err != nil {
			t.Fatal(err)
		}
		dir, err := os.Open(dirName)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dir.Close() })
		listener, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/api.sock", dir.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: vm}
		done := make(chan error, 1)
		go func() { done <- server.Serve(listener) }()
		t.Cleanup(func() {
			server.Close()
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				t.Error(err)
			}
		})
	}
	client, err := worker.NewFCBalloonClient(resolve)
	if err != nil {
		t.Fatal(err)
	}
	driver := new(worker.Firecracker)
	driver.SetBalloonClient(client)
	cfg.Now = lab.now
	lab.BalloonReclaimController, err = NewBalloonReclaimController(driver, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return lab
}

func balloonCandidate(id string) SandboxBalloonCandidate {
	return SandboxBalloonCandidate{SandboxID: id, State: "running", AssignedMemoryMiB: 1024}
}

func balloonDeficit(mib int64) HostMemoryPressure {
	return HostMemoryPressure{TotalBytes: 8192 << 20, TargetFreeBytes: mib << 20}
}

func (l *balloonLab) reconcile(t *testing.T, pressure HostMemoryPressure, candidates ...SandboxBalloonCandidate) BalloonReconcileReport {
	t.Helper()
	r, err := l.Reconcile(t.Context(), pressure, candidates)
	if err != nil || r.Errors != 0 || len(r.Decisions) != len(candidates) || r.Inflated+r.Deflated+r.Unchanged+r.Skipped != len(candidates) {
		t.Fatalf("reconcile: %+v, %v", r, err)
	}
	for i, d := range r.Decisions {
		if d.SandboxID != candidates[i].SandboxID || d.Err != nil || d.Action == "" {
			t.Fatalf("unexpected decision %d for %s: %+v", i, candidates[i].SandboxID, d)
		}
	}
	return r
}

func checkBalloonDecision(t *testing.T, d BalloonReconcileDecision, action string, previous, target int64) {
	t.Helper()
	if d.Action != action || d.PreviousTargetMiB != previous || d.NewTargetMiB != target {
		t.Fatalf("decision %+v, want %s %d -> %d", d, action, previous, target)
	}
}

func checkBalloonPatches(t *testing.T, vm *balloonTestVM, want ...int64) {
	t.Helper()
	if got := vm.snapshot().patches; !slices.Equal(got, want) {
		t.Fatalf("PATCH targets = %v, want %v", got, want)
	}
}

func TestBalloonReclaimConfigurePreservesBootReporting(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{StatsPollingIntervalS: 3}, "vm")
	vm := l.vms["vm"]
	vm.mu.Lock()
	vm.reporting = true
	vm.mu.Unlock()
	ctx := t.Context()
	result, err := l.ConfigureSandboxDefault(ctx, "vm", 1024)
	want := worker.FCBalloonConfig{DeflateOnOOM: true, StatsPollingIntervalS: 3, FreePageReporting: true}
	if err != nil || result.EffectiveConfig != want || !result.FreePageReportingActive {
		t.Fatalf("default configure = %+v, %v", result, err)
	}
	result, err = l.ConfigureSandbox(ctx, "vm", 1024, worker.FCBalloonConfig{AmountMiB: 64})
	want.AmountMiB = 64
	if err != nil || result.EffectiveConfig != want || !result.FreePageReportingActive {
		t.Fatalf("explicit configure = %+v, %v", result, err)
	}
	if m := l.Metrics(); m.CurrentReclaimedBytes != 64<<20 || m.Errors != 0 {
		t.Fatalf("configuration accounting: %+v", m)
	}
	if _, err := l.ConfigureSandboxDefault(ctx, "vm", 1024); err != nil || l.Metrics().CurrentReclaimedBytes != 0 {
		t.Fatalf("reconfiguration retained old target: %+v, %v", l.Metrics(), err)
	}
	checkBalloonPatches(t, vm, 64, 0)
	if got := vm.snapshot().intervalPatches; !slices.Equal(got, []int{3}) {
		t.Fatalf("polling interval PATCHes = %v", got)
	}
}

func TestBalloonReclaimConfigDurationJSON(t *testing.T) {
	cfg, err := decodeNodeConfig(strings.NewReader(`{"balloonReclaim":{
		"idleDwellTime":"1m","cooldown":"5s","perVMTimeout":"150ms",
		"sweepIntervalSeconds":8,"statsPollingIntervalS":3
	}}`))
	want := &BalloonReclaimConfig{
		IdleDwellTime: time.Minute, Cooldown: 5 * time.Second, PerVMTimeout: 150 * time.Millisecond,
		SweepIntervalSeconds: 8, StatsPollingIntervalS: 3,
	}
	if err != nil || !reflect.DeepEqual(cfg.BalloonReclaim, want) {
		t.Fatalf("balloon reclaim config: %+v, %v; want %+v", cfg.BalloonReclaim, err, want)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := decodeNodeConfig(strings.NewReader(string(encoded)))
	if err != nil || !reflect.DeepEqual(roundTrip.BalloonReclaim, want) {
		t.Fatalf("legacy integer-nanosecond round trip: %+v, %v", roundTrip.BalloonReclaim, err)
	}
	for _, fields := range []string{
		`"cooldown":"fast"`, `"cooldown":123.5`, `"cooldown":"7s","cooldown":5`, `"cooldown":null`,
		`"cooldown":"2562048h"`, `"cooldown":9223372036854775808`, `"unknown":"1s"`,
	} {
		if _, err := decodeNodeConfig(strings.NewReader(`{"balloonReclaim":{` + fields + `}}`)); err == nil {
			t.Errorf("accepted invalid balloon reclaim configuration: %s", fields)
		}
	}
}

func TestBalloonReclaimLocalConfigRejectsRetiredReporting(t *testing.T) {
	for _, value := range []string{"true", "false", "null", `"false"`} {
		t.Run(value, func(t *testing.T) {
			raw := `{"enableFreePageReporting":` + value + `}`
			var cfg BalloonReclaimConfig
			if err := json.Unmarshal([]byte(raw), &cfg); err == nil || !strings.Contains(err.Error(), "enableFreePageReporting") {
				t.Fatalf("retired field was not rejected by the balloon decoder: %v", err)
			}
			if _, err := decodeNodeConfig(strings.NewReader(`{"balloonReclaim":` + raw + `}`)); err == nil {
				t.Fatal("local node config accepted retired reporting setting")
			}
		})
	}
}

func TestBalloonReclaimRestoresHistoricalPolicyLKG(t *testing.T) {
	for _, value := range []string{"true", "false", "null", `"true"`} {
		t.Run(value, func(t *testing.T) {
			h, base := autoPauseHarness(t, 12000, 12003)
			lab := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
			h.cfg.LKGDir = filepath.Join(t.TempDir(), "lkg")
			raw := json.RawMessage(fmt.Sprintf(`{"schemaVersion":1,"clusterId":%q,"revision":1,"scope":{"kind":"cluster"},`+
				`"governance":{"balloonReclaim":{"enableFreePageReporting":%s,"statsPollingIntervalS":3}}}`, h.cfg.ClusterID, value))
			mustOK(t, controlstreams.SaveLKG(h.cfg.LKGDir, policyFile, raw))
			service, err := NewLocal(h.cfg, &balloonEngine{base, lab.driver}, h.resources)
			if value != "true" && value != "false" {
				if err == nil {
					service.(*Agent).Close()
					t.Fatal("startup accepted an invalid historical setting")
				}
				return
			}
			mustOK(t, err)
			h.agent = service.(*Agent)
			controller := h.agent.balloonController()
			if controller == nil {
				t.Fatal("historical policy did not activate balloon reclaim")
			}
			result, err := controller.ConfigureSandboxDefault(t.Context(), "vm", 1024)
			if err != nil || result.FreePageReportingActive || result.EffectiveConfig.StatsPollingIntervalS != 3 {
				t.Fatalf("restored policy changed boot reporting or lost polling interval: %+v, %v", result, err)
			}
			if h.agent.streams.revision() != 1 {
				t.Fatal("historical revision was not retained")
			}
		})
	}
}

func TestBalloonReclaimValidation(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
	if data, err := json.Marshal(BalloonReclaimConfig{}); err != nil || string(data) != "{}" {
		t.Fatalf("unset options must be omitted for older readers: %s, %v", data, err)
	}
	if _, err := NewBalloonReclaimController(nil, BalloonReclaimConfig{}); err == nil {
		t.Fatal("accepted nil driver")
	}
	for _, invalid := range []BalloonReclaimConfig{
		{MinGuestHeadroomMiB: -1}, {MaxReclaimRatio: -0.1}, {MaxReclaimRatio: 1}, {MaxReclaimRatio: math.NaN()}, {MaxReclaimRatio: math.Inf(1)},
		{MinStepMiB: -1}, {IdleDwellTime: -1}, {Cooldown: -1}, {StatsPollingIntervalS: -1},
		{MaxConcurrency: -1}, {PerVMTimeout: -1},
		{PressureHighWatermark: 1}, {PressureLowWatermark: -1}, {PressureLowWatermark: 0.8}, {PressureHighWatermark: 0.5},
		{PressureHighWatermark: math.NaN()}, {PressureLowWatermark: math.Inf(1)},
	} {
		if _, err := NewBalloonReclaimController(l.driver, invalid); err == nil {
			t.Errorf("accepted invalid reclaim configuration: %+v", invalid)
		}
	}
	ctx := t.Context()
	for _, res := range []*worker.NodeResources{nil, {}} {
		if pressure, ok := HostMemoryPressureFromResources(ctx, res); ok || pressure != (HostMemoryPressure{}) {
			t.Errorf("unavailable resource sample accepted: %+v", pressure)
		}
	}
	for _, tc := range []struct {
		id       string
		assigned int64
		amount   int64
		interval int
	}{
		{"", 1024, 0, 0}, {"../escape", 1024, 0, 0}, {"a/b", 1024, 0, 0}, {"vm", 0, 0, 0},
		{"vm", 1024, -1, 0}, {"vm", 1024, 513, 0}, {"vm", 160, 33, 0}, {"vm", 1024, 0, -1},
	} {
		if _, err := l.ConfigureSandbox(ctx, tc.id, tc.assigned, worker.FCBalloonConfig{AmountMiB: tc.amount, StatsPollingIntervalS: tc.interval}); err == nil {
			t.Errorf("accepted unsafe configuration %+v", tc)
		}
	}
	if err := l.DeflateForWake(ctx, "../invalid"); err == nil {
		t.Error("accepted invalid wake ID")
	}
	for _, total := range []int64{-1, 0} {
		if r, err := l.Reconcile(ctx, HostMemoryPressure{TotalBytes: total}, []SandboxBalloonCandidate{balloonCandidate("vm")}); err == nil || r.Errors != 1 {
			t.Errorf("accepted invalid host total %d: %+v, %v", total, r, err)
		}
	}
	if m := l.Metrics(); m.Errors != 11 || l.vms["vm"].snapshot().requests != 0 {
		t.Fatalf("invalid inputs reached Firecracker or escaped error accounting: %+v", m)
	}
	l.vms["vm"].fail("GET")
	if _, err := l.ConfigureSandboxDefault(ctx, "vm", 1024); !worker.IsFCBalloonStatus(err, 500) || l.Metrics().Errors != 12 {
		t.Fatalf("configuration RPC failure: %v, %+v", err, l.Metrics())
	}
}

func TestBalloonReclaimSafetyCeilings(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "ratio", "floor", "actual", "small", "tiny", "unknown", "lagging")
	floor := l.vms["floor"]
	floor.mu.Lock()
	floor.stats.AvailableMemory = (168 << 20) - 1 // 167 whole MiB, not 168.
	floor.mu.Unlock()
	l.vms["actual"].sample(60, 64, 200)
	l.vms["lagging"].sample(75, 40, 138)
	unknown := l.vms["unknown"]
	unknown.mu.Lock()
	unknown.stats.TotalMemory = 0
	unknown.mu.Unlock()
	candidates := []SandboxBalloonCandidate{
		balloonCandidate("ratio"), balloonCandidate("floor"), balloonCandidate("actual"),
		balloonCandidate("small"), balloonCandidate("tiny"), balloonCandidate("unknown"), balloonCandidate("lagging"),
	}
	candidates[0].AssignedMemoryMiB = 1025
	candidates[3].AssignedMemoryMiB = 180
	candidates[4].AssignedMemoryMiB = 96
	r := l.reconcile(t, balloonDeficit(4096), candidates...)
	checkBalloonDecision(t, r.Decisions[0], "inflated", 0, 512)
	checkBalloonDecision(t, r.Decisions[1], "inflated", 0, 39)
	checkBalloonDecision(t, r.Decisions[2], "inflated", 64, 136)
	checkBalloonDecision(t, r.Decisions[3], "inflated", 0, 52)
	checkBalloonDecision(t, r.Decisions[4], "unchanged", 0, 0)
	checkBalloonDecision(t, r.Decisions[5], "skipped_no_stats", 0, 0)
	checkBalloonDecision(t, r.Decisions[6], "deflated", 75, 50)
	if r.Inflated != 4 || r.Deflated != 1 || r.Skipped != 1 || r.Unchanged != 1 {
		t.Fatalf("summary: %+v", r)
	}
	checkBalloonPatches(t, l.vms["ratio"], 512)
	checkBalloonPatches(t, floor, 39)
	checkBalloonPatches(t, unknown)
	// Both adjustments must bypass the active five-second cooldown. One
	// also falls below MinStepMiB, the other is a geometry change.
	l.vms["actual"].sample(136, 136, 127)
	candidates[0].AssignedMemoryMiB = 800
	neutral := HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 300 << 20}
	r = l.reconcile(t, neutral, candidates[2], candidates[0])
	checkBalloonDecision(t, r.Decisions[0], "deflated", 136, 135)
	checkBalloonDecision(t, r.Decisions[1], "deflated", 512, 400)
	checkBalloonPatches(t, l.vms["actual"], 136, 135)
	checkBalloonPatches(t, l.vms["ratio"], 512, 400)
	if m := l.Metrics(); m.CurrentReclaimedBytes != 676<<20 || m.BytesReturned != 138<<20 || m.BytesReclaimed != 675<<20 {
		t.Fatalf("observed vs adjusted targets: %+v", m)
	}
}

func TestBalloonReclaimProportionalSharing(t *testing.T) {
	for _, order := range [][]string{{"b", "z", "a"}, {"a", "b", "z"}} {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			l := newBalloonLab(t, BalloonReclaimConfig{}, order...)
			l.vms["a"].sample(0, 0, 192)   // 64 MiB spare.
			l.vms["b"].sample(0, 0, 256)   // 128 MiB spare.
			l.vms["z"].sample(20, 18, 126) // Must return 4 MiB.
			var candidates []SandboxBalloonCandidate
			for _, id := range order {
				candidates = append(candidates, balloonCandidate(id))
			}
			// An explicit target overrides low pressure. 45 MiB + 1 byte rounds
			// up to 46 MiB; plus 4 returned gives 50, split 17/33 by ID.
			p := HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 700 << 20, TargetFreeBytes: (745 << 20) + 1}
			r := l.reconcile(t, p, candidates...)
			if r.Inflated != 2 || r.Deflated != 1 {
				t.Fatalf("sharing summary: %+v", r)
			}
			checkBalloonPatches(t, l.vms["a"], 17)
			checkBalloonPatches(t, l.vms["b"], 33)
			checkBalloonPatches(t, l.vms["z"], 16)
			if m := l.Metrics(); m.BytesReclaimed != 50<<20 || m.BytesReturned != 4<<20 || m.CurrentReclaimedBytes != 66<<20 {
				t.Fatalf("net reclamation: %+v", m)
			}
			l.advance(5 * time.Second)
			p = HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 300 << 20}
			if r := l.reconcile(t, p, candidates...); r.Unchanged != 3 {
				t.Fatalf("deadband moved targets: %+v", r)
			}
			p.AvailableBytes = 400 << 20
			if r := l.reconcile(t, p, candidates...); r.Deflated != 3 || l.Metrics().CurrentReclaimedBytes != 0 {
				t.Fatalf("low watermark failed to release: %+v, %+v", r, l.Metrics())
			}
		})
	}
}

func TestBalloonReclaimPressureBoundaries(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{MinStepMiB: 1, MaxReclaimRatio: 0.25, MinGuestHeadroomMiB: 64}, "vm")
	vm := balloonCandidate("vm")
	p := HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 200 << 20}
	checkBalloonDecision(t, l.reconcile(t, p, vm).Decisions[0], "unchanged", 0, 0)
	p.AvailableBytes = (170 << 20) - 1
	checkBalloonDecision(t, l.reconcile(t, p, vm).Decisions[0], "inflated", 0, 31)
	l.advance(5 * time.Second)
	p.AvailableBytes, p.TargetFreeBytes = 950<<20, 2000<<20
	checkBalloonDecision(t, l.reconcile(t, p, vm).Decisions[0], "inflated", 31, 81)
	l.advance(5 * time.Second)
	p.AvailableBytes = p.TotalBytes + 1
	checkBalloonDecision(t, l.reconcile(t, p, vm).Decisions[0], "deflated", 81, 0)
	l.advance(5 * time.Second)
	checkBalloonDecision(t, l.reconcile(t, HostMemoryPressure{TotalBytes: math.MaxInt64, TargetFreeBytes: math.MaxInt64}, vm).Decisions[0], "inflated", 0, 256)
	checkBalloonPatches(t, l.vms["vm"], 31, 81, 0, 256)
}

func TestBalloonReclaimLifecycleAndIdleDwell(t *testing.T) {
	states := []string{"paused", "hibernated", "remote-hibernated", "suspension-pending", "starting", "removing", "removed"}
	l := newBalloonLab(t, BalloonReclaimConfig{}, append(states, "active", "recent", "marked", "empty")...)
	var candidates []SandboxBalloonCandidate
	for _, state := range states {
		candidate := balloonCandidate(state)
		candidate.State = state
		candidates = append(candidates, candidate)
	}
	candidates = append(candidates, balloonCandidate("../escape"), SandboxBalloonCandidate{SandboxID: "empty", State: "running"})
	r := l.reconcile(t, balloonDeficit(100), candidates...)
	for _, d := range r.Decisions {
		checkBalloonDecision(t, d, "skipped_state", 0, 0)
	}
	active, recent, marked := balloonCandidate("active"), balloonCandidate("recent"), balloonCandidate("marked")
	active.ActivelyExecuting = true
	recent.State, recent.LastActiveAt = "ready", l.now()
	l.MarkSandboxActive("marked", l.now())
	l.MarkSandboxActive("marked", l.now().Add(-time.Hour))
	r = l.reconcile(t, balloonDeficit(300), active, recent, marked)
	checkBalloonDecision(t, r.Decisions[0], "skipped_active", 0, 0)
	for _, d := range r.Decisions[1:] {
		checkBalloonDecision(t, d, "skipped_idle_dwell", 0, 0)
	}
	active.ActivelyExecuting = false
	l.advance(10*time.Second - time.Nanosecond)
	r = l.reconcile(t, balloonDeficit(300), active, recent, marked)
	for _, d := range r.Decisions {
		checkBalloonDecision(t, d, "skipped_idle_dwell", 0, 0)
	}
	for id, vm := range l.vms {
		if n := vm.snapshot().requests; n != 0 {
			t.Errorf("ineligible sandbox %s received %d requests", id, n)
		}
	}
	l.advance(time.Nanosecond)
	r = l.reconcile(t, balloonDeficit(300), active, recent, marked)
	for _, d := range r.Decisions {
		checkBalloonDecision(t, d, "inflated", 0, 100)
	}
}

func TestBalloonReclaimCooldownAndHysteresis(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "vm", "sibling", "residual")
	vm := balloonCandidate("vm")
	checkBalloonDecision(t, l.reconcile(t, balloonDeficit(64), vm).Decisions[0], "inflated", 0, 64)
	l.advance(5*time.Second - time.Nanosecond)
	r := l.reconcile(t, balloonDeficit(96), vm, balloonCandidate("sibling"))
	checkBalloonDecision(t, r.Decisions[0], "skipped_cooldown", 64, 64)
	checkBalloonDecision(t, r.Decisions[1], "inflated", 0, 96)
	l.advance(time.Nanosecond)
	checkBalloonDecision(t, l.reconcile(t, balloonDeficit(15), vm).Decisions[0], "skipped_hysteresis", 64, 64)
	checkBalloonPatches(t, l.vms["vm"], 64)
	checkBalloonDecision(t, l.reconcile(t, balloonDeficit(16), vm).Decisions[0], "inflated", 64, 80)
	low := HostMemoryPressure{TotalBytes: 1024 << 20, AvailableBytes: 900 << 20}
	checkBalloonDecision(t, l.reconcile(t, low, vm).Decisions[0], "skipped_cooldown", 80, 80)
	l.advance(5 * time.Second)
	l.vms["residual"].sample(7, 7, 512)
	r = l.reconcile(t, low, vm, balloonCandidate("residual"))
	checkBalloonDecision(t, r.Decisions[0], "deflated", 80, 0)
	checkBalloonDecision(t, r.Decisions[1], "deflated", 7, 0)
	checkBalloonPatches(t, l.vms["vm"], 64, 80, 0)
	checkBalloonPatches(t, l.vms["residual"], 0)
}

func TestBalloonReclaimGuestPressure(t *testing.T) {
	for _, tc := range []struct {
		name string
		bump func(*worker.FCBalloonStats)
	}{
		{"oom_kill", func(s *worker.FCBalloonStats) { s.OOMKill++ }},
		{"alloc_stall", func(s *worker.FCBalloonStats) { s.AllocStall++ }},
		{"direct_reclaim", func(s *worker.FCBalloonStats) { s.DirectReclaim++ }},
		{"major_faults", func(s *worker.FCBalloonStats) { s.MajorFaults++ }},
		{"swap_in", func(s *worker.FCBalloonStats) { s.SwapIn++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newBalloonLab(t, BalloonReclaimConfig{}, "guest", "healthy")
			guest, vm := balloonCandidate("guest"), l.vms["guest"]
			bump := func() {
				vm.mu.Lock()
				tc.bump(&vm.stats)
				vm.mu.Unlock()
			}
			// Nonzero historical counts are harmless. Only a new event blocks inflation.
			bump()
			neutral := HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 300 << 20}
			checkBalloonDecision(t, l.reconcile(t, neutral, guest).Decisions[0], "unchanged", 0, 0)
			bump()
			checkBalloonDecision(t, l.reconcile(t, balloonDeficit(128), guest).Decisions[0], "skipped_guest_pressure", 0, 0)
			checkBalloonPatches(t, vm)
			checkBalloonDecision(t, l.reconcile(t, balloonDeficit(128), guest).Decisions[0], "inflated", 0, 128)

			// Back off immediately, even during cooldown. The sibling covers
			// both the host's 64 MiB deficit and the guest's 32 MiB release.
			bump()
			r := l.reconcile(t, balloonDeficit(64), guest, balloonCandidate("healthy"))
			checkBalloonDecision(t, r.Decisions[0], "deflated", 128, 96)
			checkBalloonDecision(t, r.Decisions[1], "inflated", 0, 96)
			checkBalloonPatches(t, l.vms["healthy"], 96)
			l.advance(5 * time.Second)
			checkBalloonDecision(t, l.reconcile(t, balloonDeficit(32), guest).Decisions[0], "inflated", 96, 128)
			checkBalloonPatches(t, vm, 128, 96, 128)
		})
	}
}

func TestBalloonReclaimGuestPressureLimits(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
	vm, guest := l.vms["vm"], balloonCandidate("vm")
	l.reconcile(t, balloonDeficit(32), guest)
	vm.mu.Lock()
	vm.stats.OOMKill++
	vm.mu.Unlock()
	// MinStepMiB exceeds a quarter of this small balloon.
	checkBalloonDecision(t, l.reconcile(t, balloonDeficit(64), guest).Decisions[0], "deflated", 32, 16)

	if _, err := l.ConfigureSandboxDefault(t.Context(), "vm", 1024); err != nil {
		t.Fatal(err)
	}
	vm.mu.Lock()
	vm.stats.OOMKill++
	vm.mu.Unlock()
	// A new lifetime must not compare against the old guest's counters.
	checkBalloonDecision(t, l.reconcile(t, balloonDeficit(128), guest).Decisions[0], "inflated", 0, 128)
	vm.mu.Lock()
	vm.stats.OOMKill++
	vm.mu.Unlock()
	low := HostMemoryPressure{TotalBytes: 1024 << 20, AvailableBytes: 900 << 20}
	checkBalloonDecision(t, l.reconcile(t, low, guest).Decisions[0], "deflated", 128, 0)
}

func TestBalloonReclaimInstantDeflation(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "wake", "small", "untracked")
	ctx := t.Context()
	wake, small := balloonCandidate("wake"), balloonCandidate("small")
	l.reconcile(t, balloonDeficit(80), wake)
	if _, err := l.ConfigureSandbox(ctx, "small", 1024, worker.FCBalloonConfig{AmountMiB: 7}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"wake", "small", "untracked"} {
		if err := l.DeflateForWake(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	l.advance(9 * time.Second)
	if err := l.DeflateForWake(ctx, "wake"); err != nil {
		t.Fatal(err)
	}
	checkBalloonPatches(t, l.vms["wake"], 80, 0)
	checkBalloonPatches(t, l.vms["small"], 7, 0)
	checkBalloonPatches(t, l.vms["untracked"], 0)
	if m := l.Metrics(); m.Deflations != 3 || m.BytesReturned != 87<<20 || m.CurrentReclaimedBytes != 0 {
		t.Fatalf("wake accounting: %+v", m)
	}
	l.advance(time.Second)
	checkBalloonDecision(t, l.reconcile(t, balloonDeficit(100), wake).Decisions[0], "skipped_idle_dwell", 0, 0)
	l.advance(9 * time.Second)
	if r := l.reconcile(t, balloonDeficit(100), wake, small); r.Inflated != 2 {
		t.Fatalf("expected two inflations: %+v", r)
	}
	for range 2 {
		if err := l.DeflateOnPressureDrop(ctx); err != nil {
			t.Fatal(err)
		}
	}
	checkBalloonPatches(t, l.vms["wake"], 80, 0, 50, 0)
	checkBalloonPatches(t, l.vms["small"], 7, 0, 50, 0)
	checkBalloonPatches(t, l.vms["untracked"], 0)
	if m := l.Metrics(); m.Deflations != 5 || m.BytesReturned != 187<<20 || m.CurrentReclaimedBytes != 0 || m.Errors != 0 {
		t.Fatalf("pressure-drop accounting: %+v", m)
	}
}

func TestBalloonStandbyReclaimResamplesBeforeInflation(t *testing.T) {
	low := HostMemoryPressure{TotalBytes: 8192 << 20, AvailableBytes: 4096 << 20}
	unavailable := errors.New("pressure sample unavailable")
	for _, tc := range []struct {
		name    string
		samples []HostMemoryPressure
		err     error
		want    []string
		patches []int64
	}{
		{"two victims relieve pressure", []HostMemoryPressure{balloonDeficit(64), low}, nil, []string{"evict", "sample", "evict", "sample"}, nil},
		{"victims exhausted under pressure", []HostMemoryPressure{balloonDeficit(64), balloonDeficit(32)}, nil, []string{"evict", "sample", "evict", "sample", "empty"}, []int64{32}},
		{"missing sample prevents inflation", []HostMemoryPressure{{}}, unavailable, []string{"evict", "sample"}, nil},
		{"zero total under PSI", []HostMemoryPressure{{PSI: PSIDecision{Supported: true, MemoryLevel: PressureLevelElevated}}}, errBalloonHostMemoryTotal, []string{"evict", "sample"}, nil},
		{"negative total", []HostMemoryPressure{{TotalBytes: -1}}, errBalloonHostMemoryTotal, []string{"evict", "sample"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
			vm := lab.vms["vm"]
			var events []string
			sampled := 0
			report, err := lab.BalloonReclaimController.reconcile(t.Context(), balloonDeficit(128), []SandboxBalloonCandidate{balloonCandidate("vm")},
				func(context.Context, time.Time) (bool, error) {
					checkBalloonPatches(t, vm)
					if sampled == len(tc.samples) {
						events = append(events, "empty")
						return false, nil
					}
					events = append(events, "evict")
					return true, nil
				},
				func(context.Context) (HostMemoryPressure, error) {
					checkBalloonPatches(t, vm)
					events = append(events, "sample")
					sampled++
					if tc.err == unavailable {
						return HostMemoryPressure{}, unavailable
					}
					return tc.samples[sampled-1], nil
				},
			)
			if !errors.Is(err, tc.err) || !slices.Equal(events, tc.want) || report.Inflated != len(tc.patches) {
				t.Fatalf("reconciliation = %+v, %v; events = %v, want %v", report, err, events, tc.want)
			}
			if tc.err == errBalloonHostMemoryTotal && (report.Errors != 1 || lab.Metrics().Errors != 1) {
				t.Fatalf("invalid memory sample not counted: %+v, %+v", report, lab.Metrics())
			}
			checkBalloonPatches(t, vm, tc.patches...)
		})
	}
}

func TestBalloonStandbyReclaimRefreshesGuestSafety(t *testing.T) {
	lab := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
	vm := lab.vms["vm"]
	high := balloonDeficit(128)
	victim := true
	report, err := lab.BalloonReclaimController.reconcile(t.Context(), high, []SandboxBalloonCandidate{balloonCandidate("vm")},
		func(context.Context, time.Time) (bool, error) {
			evicted := victim
			victim = false
			return evicted, nil
		},
		func(context.Context) (HostMemoryPressure, error) {
			vm.mu.Lock()
			vm.stats.OOMKill++
			vm.mu.Unlock()
			return high, nil
		},
	)
	mustOK(t, err)
	checkBalloonDecision(t, report.Decisions[0], "skipped_guest_pressure", 0, 0)
	checkBalloonPatches(t, vm)
}

func TestBalloonStandbySafetyDeflatesDuringIdleDwellAndCooldown(t *testing.T) {
	evictionFailed := errors.New("standby eviction failed")
	for _, tc := range []struct {
		name       string
		sample     HostMemoryPressure
		err        error
		wantTarget int64
		wantStarts int
	}{
		{"pressure drops to deadband", HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 300 << 20}, nil, 96, 1},
		{"pressure drops below low watermark", HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 900 << 20}, nil, 0, 1},
		{"first eviction fails", HostMemoryPressure{}, evictionFailed, 96, 1},
		{"later eviction fails", balloonDeficit(64), evictionFailed, 96, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newBalloonLab(t, BalloonReclaimConfig{}, "before", "after", "healthy")
			before, after, healthy := balloonCandidate("before"), balloonCandidate("after"), balloonCandidate("healthy")
			lab.reconcile(t, balloonDeficit(256), before, after)
			before.LastActiveAt, after.LastActiveAt = lab.now(), lab.now()
			bumpOOM := func(vm *balloonTestVM) {
				vm.mu.Lock()
				vm.stats.OOMKill++
				vm.mu.Unlock()
			}
			bumpOOM(lab.vms["before"])

			high := balloonDeficit(64)
			high.PSI = PSIDecision{Supported: true, MemoryLevel: PressureLevelElevated}
			starts, samples := 0, 0
			report, err := lab.BalloonReclaimController.reconcile(t.Context(), high, []SandboxBalloonCandidate{before, after, healthy},
				func(context.Context, time.Time) (bool, error) {
					starts++
					checkBalloonPatches(t, lab.vms["before"], 128, 96)
					checkBalloonPatches(t, lab.vms["after"], 128)
					if tc.err != nil && starts == tc.wantStarts {
						bumpOOM(lab.vms["after"])
						return false, tc.err
					}
					return true, nil
				},
				func(context.Context) (HostMemoryPressure, error) {
					samples++
					if samples > 1 || tc.sample.TotalBytes == 0 {
						t.Fatal("sampled pressure without a successful eviction")
					}
					if tc.err == nil {
						bumpOOM(lab.vms["after"])
					}
					return tc.sample, nil
				},
			)
			wantSamples := tc.wantStarts
			if tc.err != nil {
				wantSamples--
			}
			if !errors.Is(err, tc.err) || starts != tc.wantStarts || samples != wantSamples || report.Deflated != 2 || report.Inflated != 0 {
				t.Fatalf("reconciliation = %+v, %v; eviction calls = %d, pressure samples = %d", report, err, starts, samples)
			}
			checkBalloonDecision(t, report.Decisions[0], "deflated", 128, 96)
			checkBalloonDecision(t, report.Decisions[1], "deflated", 128, tc.wantTarget)
			checkBalloonPatches(t, lab.vms["after"], 128, tc.wantTarget)
			checkBalloonPatches(t, lab.vms["healthy"])
		})
	}
}

func TestBalloonStandbyReclaimDoesNotDelayDeflation(t *testing.T) {
	t.Run("pressure drop does not reclaim", func(t *testing.T) {
		lab := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
		candidate := balloonCandidate("vm")
		lab.reconcile(t, balloonDeficit(128), candidate)
		lab.advance(time.Minute)
		low := HostMemoryPressure{TotalBytes: 8192 << 20, AvailableBytes: 4096 << 20}
		report, err := lab.BalloonReclaimController.reconcile(t.Context(), low, []SandboxBalloonCandidate{candidate},
			func(context.Context, time.Time) (bool, error) {
				t.Fatal("deflation on low pressure asked for standby eviction")
				return false, nil
			}, nil)
		mustOK(t, err)
		if report.Deflated != 1 {
			t.Fatalf("deflation missing: %+v", report)
		}
		checkBalloonPatches(t, lab.vms["vm"], 128, 0)
	})
	for _, action := range []string{"wake", "disable"} {
		t.Run(action, func(t *testing.T) {
			lab := newBalloonLab(t, BalloonReclaimConfig{}, "unsafe", "idle")
			unsafe, idle := balloonCandidate("unsafe"), balloonCandidate("idle")
			lab.reconcile(t, balloonDeficit(256), unsafe, idle)
			lab.advance(time.Minute)
			vm := lab.vms["unsafe"]
			vm.mu.Lock()
			vm.stats.OOMKill++
			vm.mu.Unlock()

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			entered, release := make(chan struct{}), make(chan struct{})
			type result struct {
				report BalloonReconcileReport
				err    error
			}
			done := make(chan result, 1)
			go func() {
				report, err := lab.BalloonReclaimController.reconcile(ctx, balloonDeficit(64), []SandboxBalloonCandidate{unsafe, idle},
					func(ctx context.Context, _ time.Time) (bool, error) {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
						}
						return false, nil
					}, nil)
				done <- result{report, err}
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("eviction never began")
			}
			checkBalloonPatches(t, vm, 128, 96) // Guest safety preempts eviction.

			if action == "wake" {
				woken := make(chan error, 1)
				go func() { woken <- lab.DeflateForWake(ctx, "idle") }()
				select {
				case err := <-woken:
					mustOK(t, err)
				case <-ctx.Done():
					t.Fatal("wake waited for eviction")
				}
				checkBalloonPatches(t, lab.vms["idle"], 128, 0)
				close(release)
			} else {
				// The policy change itself must unwind the wait; leave
				// release open until the sweep has returned memory.
				go lab.applyPolicy(nil)
			}
			select {
			case got := <-done:
				mustOK(t, got.err)
				if got.report.Inflated != 0 {
					t.Fatalf("pending plan inflated after %s: %+v", action, got.report)
				}
			case <-ctx.Done():
				t.Fatalf("standby work blocked %s", action)
			}
			checkBalloonPatches(t, lab.vms["idle"], 128, 0)
			if action == "disable" {
				checkBalloonPatches(t, vm, 128, 96, 0)
			}
		})
	}
}

// The VM applies the inflation, but the caller never gets its acknowledgement.
type balloonLostAckDriver struct{ BalloonDriver }

func (d balloonLostAckDriver) SetBalloonTarget(ctx context.Context, id string, amountMiB int64) error {
	err := d.BalloonDriver.SetBalloonTarget(ctx, id, amountMiB)
	if err == nil && amountMiB > 0 {
		return context.DeadlineExceeded
	}
	return err
}

func TestBalloonReclaimLostPatchAck(t *testing.T) {
	for _, tc := range []struct {
		action string
		start  int64
	}{
		{"wake", 0}, {"pressure-drop", 0}, {"reconcile", 0},
		{"wake", 32}, {"reconcile", 32},
	} {
		t.Run(fmt.Sprintf("%s-from-%d", tc.action, tc.start), func(t *testing.T) {
			ctx := t.Context()
			l := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
			l.driver = balloonLostAckDriver{l.driver}
			vm, guest := l.vms["vm"], balloonCandidate("vm")
			vm.sample(tc.start, tc.start, 768)
			_, err := l.Reconcile(ctx, balloonDeficit(64), []SandboxBalloonCandidate{guest})
			target := tc.start + 64
			if !errors.Is(err, context.DeadlineExceeded) || vm.snapshot().stats.TargetMiB != target || l.Metrics().CurrentReclaimedBytes != tc.start<<20 {
				t.Fatalf("unconfirmed inflation: %+v, %v", l.Metrics(), err)
			}

			switch tc.action {
			case "wake":
				mustOK(t, l.DeflateForWake(ctx, "vm"))
			case "pressure-drop":
				mustOK(t, l.DeflateOnPressureDrop(ctx))
			case "reconcile":
				low := HostMemoryPressure{TotalBytes: 1024 << 20, AvailableBytes: 900 << 20}
				checkBalloonDecision(t, l.reconcile(t, low, guest).Decisions[0], "deflated", target, 0)
			}
			checkBalloonPatches(t, vm, target, 0)
			stats, m := vm.snapshot().stats, l.Metrics()
			if stats.TargetMiB != 0 || stats.ActualMiB != 0 || m.CurrentReclaimedBytes != 0 || m.Deflations != 1 || m.Errors != 1 {
				t.Fatalf("guest still inflated or miscounted: %+v, %+v", stats, m)
			}
		})
	}
}

func TestBalloonReclaimObservedTargetChange(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "vm")
	_, err := l.ConfigureSandboxDefault(t.Context(), "vm", 1024)
	mustOK(t, err)
	l.vms["vm"].sample(64, 32, 768)
	low := HostMemoryPressure{TotalBytes: 1024 << 20, AvailableBytes: 900 << 20}
	checkBalloonDecision(t, l.reconcile(t, low, balloonCandidate("vm")).Decisions[0], "deflated", 64, 0)
	checkBalloonPatches(t, l.vms["vm"], 0)
	if m := l.Metrics(); m.CurrentReclaimedBytes != 0 || m.BytesReturned != 64<<20 {
		t.Fatalf("resynced target miscounted: %+v", m)
	}
}

func TestBalloonReclaimErrorIsolationAndForget(t *testing.T) {
	l := newBalloonLab(t, BalloonReclaimConfig{}, "badstats", "badpatch", "healthy", "other")
	l.vms["badstats"].fail("GET")
	l.vms["badpatch"].fail("PATCH")
	ctx := t.Context()
	candidates := []SandboxBalloonCandidate{balloonCandidate("badstats"), balloonCandidate("missing"), balloonCandidate("badpatch"), balloonCandidate("healthy")}
	r, err := l.Reconcile(ctx, balloonDeficit(200), candidates)
	if !worker.IsFCBalloonStatus(err, 500) || !errors.Is(err, os.ErrNotExist) || r.Errors != 3 || r.Inflated != 1 {
		t.Fatalf("lost sibling failures: %+v, %v", r, err)
	}
	for _, d := range r.Decisions[:3] {
		if d.Action != "error" || d.Err == nil || !strings.Contains(err.Error(), d.SandboxID) || d.NewTargetMiB != 0 {
			t.Fatalf("missing or misaccounted failure: %+v", d)
		}
	}
	checkBalloonDecision(t, r.Decisions[3], "inflated", 0, 100)
	checkBalloonPatches(t, l.vms["healthy"], 100)
	if m := l.Metrics(); m.Errors != 3 || m.Inflations != 1 || m.CurrentReclaimedBytes != 100<<20 {
		t.Fatalf("failed adjustments counted: %+v", m)
	}
	l.ForgetSandbox("healthy")
	l.ForgetSandbox("healthy")
	if m := l.Metrics(); m.CurrentReclaimedBytes != 0 || m.BytesReturned != 0 || m.Deflations != 0 {
		t.Fatalf("forget leaked target or fabricated a deflation: %+v", m)
	}
	l.vms["healthy"].sample(0, 0, 768)
	l.vms["badpatch"].fail("")
	r = l.reconcile(t, balloonDeficit(300), balloonCandidate("healthy"), balloonCandidate("badpatch"), balloonCandidate("other"))
	if r.Inflated != 3 || l.Metrics().CurrentReclaimedBytes != 300<<20 {
		t.Fatalf("old lifetime or failed PATCH poisoned retry: %+v, %+v", r, l.Metrics())
	}
	l.vms["healthy"].fail("PATCH")
	l.vms["badpatch"].fail("PATCH")
	err = l.DeflateOnPressureDrop(ctx)
	if !worker.IsFCBalloonStatus(err, 500) || !strings.Contains(err.Error(), "healthy") || !strings.Contains(err.Error(), "badpatch") {
		t.Fatalf("pressure-drop errors not joined: %v", err)
	}
	checkBalloonPatches(t, l.vms["other"], 100, 0)
	if err := l.DeflateForWake(ctx, "healthy"); !worker.IsFCBalloonStatus(err, 500) {
		t.Fatalf("wake error lost: %v", err)
	}
	if m := l.Metrics(); m.Errors != 6 || m.Deflations != 1 || m.BytesReturned != 100<<20 || m.CurrentReclaimedBytes != 200<<20 {
		t.Fatalf("failed deflation changed target: %+v", m)
	}
}

// Use synctest's clock so the number of concurrent GET and PATCH waves is
// observable without depending on scheduler or socket latency under -race.
const balloonRPCLatency = 100 * time.Millisecond

type timedBalloonDriver struct {
	BalloonDriver
	stallMethod string
}

func (d timedBalloonDriver) wait(ctx context.Context, method, id string) error {
	if id == "stalled" && method == d.stallMethod {
		<-ctx.Done()
	} else {
		time.Sleep(balloonRPCLatency)
	}
	return ctx.Err()
}

func (d timedBalloonDriver) GetBalloonStats(ctx context.Context, id string) (worker.FCBalloonStats, error) {
	return worker.FCBalloonStats{TotalMemory: 1024 << 20, AvailableMemory: 768 << 20}, d.wait(ctx, "GET", id)
}

func (d timedBalloonDriver) SetBalloonTarget(ctx context.Context, id string, _ int64) error {
	return d.wait(ctx, "PATCH", id)
}

func TestBalloonReclaimParallel(t *testing.T) {
	const count = 64
	candidates := make([]SandboxBalloonCandidate, count)
	for i := range candidates {
		candidates[i] = balloonCandidate(fmt.Sprintf("vm-%02d", count-1-i))
	}
	for _, tc := range []struct{ limit, workers int }{{0, 16}, {8, 8}, {64, 16}} {
		t.Run(fmt.Sprintf("limit-%d", tc.limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, err := NewBalloonReclaimController(timedBalloonDriver{}, BalloonReclaimConfig{MaxConcurrency: tc.limit})
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				r, err := c.Reconcile(t.Context(), balloonDeficit(32*count+1), candidates)
				if err != nil || r.Inflated != count || len(r.Decisions) != count {
					t.Fatalf("parallel reconcile: %+v, %v", r, err)
				}
				want := 2 * time.Duration(count/tc.workers) * balloonRPCLatency
				if elapsed := time.Since(start); elapsed != want {
					t.Fatalf("GET and PATCH took %v, want %v with %d workers", elapsed, want, tc.workers)
				}
				for i, d := range r.Decisions {
					if d.SandboxID != candidates[i].SandboxID {
						t.Fatalf("decision %d for %s, want %s", i, d.SandboxID, candidates[i].SandboxID)
					}
					target := int64(32)
					if d.SandboxID == "vm-00" {
						target++ // The first ID is the last candidate.
					}
					checkBalloonDecision(t, d, "inflated", 0, target)
				}
			})
		})
	}
}

func TestBalloonReclaimPerVMTimeout(t *testing.T) {
	for _, method := range []string{"GET", "PATCH"} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, err := NewBalloonReclaimController(timedBalloonDriver{stallMethod: method}, BalloonReclaimConfig{})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				start := time.Now()
				r, err := c.Reconcile(ctx, balloonDeficit(128), []SandboxBalloonCandidate{balloonCandidate("stalled"), balloonCandidate("healthy")})
				if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || r.Errors != 1 || r.Inflated != 1 {
					t.Fatalf("timeout not isolated: %+v, %v", r, err)
				}
				if elapsed := time.Since(start); elapsed != 250*time.Millisecond+balloonRPCLatency {
					t.Fatalf("unexpected reconcile duration: %v", elapsed)
				}
				checkBalloonDecision(t, r.Decisions[0], "error", 0, 0)
				if !errors.Is(r.Decisions[0].Err, context.DeadlineExceeded) {
					t.Fatalf("stalled VM lost its timeout: %+v", r.Decisions[0])
				}
				target := int64(128)
				if method == "PATCH" {
					target = 64 // Both guests contributed to allocation before the PATCH timed out.
				}
				checkBalloonDecision(t, r.Decisions[1], "inflated", 0, target)
			})
		})
	}
}

func TestBalloonReclaimConcurrentFences(t *testing.T) {
	for _, action := range []string{"mark", "wake", "forget and reuse", "reconfigure", "mark during PATCH", "mark during sibling poll"} {
		t.Run(action, func(t *testing.T) {
			l := newBalloonLab(t, BalloonReclaimConfig{PerVMTimeout: 2 * time.Second}, "vm", "sibling")
			vm := l.vms["vm"]
			blocked, method := vm, "GET"
			candidates := []SandboxBalloonCandidate{balloonCandidate("vm")}
			if action == "mark during PATCH" {
				method = "PATCH"
			} else if action == "mark during sibling poll" {
				blocked = l.vms["sibling"]
				candidates = append(candidates, balloonCandidate("sibling"))
			}
			arrived, release := blocked.pause(method)
			defer release()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type outcome struct {
				report BalloonReconcileReport
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				r, err := l.Reconcile(ctx, balloonDeficit(128), candidates)
				done <- outcome{r, err}
			}()
			select {
			case <-arrived:
			case <-ctx.Done():
				t.Fatal("request did not arrive")
			}
			var wantPatches []int64
			wantAction := "skipped_active"
			switch action {
			case "mark", "mark during sibling poll":
				l.MarkSandboxActive("vm", l.now())
			case "mark during PATCH":
				l.MarkSandboxActive("vm", l.now())
				wantPatches = []int64{128, 0}
			case "wake":
				if err := l.DeflateForWake(ctx, "vm"); err != nil {
					t.Fatal(err)
				}
				wantPatches = []int64{0}
			case "forget and reuse", "reconfigure":
				wantAction = "unchanged"
				if action == "forget and reuse" {
					l.ForgetSandbox("vm")
					wantAction = "skipped_state"
				}
				if _, err := l.ConfigureSandboxDefault(ctx, "vm", 1024); err != nil {
					t.Fatal(err)
				}
			}
			release()
			select {
			case got := <-done:
				if got.err != nil || got.report.Decisions[0].Action != wantAction {
					t.Fatalf("stale reconciliation: %+v, %v", got.report, got.err)
				}
			case <-ctx.Done():
				t.Fatal("reconcile did not finish")
			}
			checkBalloonPatches(t, vm, wantPatches...)
			if vm.snapshot().stats.TargetMiB != 0 || (len(candidates) == 1 && l.Metrics().CurrentReclaimedBytes != 0) {
				t.Fatalf("fenced target remained inflated: %+v", l.Metrics())
			}
		})
	}
}

func TestBalloonReclaimConcurrentLifecycle(t *testing.T) {
	const count = 12
	var ids []string
	var candidates []SandboxBalloonCandidate
	for i := range count {
		id := fmt.Sprintf("vm-%02d", i)
		ids = append(ids, id)
		candidates = append(candidates, balloonCandidate(id))
	}
	l := newBalloonLab(t, BalloonReclaimConfig{IdleDwellTime: time.Nanosecond, Cooldown: time.Nanosecond}, ids...)
	ctx := t.Context()
	l.reconcile(t, balloonDeficit(1200), candidates...)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for kind := range 10 {
		wg.Go(func() {
			<-start
			for i := range 24 {
				l.advance(time.Millisecond)
				id := ids[(i+kind)%count]
				var err error
				switch kind {
				case 0, 1, 2:
					p := balloonDeficit(1200)
					if (i+kind)%4 == 0 {
						p.AvailableBytes, p.TargetFreeBytes = p.TotalBytes, 0
					}
					_, err = l.Reconcile(ctx, p, candidates)
				case 3, 4:
					err = l.DeflateForWake(ctx, id)
				case 5:
					err = l.DeflateOnPressureDrop(ctx)
				case 6:
					_, err = l.ConfigureSandboxDefault(ctx, id, 1024)
				case 7:
					l.MarkSandboxActive(id, l.now())
				case 8:
					l.ForgetSandbox(id)
				case 9:
					for range 100 {
						m := l.Metrics()
						if m.CurrentReclaimedBytes < 0 || m.CurrentReclaimedBytes > count*512<<20 {
							t.Errorf("impossible live gauge: %+v", m)
							return
						}
					}
				}
				if err != nil {
					t.Errorf("concurrent operation %d on %s: %v", kind, id, err)
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
	// Rediscover any still-running VM forgotten by the last iteration, then
	// compare the gauge to the remote targets before and after a full drain.
	l.advance(time.Second)
	neutral := HostMemoryPressure{TotalBytes: 1000 << 20, AvailableBytes: 300 << 20}
	l.reconcile(t, neutral, candidates...)
	var total int64
	var inflated uint64
	for id, vm := range l.vms {
		state := vm.snapshot()
		if len(state.patches) == 0 || state.patches[0] != 100 {
			t.Fatalf("missing initial pressure allocation for %s: %v", id, state.patches)
		}
		for _, target := range state.patches {
			if target < 0 || target > 512 {
				t.Errorf("unsafe PATCH on %s: %d", id, target)
			}
		}
		total += state.stats.TargetMiB
		if state.stats.TargetMiB > 0 {
			inflated++
		}
	}
	before := l.Metrics()
	if before.CurrentReclaimedBytes != total<<20 || before.Errors != 0 || before.Inflations < count || before.BytesReclaimed < 1200<<20 {
		t.Fatalf("metrics disagree with %d MiB on sockets: %+v", total, before)
	}
	if err := l.DeflateOnPressureDrop(ctx); err != nil {
		t.Fatal(err)
	}
	after := l.Metrics()
	if after.CurrentReclaimedBytes != 0 || after.Deflations != before.Deflations+inflated || after.BytesReturned != before.BytesReturned+uint64(total)<<20 || after.Errors != 0 {
		t.Fatalf("inconsistent final accounting: before=%+v after=%+v", before, after)
	}
	for id, vm := range l.vms {
		if got := vm.snapshot().stats.TargetMiB; got != 0 {
			t.Errorf("%s still inflated by %d MiB", id, got)
		}
	}
}

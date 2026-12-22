package worker

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartupMemoryForecastUnknownOvercommitReopensAndSettles(t *testing.T) {
	for _, persisted := range []bool{false, true} {
		t.Run(fmt.Sprintf("persisted-pool=%t", persisted), func(t *testing.T) {
			cfg := NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: MeasuredHeadroom,
				MemoryPoolBytes: 128 << 20, StartupMemoryPercent: 10,
			}
			reader := numericReader()
			n, err := openNodeResources(cfg, reader, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { n.Close() })
			n.mu.Lock()
			n.frame = reader.sample(time.Now(), n.starting)
			n.mu.Unlock()
			claim := acquireResource(t, n, "unknown-overcommit", 1, 512<<20)
			n.mu.Lock()
			claim.runtimeCPUUnknown = true
			err = n.runtimeCPUUnknownLocked(claim.sid, errors.New("runtime CPU custody unknown"))
			n.mu.Unlock()
			if err == nil {
				t.Fatal("runtime CPU custody uncertainty was not retained")
			}
			finishResource(t, claim, true, false)
			if err := n.Close(); err != nil {
				t.Fatal(err)
			}
			if persisted {
				cfg.MemoryPoolBytes = 0
			}
			reader = numericReader()
			reopened, err := openNodeResources(cfg, reader, time.Hour)
			if err != nil {
				t.Fatalf("unchanged overcommitted pool could not reopen for settlement: %v", err)
			}
			defer reopened.Close()
			reopened.mu.Lock()
			reopened.frame = reader.sample(time.Now(), reopened.starting)
			reopened.mu.Unlock()
			status := reopened.Status()
			if status.MemoryPoolBytes != 128<<20 || status.CommittedMemoryBytes != 512<<20 || status.PendingMemoryBytes != 0 || status.Reason != "" {
				t.Fatalf("overcommitted custody became invalid or lost its charge: %+v", status)
			}
			retained, err := reopened.HasResponsibility()
			if err != nil || !retained {
				t.Fatalf("overcommitment blocked custody observation: retained=%t err=%v", retained, err)
			}
			projection := reopened.ObservePlacementCapacity(context.Background())
			if projection.Capacity.Availability != "available" || projection.Capacity.AvailableMemoryBytes != 0 || projection.Capacity.CommittedMemoryBytes != 512<<20 || projection.ResourceEpoch == "" {
				t.Fatalf("overcommitment invalidated placement evidence: %+v", projection)
			}
			if a := reopened.Admission(1, 512<<20); a.Accepting || a.AvailableMemoryBytes != -(384<<20) {
				t.Fatalf("overcommitted admission lost its signed deficit: %+v", a)
			}
			if _, err := reopened.Acquire(context.Background(), "must-wait-for-settlement", "/owned/home", 1, 512<<20); !errors.Is(err, ErrResourceUnavailable) {
				t.Fatalf("overcommitted pool admitted new work: %v", err)
			}
			if err := reopened.ConfirmAbsent(claim.sid, "/owned/home"); err != nil {
				t.Fatalf("overcommitment blocked absence settlement: %v", err)
			}
			if a := reopened.Admission(1, 512<<20); !a.Accepting {
				t.Fatalf("settled pool did not regain admission: %+v", a)
			}
			next := acquireResource(t, reopened, "after-settlement", 1, 512<<20)
			finishResource(t, next, false, false)
		})
	}
}

func seedPolicyChangeCustody(t *testing.T, n *NodeResources, custody string) {
	t.Helper()
	var statement string
	switch custody {
	case "drained":
		return
	case "resident":
		statement = `INSERT INTO resident(sid,bytes,charged,phase,owner) VALUES('held',67108864,0,'resident','/owned/home')`
	case "disk orphan":
		statement = "CREATE TABLE IF NOT EXISTS " + diskResidentDefinition + `;
			PRAGMA foreign_keys=OFF;
			INSERT INTO disk_resident(sid,owner,disk_bytes,disk_inodes,phase)
			VALUES('orphan','/owned/home',1048576,16,'unknown');
			PRAGMA foreign_keys=ON`
	case "runtime CPU orphan":
		statement = "CREATE TABLE IF NOT EXISTS " + runtimeCPUResourceRunDefinition + `;
			PRAGMA foreign_keys=OFF;
			INSERT INTO runtime_cpu_run VALUES('orphan','/owned/home','op','{}','intent');
			PRAGMA foreign_keys=ON`
	default:
		t.Fatalf("unknown custody fixture %q", custody)
	}
	if _, err := n.db.Exec(statement); err != nil {
		t.Fatal(err)
	}
}

func TestResourcePoolReopenWithExplicitMemoryChange(t *testing.T) {
	const oldPool = 128 << 20
	for _, tc := range []struct {
		name, custody string
		target, total int64
		wantError     string
	}{
		{name: "drained shrink fits reduced frame", custody: "drained", target: 64 << 20, total: systemReserveBytes + 64<<20},
		{name: "shrink exceeds frame", custody: "drained", target: 64 << 20, total: systemReserveBytes + 64<<20 - 1, wantError: "current total memory limit"},
		{name: "expansion exceeds frame", custody: "drained", target: 192 << 20, total: systemReserveBytes + 192<<20 - 1, wantError: "current total memory limit"},
		{name: "uncharged resident blocks shrink", custody: "resident", target: 64 << 20, wantError: "explicit drain"},
		{name: "orphaned disk reservation blocks shrink", custody: "disk orphan", target: 64 << 20, wantError: "explicit drain"},
		{name: "orphaned runtime CPU intent blocks shrink", custody: "runtime CPU orphan", target: 64 << 20, wantError: "explicit drain"},
		{name: "occupied expansion still works", custody: "resident", target: 192 << 20, total: systemReserveBytes + 192<<20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: oldPool, MemoryPolicy: MeasuredHeadroom,
			}
			if tc.custody == "disk orphan" {
				cfg.Disk = testDiskConfig(t.TempDir())
			}
			open := func(cfg NodeResourceConfig, total int64) (*NodeResources, error) {
				r := newDiskNumericReader(testDiskFrame())
				if total != 0 {
					r.total, r.available = total, min(r.available, total)
				}
				return openNodeResources(cfg, r, time.Hour)
			}
			first, err := open(cfg, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { first.Close() })
			id := first.Identity()
			seedPolicyChangeCustody(t, first, tc.custody)
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			cfg.MemoryPoolBytes = tc.target
			changed, err := open(cfg, tc.total)
			wantPool := int64(oldPool)
			if tc.wantError != "" {
				if err == nil {
					changed.Close()
					t.Fatal("unsafe memory pool change was accepted")
				}
				if !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("memory pool change failed for the wrong reason: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				wantPool = tc.target
				if changed.Identity() != id || changed.Status().MemoryPoolBytes != wantPool {
					t.Fatalf("reopened with wrong pool or identity: %+v", changed.Status())
				}
				if err := changed.Close(); err != nil {
					t.Fatal(err)
				}
			}
			cfg.MemoryPoolBytes = 0
			reopened, err := open(cfg, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			status := reopened.Status()
			if status.MemoryPoolBytes != wantPool || reopened.Identity() != id {
				t.Fatalf("memory pool or identity changed on restart: %+v", status)
			}
			if tc.custody == "resident" && (status.TrackedResidents != 1 || status.CommittedMemoryBytes != 0) {
				t.Fatalf("uncharged resident custody lost: %+v", status)
			}
			if tc.custody == "disk orphan" && (status.CommittedDiskBytes != 1<<20 || status.CommittedDiskInodes != 16) {
				t.Fatalf("orphan disk custody lost: %+v", status)
			}
			if tc.custody == "runtime CPU orphan" {
				var state string
				if err := reopened.db.QueryRow("SELECT state FROM runtime_cpu_run WHERE sid='orphan'").Scan(&state); err != nil || state != "intent" {
					t.Fatalf("orphan runtime CPU custody lost: state=%q err=%v", state, err)
				}
			}
		})
	}
}

func TestStartupMemoryForecastRuntimeCPUUnknownKeepsFullCharge(t *testing.T) {
	reader := numericReader()
	n, err := openNodeResources(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: MeasuredHeadroom,
		MemoryPoolBytes: 1 << 30, StartupMemoryPercent: 10,
	}, reader, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.mu.Unlock()
	claim := acquireResource(t, n, "unknown-runtime", 1, 512<<20)
	n.mu.Lock()
	claim.runtimeCPUUnknown = true
	err = n.runtimeCPUUnknownLocked(claim.sid, errors.New("runtime CPU custody unknown"))
	promoted := n.committed
	n.mu.Unlock()
	if err == nil || promoted != 512<<20 {
		t.Fatalf("UNKNOWN runtime custody did not promote forecast: committed=%d err=%v", promoted, err)
	}
	finishResource(t, claim, true, false)
	status := n.Status()
	if status.CommittedMemoryBytes != 512<<20 || status.PendingMemoryBytes != 0 {
		t.Fatalf("Finish weakened UNKNOWN runtime custody: %+v", status)
	}
}

func TestStartupMemoryForecastAdmission(t *testing.T) {
	for _, tc := range []struct {
		percent, claims int
		forecast        int64
	}{
		{percent: 100, claims: 2, forecast: 512 << 20},
		{percent: 10, claims: 19, forecast: 52 << 20},
	} {
		t.Run(fmt.Sprint(tc.percent), func(t *testing.T) {
			reader := numericReader()
			n, err := openNodeResources(NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: MeasuredHeadroom,
				MemoryPoolBytes: 1 << 30, StartupMemoryPercent: tc.percent,
			}, reader, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			n.mu.Lock()
			n.frame = reader.sample(time.Now(), n.starting)
			n.publishCapacityLocked()
			n.mu.Unlock()
			var claims []*StartupClaim
			for index := range tc.claims {
				if a := n.Admission(1, 512<<20); !a.Accepting {
					t.Fatalf("claim %d refused: %+v", index+1, a)
				}
				claims = append(claims, acquireResource(t, n, fmt.Sprintf("memory-%d", index), 1, 512<<20))
			}
			if a := n.Admission(1, 512<<20); a.Accepting {
				t.Fatalf("startup memory forecast over-admitted: %+v", a)
			}
			if _, err := n.Acquire(context.Background(), "over-budget", "/owned/home", 1, 512<<20); !errors.Is(err, ErrResourceUnavailable) {
				t.Fatalf("full forecast pool accepted another claim: %v", err)
			}
			status := n.Status()
			if status.CommittedMemoryBytes != int64(tc.claims)*tc.forecast || status.PendingMemoryBytes != status.CommittedMemoryBytes {
				t.Fatalf("startup memory forecast was not charged once: %+v", status)
			}
			for _, claim := range claims {
				finishResource(t, claim, false, false)
			}
		})
	}
}

func TestStartupMemoryForecastPreservesGeometryAndReadyRelease(t *testing.T) {
	reader := numericReader()
	n, err := openNodeResources(NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: MeasuredHeadroom,
		MemoryPoolBytes: 128 << 20, StartupMemoryPercent: 10,
	}, reader, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.mu.Lock()
	n.frame = reader.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	if !n.Admission(1, 512<<20).Accepting {
		t.Fatal("declared geometry larger than pool refused despite fitting forecast")
	}
	claim := acquireResource(t, n, "forecast", 1, 512<<20)
	assertCharge := func(want int64) {
		t.Helper()
		var declared, charged int64
		if err := n.db.QueryRow("SELECT bytes,charged FROM resident WHERE sid='forecast'").Scan(&declared, &charged); err != nil {
			t.Fatal(err)
		}
		if declared != 512<<20 || charged != want || n.Status().CommittedMemoryBytes != want {
			t.Fatalf("declared=%d charged=%d want charge=%d status=%+v", declared, charged, want, n.Status())
		}
	}
	assertCharge(52 << 20)
	finishResource(t, claim, true, true)
	assertCharge(0)
	claim = acquireResource(t, n, "forecast", 1, 512<<20)
	assertCharge(52 << 20)
	finishResource(t, claim, true, false)
	assertCharge(52 << 20)
	claim = acquireResource(t, n, "forecast", 1, 512<<20)
	assertCharge(52 << 20)
	finishResource(t, claim, true, true)
	assertCharge(0)
	n.mu.Lock()
	n.frame.memory = systemReserveBytes + (51 << 20)
	n.publishCapacityLocked()
	n.mu.Unlock()
	if n.Admission(1, 512<<20).Accepting {
		t.Fatal("forecast bypassed observed memory headroom minus reserve")
	}
}

func TestStartupMemoryForecastReacquireAfterReopen(t *testing.T) {
	for _, tc := range []struct {
		name       string
		oldPercent int
		failWrite  bool
	}{
		{"larger prior charge", 100, false},
		{"smaller prior charge", 10, false},
		{"rollback with unprobed credit", 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "node")
			open := func(percent int) *NodeResources {
				t.Helper()
				reader := numericReader()
				n, err := openNodeResources(NodeResourceConfig{
					StateDir: dir, MemoryPolicy: MeasuredHeadroom,
					MemoryPoolBytes: 8 << 30, StartupMemoryPercent: percent,
				}, reader, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				n.mu.Lock()
				n.frame = reader.sample(time.Now(), n.starting)
				n.mu.Unlock()
				return n
			}
			first := open(tc.oldPercent)
			finishResource(t, acquireResource(t, first, "prior", 1000, 1<<30), true, false)
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			// Open charges the row, but with ample headroom the first waiter
			// does not discover its credit until the write transaction.
			n := open(25)
			defer n.Close()
			prior := StartupMemoryDemand(1<<30, tc.oldPercent)
			const forecast = 256 << 20
			check := func(want, pending int64) {
				t.Helper()
				var charged int64
				if err := n.readHandle().QueryRow("SELECT charged FROM resident WHERE sid='prior'").Scan(&charged); err != nil {
					t.Fatal(err)
				}
				if s := n.Status(); charged != want || s.CommittedMemoryBytes != want || s.PendingMemoryBytes != pending {
					t.Fatalf("want charge=%d pending=%d; got durable=%d status=%+v", want, pending, charged, s)
				}
			}
			if tc.failWrite {
				if _, err := n.db.Exec("CREATE TRIGGER fail_reservation BEFORE UPDATE ON resident BEGIN SELECT RAISE(ABORT,'reservation failed'); END"); err != nil {
					t.Fatal(err)
				}
				if c, err := n.Acquire(t.Context(), "prior", "/owned/home", 1000, 1<<30); c != nil || err == nil || !strings.Contains(err.Error(), "reservation failed") {
					t.Fatalf("expected failed reacquisition: claim=%v err=%v", c, err)
				}
				check(prior, 0)
				return
			}
			c := acquireResource(t, n, "prior", 1000, 1<<30)
			check(max(prior, forecast), forecast)
			finishResource(t, c, false, false)
			check(prior, 0)

			// Subsequent waiters probe the known resident before admission.
			c = acquireResource(t, n, "prior", 1000, 1<<30)
			check(max(prior, forecast), forecast)
			finishResource(t, c, true, false)
			check(max(prior, forecast), 0)

			c = acquireResource(t, n, "prior", 1000, 1<<30)
			finishResource(t, c, true, true)
			check(0, 0)
		})
	}
}

func TestStartupMemoryForecastConfigValidation(t *testing.T) {
	for _, mode := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		for _, percent := range []int{0, 1, 10, 100, 101, -1} {
			t.Run(fmt.Sprintf("%s/%d", mode, percent), func(t *testing.T) {
				cfg, err := NormalizeResourceConfigFields(NodeResourceConfig{
					StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: mode, StartupMemoryPercent: percent,
				})
				invalid := percent < 0 || percent > 100 || mode == Guaranteed && percent != 0 && percent != 100
				if invalid {
					if err == nil || !strings.Contains(err.Error(), "startupMemoryPercent") {
						t.Fatalf("invalid startup memory policy accepted: %+v %v", cfg, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				want := percent
				if want == 0 {
					want = 100
				}
				if cfg.StartupMemoryPercent != want {
					t.Fatalf("normalized percentage=%d want=%d", cfg.StartupMemoryPercent, want)
				}
			})
		}
	}
}

func TestStartupMemoryDemandRoundsUp(t *testing.T) {
	for _, tc := range []struct {
		declared int64
		percent  int
		want     int64
	}{
		{512 << 20, 10, 52 << 20},
		{128 << 20, 1, 2 << 20},
		{100 << 20, 10, 10 << 20},
		{512 << 20, 100, 512 << 20},
		{((1 << 63) - 1) &^ ((1 << 20) - 1), 100, ((1 << 63) - 1) &^ ((1 << 20) - 1)},
	} {
		if got := StartupMemoryDemand(tc.declared, tc.percent); got != tc.want {
			t.Errorf("StartupMemoryDemand(%d, %d)=%d want=%d", tc.declared, tc.percent, got, tc.want)
		}
	}
}

func TestStartupCPUReservationAdmission(t *testing.T) {
	for _, tc := range []struct {
		name    string
		perVCPU int64
		claims  int
		demand  int64
	}{
		{name: "default", claims: 2, demand: 1000},
		{name: "250m", perVCPU: 250, claims: 8, demand: 250},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := numericReader()
			n, err := openNodeResources(NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 8 << 30,
				StartupCPUMilliPerVCPU: tc.perVCPU,
				StartupOverflow:        &StartupOverflowConfig{Mode: "reject"},
			}, reader, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { n.Close() })
			n.mu.Lock()
			n.frame = reader.sample(time.Now(), n.starting)
			n.frame.freeCPU = 2000
			n.publishCapacityLocked()
			n.mu.Unlock()
			demand := n.StartupCPUDemand(1)
			if demand != tc.demand || n.StartupCPUDemand(2) != 2*tc.demand {
				t.Fatalf("startup demand for one/two vCPUs: %d/%d", demand, n.StartupCPUDemand(2))
			}
			claims := make([]*StartupClaim, 0, tc.claims)
			for index := range tc.claims {
				if a := n.Admission(demand, 128<<20); !a.Accepting {
					t.Fatalf("claim %d unexpectedly refused: %+v", index+1, a)
				}
				claims = append(claims, acquireResource(t, n, fmt.Sprintf("start-%d", index), demand, 128<<20))
			}
			if a := n.Admission(demand, 128<<20); a.Accepting || a.AvailableCPU != 0 {
				t.Fatalf("exhausted startup CPU budget advertised admission: %+v", a)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			waiting := make(chan error, 1)
			go func() {
				claim, err := n.Acquire(ctx, "waiting", "/owned/home", demand, 128<<20)
				if err == nil {
					err = claim.Finish(false, false)
				}
				waiting <- err
			}()
			waitResource(t, n, func(s NodeResourceStatus) bool { return s.Waiting == 1 })
			select {
			case err := <-waiting:
				t.Fatalf("extra claim did not wait: %v", err)
			default:
			}
			finishResource(t, claims[0], false, false)
			select {
			case err := <-waiting:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("waiting claim was not admitted after startup CPU release")
			}
			for _, claim := range claims[1:] {
				finishResource(t, claim, false, false)
			}
		})
	}
}

func TestStartupCPUReservationConfigValidation(t *testing.T) {
	for _, value := range []int64{0, 1, 1000, 1001, -1} {
		t.Run(fmt.Sprint(value), func(t *testing.T) {
			n, err := openNodeResources(NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 8 << 30,
				StartupCPUMilliPerVCPU: value,
			}, numericReader(), time.Hour)
			if value < 0 || value > 1000 {
				if n != nil {
					n.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "startupCPUMilliPerVCPU") {
					t.Fatalf("invalid startup CPU value %d: %v", value, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			want := value
			if want == 0 {
				want = 1000
			}
			if got := n.StartupCPUDemand(1); got != want {
				t.Fatalf("startup CPU default/range lost: got=%d want=%d", got, want)
			}
		})
	}
}

func TestAdmissionSharesProspectiveStartupBudget(t *testing.T) {
	for _, mode := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(mode), func(t *testing.T) {
			reader := numericReader()
			n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: mode, MemoryPoolBytes: 2 << 30}, reader, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { n.Close() })
			// Drive this accounting observation explicitly, without depending on
			// a short background sampling window during claim persistence.
			n.mu.Lock()
			n.frame = reader.sample(time.Now(), n.starting)
			n.mu.Unlock()
			first := acquireResource(t, n, "first", 1000, 1<<30)
			a := n.Admission(1000, 1<<30)
			if !a.Accepting || a.CapacityCPU != 4000 || a.AvailableCPU != 3000 || a.MemoryPoolBytes != 2<<30 || a.AvailableMemoryBytes != 1<<30 {
				t.Fatalf("pending RAM double-debited or CPU forecast lost: %+v", a)
			}
			cached := n.ObserveCapacity(context.Background())
			if cached.Availability != "available" || cached.MemoryPolicy != string(mode) || cached.CommittedMemoryBytes != 1<<30 || cached.PendingMemoryBytes != 1<<30 || cached.AvailableCPUMilli != 3000 || cached.AvailableMemoryBytes != 1<<30 || cached.TrackedResidents != nil {
				t.Fatalf("cached pending budget double-charged the pool or lost startup forecasts: %+v", cached)
			}
			second := acquireResource(t, n, "second", 1000, 1<<30)
			if a = n.Admission(1000, 1); a.Accepting || a.AvailableMemoryBytes != 0 {
				t.Fatalf("committed pool over-admitted: %+v", a)
			}
			cached = n.ObserveCapacity(context.Background())
			if cached.Availability != "available" || cached.CommittedMemoryBytes != 2<<30 || cached.PendingMemoryBytes != 2<<30 || cached.AvailableCPUMilli != 2000 || cached.AvailableMemoryBytes != 0 || cached.TrackedResidents != nil {
				t.Fatalf("cached full pool differs from admission: %+v", cached)
			}
			finishResource(t, first, true, true)
			finishResource(t, second, true, true)
			a = n.Admission(1000, 1<<30)
			if a.Accepting != (mode == MeasuredHeadroom) {
				t.Fatalf("resident policy lost: mode=%s admission=%+v", mode, a)
			}
			var residentCharge, residentHeadroom int64 = 2 << 30, 0
			if mode == MeasuredHeadroom {
				residentCharge, residentHeadroom = 0, 2<<30
			}
			cached = n.ObserveCapacity(context.Background())
			if cached.Availability != "available" || cached.CommittedMemoryBytes != residentCharge || cached.PendingMemoryBytes != 0 || cached.AvailableCPUMilli != 4000 || cached.AvailableMemoryBytes != residentHeadroom || cached.TrackedResidents != nil {
				t.Fatalf("cached resident budget lost the memory policy: %+v", cached)
			}
			// Reacquisition can credit only this reservation's durable charge;
			// the exported projection remains the budget for fresh work.
			reacquired := acquireResource(t, n, "first", 1000, 1<<30)
			var reacquiredCharge, freshHeadroom int64 = 2 << 30, 0
			if mode == MeasuredHeadroom {
				reacquiredCharge, freshHeadroom = 1<<30, 1<<30
			}
			cached = n.ObserveCapacity(context.Background())
			a = n.Admission(1000, 1<<30)
			if cached.Availability != "available" || cached.CommittedMemoryBytes != reacquiredCharge || cached.PendingMemoryBytes != 1<<30 || cached.AvailableCPUMilli != 3000 || cached.AvailableMemoryBytes != freshHeadroom || cached.TrackedResidents != nil || a.AvailableMemoryBytes != freshHeadroom || a.Accepting != (mode == MeasuredHeadroom) {
				t.Fatalf("reacquisition double-charged RAM or credited fresh work: cached=%+v admission=%+v", cached, a)
			}
			finishResource(t, reacquired, false, false)
		})
	}
}

func TestAdmissionChargesObservedMemoryAndCPUForecastOnce(t *testing.T) {
	for _, mode := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(mode), func(t *testing.T) {
			reader := numericReader()
			n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: mode, MemoryPoolBytes: 8 << 30}, reader, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { n.Close() })
			n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "reject", MaxWaitSeconds: 30}
			n.mu.Lock()
			n.frame = reader.sample(time.Now(), n.starting)
			n.mu.Unlock()
			first := acquireResource(t, n, "first", 3000, 1<<30)
			n.mu.Lock()
			n.frame.memory = systemReserveBytes + 2<<30
			n.frame.freeCPU = 4000
			n.frame.at = time.Now()
			n.publishCapacityLocked()
			n.mu.Unlock()
			a := n.Admission(1000, 1<<30)
			cpuDenied := n.Admission(1001, 1<<30)
			memoryDenied := n.Admission(1000, (1<<30)+1)
			cached := n.ObserveCapacity(context.Background())
			if !a.Accepting || a.AvailableMemoryBytes != 1<<30 || a.AvailableCPU != 1000 || cpuDenied.Accepting || memoryDenied.Accepting || cached.Availability != "available" || cached.AvailableCPUMilli != 1000 || cached.AvailableMemoryBytes != 1<<30 || cached.TrackedResidents != nil {
				t.Fatalf("forecast gates differ: allowed=%+v cpu=%+v memory=%+v cached=%+v", a, cpuDenied, memoryDenied, cached)
			}
			finishResource(t, first, false, false)
		})
	}
}

func TestAdmissionFailsClosedWithoutDiagnosticSQL(t *testing.T) {
	r := numericReader()
	n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 2 << 30}, r, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.mu.Lock()
	n.frame = r.sample(time.Now(), n.starting)
	n.publishCapacityLocked()
	n.mu.Unlock()
	// Hold the only SQLite connection: admission must not fetch resident counts,
	// reason maps, or even a health query on its caller's heartbeat path.
	conn, err := n.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan ResourceAdmission, 1)
	go func() { done <- n.Admission(1000, 1<<30) }()
	select {
	case a := <-done:
		if !a.Accepting {
			t.Fatalf("healthy admission refused: %+v", a)
		}
	case <-time.After(time.Second):
		t.Fatal("admission waited for diagnostic SQLite connection")
	}
	conn.Close()
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"stale", func() { n.frame.at = time.Now().Add(-4 * n.cadence) }},
		{"invalid", func() { n.frame.err = errors.New("counters unavailable") }},
		{"limit-shrink", func() { n.frame.memoryTotal = systemReserveBytes + n.cfg.MemoryPoolBytes - 1 }},
		{"ledger", func() { n.ledgerErr = errors.New("ledger unavailable") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n.mu.Lock()
			before := n.frame
			tc.change()
			n.publishCapacityLocked()
			n.mu.Unlock()
			a := n.Admission(1000, 1<<30)
			n.mu.Lock()
			n.frame = before
			n.ledgerErr = nil
			n.publishCapacityLocked()
			n.mu.Unlock()
			if a.Accepting || a.Reason == "" {
				t.Fatalf("invalid authority admitted: %+v", a)
			}
		})
	}
	if _, err = n.db.Exec("DROP TABLE resident"); err != nil {
		t.Fatal(err)
	}
	if _, err = n.Acquire(context.Background(), "must-not-start", "/owned/home", 1000, 1<<30); err == nil {
		t.Fatal("broken ledger granted a claim")
	}
	if a := n.Admission(1000, 1<<30); a.Accepting || a.Reason != "node resource ledger unavailable" {
		t.Fatalf("failed ledger operation not retained by heartbeat projection: %+v", a)
	}
}

func TestResourceResponsibilityIsIndependentOfAdmissionObservation(t *testing.T) {
	for _, mode := range []MemoryPolicy{Guaranteed, MeasuredHeadroom} {
		t.Run(string(mode), func(t *testing.T) {
			reader := numericReader()
			n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: mode, MemoryPoolBytes: 2 << 30}, reader, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			assertResponsibility := func(want bool) {
				t.Helper()
				retained, err := n.HasResponsibility()
				if err != nil || retained != want {
					t.Fatalf("resource responsibility differs: retained=%t want=%t error=%v", retained, want, err)
				}
			}
			// The real constructor has no CPU delta yet. Empty ownership must
			// still be provable without admitting a new native operation.
			if n.Status().Reason == "" || n.Admission(1000, 1<<30).Accepting {
				t.Fatal("fixture did not retain the initial observation guard")
			}
			assertResponsibility(false)
			n.mu.Lock()
			n.frame = reader.sample(time.Now(), n.starting)
			healthy := n.frame
			n.mu.Unlock()
			for _, change := range []func(){
				func() { n.frame.at = time.Now().Add(-4 * n.cadence) },
				func() { n.frame.err = errors.New("counters unavailable") },
				func() { n.frame.memoryTotal = systemReserveBytes + n.cfg.MemoryPoolBytes - 1 },
			} {
				n.mu.Lock()
				change()
				n.mu.Unlock()
				if n.Status().Reason == "" || n.Admission(1000, 1<<30).Accepting {
					t.Fatal("invalid observation admitted a new native operation")
				}
				assertResponsibility(false)
				n.mu.Lock()
				n.frame = healthy
				n.mu.Unlock()
			}
			claim := acquireResource(t, n, "pending", 1000, 1<<30)
			assertResponsibility(true)
			finishResource(t, claim, false, false)
			assertResponsibility(false)
			claim = acquireResource(t, n, "unknown", 1000, 1<<30)
			finishResource(t, claim, true, false)
			assertResponsibility(true)
			if err = n.ConfirmAbsent("unknown", "/owned/home"); err != nil {
				t.Fatal(err)
			}
			assertResponsibility(false)
			claim = acquireResource(t, n, "ready", 1000, 1<<30)
			finishResource(t, claim, true, true)
			// Measured-headroom residents retain custody even with zero charge.
			assertResponsibility(true)
			if err = n.ConfirmAbsent("ready", "/owned/home"); err != nil {
				t.Fatal(err)
			}
			assertResponsibility(false)
			if _, err = n.db.Exec("DROP TABLE resident"); err != nil {
				t.Fatal(err)
			}
			if _, err = n.HasResponsibility(); err == nil {
				t.Fatal("unreadable resource custody became proven empty")
			}
		})
	}
}

func TestResourceResponsibilityRejectsChangedCanonicalAuthority(t *testing.T) {
	for _, tc := range []struct {
		name      string
		statement string
	}{
		{"pool-identity", "UPDATE metadata SET value=value||'-changed' WHERE key='pool_uuid'"},
		{"missing-pool", "DELETE FROM metadata WHERE key='pool_uuid'"},
		{"persisted-policy", "UPDATE policy SET pool=pool+1 WHERE id=1"},
		{"resident-schema", "ALTER TABLE resident RENAME TO old_resident; CREATE TABLE resident AS SELECT * FROM old_resident; DROP TABLE old_resident"},
		{"policy-schema", "ALTER TABLE policy RENAME TO old_policy; CREATE TABLE policy AS SELECT * FROM old_policy; DROP TABLE old_policy"},
		{"metadata-schema", "ALTER TABLE metadata RENAME TO old_metadata; CREATE TABLE metadata AS SELECT * FROM old_metadata; DROP TABLE old_metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := openNumeric(t, filepath.Join(t.TempDir(), "node"), Guaranteed, 2<<30, numericReader())
			retained, err := n.HasResponsibility()
			if err != nil || retained {
				t.Fatal("valid empty authority was not provable before the custody fault")
			}
			if _, err = n.db.Exec(tc.statement); err != nil {
				t.Fatal(err)
			}
			if _, err = n.HasResponsibility(); err == nil {
				t.Fatal("changed canonical authority was accepted as proven empty")
			}
		})
	}
}

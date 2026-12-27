package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/phasetrace"
)

func batchDatabase(t testing.TB, path string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite3", u.String()+"?_journal_mode=WAL&_synchronous=FULL&_busy_timeout=10000&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS writes (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	return db
}

func waitBatchCondition(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("concurrent operation did not reach barrier")
		}
		runtime.Gosched()
	}
}

// Stall the first writer until all other callers have joined the same wave.
// This tests actual coalescing without relying on the speed of the test disk.
func batchWave(t *testing.T, db *sql.DB, b *SQLiteBatcher, fn func(*sql.Tx, int) error) []error {
	t.Helper()
	const count = 64
	entered, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	results := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			results[i] = b.Do(context.Background(), db, func(tx *sql.Tx) error {
				if i == 0 {
					close(entered)
					<-resume
				}
				return fn(tx, i)
			})
		})
		if i == 0 {
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("first transaction did not begin")
			}
		}
	}
	waitBatchCondition(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.pending) == count-1
	})
	release()
	wg.Wait()
	return results
}

func TestBatchSQLiteConcurrentDurability(t *testing.T) {
	for _, isolate := range []bool{false, true} {
		t.Run(map[bool]string{false: "coalescing", true: "savepoint-isolation"}[isolate], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "commits.sqlite")
			db := batchDatabase(t, path)
			var batcher SQLiteBatcher
			rejected := errors.New("reject after first insert")
			results := batchWave(t, db, &batcher, func(tx *sql.Tx, i int) error {
				if _, err := tx.Exec("INSERT INTO writes VALUES(?)", i); err != nil {
					return err
				}
				if isolate && i%4 == 1 {
					return rejected
				}
				if isolate && i%4 == 3 {
					_, err := tx.Exec("INSERT INTO writes VALUES(?)", i)
					return err
				}
				return nil
			})
			if stats := batcher.Stats(); stats.Batches != 2 || stats.Ops != 64 || stats.MaxBatch != 63 {
				t.Fatalf("concurrent commits not coalesced: %+v", stats)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = batchDatabase(t, path)
			for i, err := range results {
				want := !isolate || i%2 == 0
				if (err == nil) != want || isolate && i%4 == 1 && !errors.Is(err, rejected) {
					t.Fatalf("write %d result = %v, want success=%v", i, err, want)
				}
				var present bool
				if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM writes WHERE id=?)", i).Scan(&present); err != nil || present != want {
					t.Fatalf("write %d after reopen: durable=%v want=%v err=%v", i, present, want, err)
				}
			}
		})
	}
}

func TestBatchSQLiteLeaderReturnsWhileFollowersQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := batchDatabase(t, filepath.Join(t.TempDir(), "writes.sqlite"))
		var b SQLiteBatcher
		submit := func(id int, release <-chan struct{}) <-chan error {
			done := make(chan error, 1)
			go func() {
				done <- b.Do(t.Context(), db, func(tx *sql.Tx) error {
					<-release
					_, err := tx.Exec("INSERT INTO writes VALUES(?)", id)
					return err
				})
			}()
			synctest.Wait()
			return done
		}

		commit, drain := make(chan struct{}), make(chan struct{})
		leader := submit(1, commit)
		first := submit(2, drain)
		close(commit)
		synctest.Wait() // The first follower now holds the writer.
		second := submit(3, drain)
		select {
		case err := <-leader:
			if err != nil {
				t.Error(err)
			}
		default:
			t.Error("committed leader still waiting for followers")
		}
		close(drain)
		for _, done := range []<-chan error{first, second} {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestBatchSQLiteTracesQueuedCancellationAndCommittedFollowers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := batchDatabase(t, filepath.Join(t.TempDir(), "trace.sqlite"))
		var b SQLiteBatcher
		type result struct {
			trace *phasetrace.Recorder
			done  <-chan error
		}
		submit := func(ctx context.Context, id int, enter chan<- struct{}, release <-chan struct{}, opErr error) result {
			trace := phasetrace.NewRecorder("write", 16)
			ctx = phasetrace.WithRecorder(ctx, trace)
			done := make(chan error, 1)
			go func() {
				done <- b.Do(ctx, db, func(tx *sql.Tx) error {
					if enter != nil {
						close(enter)
						<-release
					}
					if _, err := tx.Exec("INSERT INTO writes VALUES(?)", id); err != nil {
						return err
					}
					return opErr
				})
			}()
			synctest.Wait()
			return result{trace, done}
		}

		leaderEntered, leaderRelease := make(chan struct{}), make(chan struct{})
		leader := submit(t.Context(), 1, leaderEntered, leaderRelease, nil)
		<-leaderEntered
		queuedCtx, cancelQueued := context.WithCancel(t.Context())
		defer cancelQueued()
		queued := submit(queuedCtx, 2, nil, nil, nil)
		activeCtx, cancelActive := context.WithCancel(t.Context())
		defer cancelActive()
		activeEntered, activeRelease := make(chan struct{}), make(chan struct{})
		active := submit(activeCtx, 3, activeEntered, activeRelease, nil)
		rejection := errors.New("reject follower")
		rejected := submit(t.Context(), 4, nil, nil, rejection)
		time.Sleep(8 * time.Millisecond)
		cancelQueued()
		close(leaderRelease)
		<-activeEntered
		cancelActive()
		synctest.Wait()
		select {
		case err := <-active.done:
			close(activeRelease)
			t.Fatalf("caller returned while its write could still commit: %v", err)
		default:
		}
		time.Sleep(4 * time.Millisecond)
		close(activeRelease)

		for name, check := range map[string]struct {
			result
			err       error
			batchSize int64
		}{
			"leader":   {leader, nil, 1},
			"queued":   {queued, context.Canceled, 0},
			"active":   {active, nil, 2},
			"rejected": {rejected, rejection, 2},
		} {
			if err := <-check.done; !errors.Is(err, check.err) {
				t.Errorf("%s error = %v, want %v", name, err, check.err)
			}
			breakdown := check.trace.Breakdown()
			queue, sawQueue := breakdown["sqlite/queue"]
			_, sawTx := breakdown["sqlite/tx"]
			_, sawCommit := breakdown["sqlite/commit"]
			inBatch := check.batchSize > 0
			if !sawQueue || name != "leader" && queue < 8000 || sawTx != inBatch || sawCommit != (inBatch && check.err == nil) ||
				breakdown["count/sqlite/batch_ops"] != check.batchSize || (breakdown["count/sqlite/batches"] == 1) != inBatch {
				t.Errorf("%s trace: %v", name, breakdown)
			}
		}
		stats := b.Stats()
		if stats.Batches != 2 || stats.Ops != 3 || stats.MaxBatch != 2 || stats.CommitAttempts != 2 ||
			stats.QueueTime < 24*time.Millisecond || stats.TxTime < 12*time.Millisecond {
			t.Fatalf("incorrect cumulative SQLite batch timings or sizes: %+v", stats)
		}
		var ids string
		if err := db.QueryRow("SELECT group_concat(id, ',') FROM (SELECT id FROM writes ORDER BY id)").Scan(&ids); err != nil || ids != "1,3" {
			t.Fatalf("wrong durable effects across cancellation and savepoint rollback: %q, %v", ids, err)
		}
	})
}

func TestBatchSQLiteFailedCommitDoesNotAcknowledgeFollowers(t *testing.T) {
	db := batchDatabase(t, filepath.Join(t.TempDir(), "commit-failure.sqlite"))
	for _, stmt := range []string{
		"PRAGMA foreign_keys=ON",
		"CREATE TABLE child (id INTEGER REFERENCES writes(id) DEFERRABLE INITIALLY DEFERRED)",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	var batcher SQLiteBatcher
	results := batchWave(t, db, &batcher, func(tx *sql.Tx, i int) error {
		if i == 1 {
			_, err := tx.Exec("INSERT INTO child VALUES(999)")
			return err
		}
		_, err := tx.Exec("INSERT INTO writes VALUES(?)", i)
		return err
	})
	for i, err := range results {
		if (err == nil) != (i == 0) {
			t.Errorf("operation %d after failed aggregate commit: %v", i, err)
		}
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM writes").Scan(&count); err != nil || count != 1 {
		t.Fatalf("failed commit leaked writes: count=%d err=%v", count, err)
	}
	if stats := batcher.Stats(); stats.Batches != 2 || stats.CommitAttempts != 2 || stats.Ops != 64 || stats.MaxBatch != 63 {
		t.Fatalf("failed commit missing from cumulative stats: %+v", stats)
	}
}

func TestBatchSQLiteOuterRollbackFailsEveryFollower(t *testing.T) {
	db := batchDatabase(t, filepath.Join(t.TempDir(), "abort.sqlite"))
	if _, err := db.Exec(`CREATE TRIGGER abort_batch BEFORE INSERT ON writes WHEN NEW.id=32 BEGIN SELECT RAISE(ROLLBACK,'lost outer transaction'); END`); err != nil {
		t.Fatal(err)
	}
	var b SQLiteBatcher
	results := batchWave(t, db, &b, func(tx *sql.Tx, i int) error {
		_, err := tx.Exec("INSERT INTO writes VALUES(?)", i)
		return err
	})
	for i, err := range results {
		if (err == nil) != (i == 0) {
			t.Fatalf("operation %d after transaction abort: %v", i, err)
		}
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM writes").Scan(&count); err != nil || count != 1 {
		t.Fatalf("lost savepoint leaked writes: count=%d err=%v", count, err)
	}
	if stats := b.Stats(); stats.Batches != 2 || stats.Ops != 64 || stats.CommitAttempts != 1 {
		t.Fatalf("lost outer transaction counted as a commit: %+v", stats)
	}
}

type stalledRegistrationReader struct {
	*diskNumericReader
	entered chan struct{}
	resume  chan struct{}
}

func (r *stalledRegistrationReader) validate(id RunIdentity, exe string) (executableIdentity, error) {
	r.entered <- struct{}{}
	<-r.resume
	return r.numericResources.validate(id, exe)
}

func TestBatchRegistrationReservesIdentityThroughValidationAndCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader := &stalledRegistrationReader{newDiskNumericReader(testDiskFrame()), make(chan struct{}, 2), make(chan struct{})}
		n, err := openNodeResources(NodeResourceConfig{
			StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 1 << 30,
		}, reader, 5*time.Millisecond)
		fcMust(t, err)
		defer n.Close()
		release := sync.OnceFunc(func() { close(reader.resume) })
		defer release()
		waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "" })

		trace := phasetrace.NewRecorder("create", 32)
		ctx := phasetrace.WithRecorder(t.Context(), trace)
		first, err := n.Acquire(ctx, "first", "/owned/home", 50, 1<<20)
		fcMust(t, err)
		second, err := n.Acquire(t.Context(), "second", "/owned/home", 50, 1<<20)
		fcMust(t, err)
		fcMust(t, first.BeginNative())
		fcMust(t, second.BeginNative())

		id := RunIdentity{PID: 2, StartTicks: 1}
		done := make(chan error, 1)
		go func() { done <- first.Register(id, "/pinned/native") }()
		<-reader.entered
		duplicate := make(chan error, 1)
		go func() { duplicate <- second.Register(id, "/pinned/native") }()
		synctest.Wait()
		select {
		case err := <-duplicate:
			if err == nil {
				t.Fatal("duplicate identity accepted while original proof was pending")
			}
		default:
			t.Fatal("duplicate identity not rejected before procfs validation")
		}
		release()
		fcMust(t, <-done)
		if !n.NativeCustodyUnknown(second.sid) {
			t.Fatal("duplicate registration did not fence the rejected claim")
		}
		third := acquireResource(t, n, "third", 50, 1<<20)
		fcMust(t, third.BeginNative())
		if err := third.Register(id, "/pinned/native"); err == nil {
			t.Fatal("committed registration released its CPU identity too early")
		}
		fcMust(t, first.Finish(true, true))
		if err := second.Register(id, "/pinned/native"); !errors.Is(err, errIndeterminateCustody) {
			t.Fatalf("rejected claim reused an identity after its release: %v", err)
		}
		fcMust(t, second.Finish(true, false))
		fcMust(t, third.Finish(true, false))
		next := acquireResource(t, n, "next", 50, 1<<20)
		fcMust(t, next.BeginNative())
		fcMust(t, next.Register(id, "/pinned/native"))
		fcMust(t, next.Finish(true, true))
		if breakdown := trace.Breakdown(); breakdown["count/sqlite/batches"] != 4 || breakdown["count/sqlite/batch_ops"] != 4 {
			t.Fatalf("acquire/native intent/register/settle trace missing: %v", breakdown)
		}
	})
}

func TestBatchResourceObservationStaysFresh(t *testing.T) {
	const count = 64
	cfg := testDiskConfig(t.TempDir())
	cfg.InodePool = 8192
	reader := &stalledRegistrationReader{newDiskNumericReader(testDiskFrame()), make(chan struct{}, count), make(chan struct{})}
	n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPoolBytes: 1 << 30, Disk: cfg,
		StartupOverflow: &StartupOverflowConfig{Mode: "queue", MaxQueued: count, MaxWaitSeconds: 5}}, reader, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	resume := sync.OnceFunc(func() { close(reader.resume) })
	defer resume()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "" })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := make(chan error, count)
	for i := range count {
		go func() {
			sid := fmt.Sprintf("churn-%d", i)
			c, err := n.AcquireWithDisk(ctx, sid, cfg.Root, 50, 1<<20, 1<<20, 64, 100)
			if err == nil {
				err = c.BeginNative()
			}
			if err == nil {
				err = c.Register(RunIdentity{PID: uint32(i + 2), StartTicks: 1}, "/pinned/native")
			}
			if c != nil {
				err = errors.Join(err, c.Finish(true, err == nil))
			}
			if err == nil {
				err = n.ConfirmAbsent(sid, cfg.Root)
			}
			results <- err
		}()
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	var entered, finished int
	var stalledAt time.Time
	var writer *sql.Conn
	defer func() {
		if writer != nil {
			writer.Close()
		}
	}()
	for finished != count {
		select {
		case <-reader.entered:
			entered++
			if entered == count {
				writer, err = n.db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				stalledAt = time.Now()
			}
		case <-tick.C:
			if a := n.AdmissionWithDisk(1, 1<<20, 1<<20, 64); !a.Accepting {
				t.Fatalf("admission interrupted during churn: %+v", a)
			}
			if writer != nil {
				// Hold all native validations for several sample periods, then
				// allow registration to reach the still-occupied WAL writer.
				if time.Since(stalledAt) > 100*time.Millisecond {
					resume()
				}
				if time.Since(stalledAt) > 320*time.Millisecond {
					if err := writer.Close(); err != nil {
						t.Fatal(err)
					}
					writer = nil
				}
			}
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
			finished++
		case <-ctx.Done():
			t.Fatalf("blocked: entered=%d finished=%d", entered, finished)
		}
	}
	if s := n.Status(); s.TrackedResidents != 0 || s.PendingMemoryBytes != 0 || s.CommittedDiskBytes != 0 || s.ClaimedCPU != 0 || s.Reason != "" {
		t.Fatalf("churn left stale accounting: %+v", s)
	}
}

func TestBatchSampleReconcilesConcurrentFinishAndCacheCommit(t *testing.T) {
	cfg := testDiskConfig(t.TempDir())
	df := testDiskFrame()
	reader := newDiskNumericReader(df)
	n, err := openNodeResources(NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "state"), Disk: cfg, MemoryPoolBytes: 1 << 30}, reader, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	waitResource(t, n, func(s NodeResourceStatus) bool { return s.Reason == "" })
	ctx := context.Background()
	claim, err := n.AcquireWithDisk(ctx, "departed", cfg.Root, 100, 1<<20, 1<<20, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err = claim.BeginNative(); err != nil {
		t.Fatal(err)
	}
	if err = claim.Register(RunIdentity{PID: 2, StartTicks: 5}, "/pinned/native"); err != nil {
		t.Fatal(err)
	}
	cache, err := n.ReserveCache(ctx, "snapshot:delta", DiskCacheSnapshot, cfg.Root, 1<<20, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Stop the sampler after it has already captured CPU counters for this run.
	waitBatchCondition(t, func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, ok := n.frame.current.runs[claim.sid]
		return ok
	})
	captured, resume, next, stop := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(stop)
	var samples int
	reader.diskMu.Lock()
	reader.diskHook = func() (diskFrame, error) {
		samples++
		if samples == 1 {
			close(captured)
			select {
			case <-resume:
			case <-stop:
			}
		} else {
			if samples == 2 {
				close(next)
			}
			<-stop
		}
		return df, nil
	}
	reader.diskMu.Unlock()
	select {
	case <-captured:
	case <-time.After(2 * time.Second):
		t.Fatal("no sample")
	}
	original := reader.old
	settled := make(chan error, 1)
	go func() { settled <- errors.Join(claim.Finish(true, true), cache.Commit(1<<20, 4)) }()
	select {
	case err := <-settled:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sampling held the resource mutex")
	}
	close(resume)
	select {
	case <-next:
	case <-time.After(2 * time.Second):
		t.Fatal("sample not published")
	}
	n.mu.Lock()
	frame := n.frame
	n.mu.Unlock()
	if _, ok := original.runs[claim.sid]; !ok {
		t.Fatal("sampler baseline was mutated")
	}
	if _, ok := frame.current.runs[claim.sid]; ok || frame.disk.availBytes != df.availBytes-(1<<20) || frame.disk.freeInodes != df.freeInodes-4 {
		t.Fatalf("sample resurrected guest credit or physical capacity: %+v", frame)
	}
}

func TestBatchGuestInodesShareStartupTransactions(t *testing.T) {
	cfg := testDiskConfig(t.TempDir())
	cfg.InodePool = 64
	n, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), cfg, testDiskFrame(), Guaranteed)
	acquire := func(g ...int64) (*StartupClaim, error) {
		return n.AcquireWithDisk(context.Background(), "guest", cfg.Root, 1000, 1<<20, 1<<20, 64, g...)
	}
	for _, invalid := range [][]int64{{-1}, {cfg.MaxSandboxInodes + 1}, {1, 2}} {
		if c, err := acquire(invalid...); c != nil || err == nil {
			t.Fatalf("accepted invalid guest demand %v", invalid)
		}
	}
	plain, _ := diagnosticResourcePool(t)
	if c, err := plain.AcquireWithDisk(context.Background(), "guest", cfg.Root, 1000, 1<<20, 0, 0, 1); c != nil || err == nil {
		t.Fatal("non-disk authority accepted guest inodes")
	}
	check := func(guest int64, batches uint64) {
		t.Helper()
		var got int64
		if err := n.readHandle().QueryRow("SELECT guest_inodes FROM disk_resident WHERE sid='guest'").Scan(&got); err != nil || got != guest || n.batcher.Stats().Batches != batches {
			t.Fatalf("guest=%d want=%d batches=%+v want=%d err=%v", got, guest, n.batcher.Stats(), batches, err)
		}
	}
	c, err := acquire(1024)
	if err != nil {
		t.Fatal(err)
	}
	check(1024, 1)
	var before, after int
	if err := n.db.QueryRow("SELECT total_changes()").Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, g := range []int64{1024, 2048, 2048} {
		if err := c.SetResidentGuestInodes(g); err != nil {
			t.Fatal(err)
		}
		check(1024, 1)
	}
	if err := n.db.QueryRow("SELECT total_changes()").Scan(&after); err != nil || before != after {
		t.Fatalf("staged update wrote SQLite: %d -> %d, %v", before, after, err)
	}
	if err := c.BeginNative(); err != nil {
		t.Fatal(err)
	}
	check(2048, 2)
	if err := c.SetResidentGuestInodes(4096); err != nil {
		t.Fatal(err)
	}
	check(4096, 3)
	finishResource(t, c, true, true)
	if _, err := n.AcquireWithDisk(context.Background(), "guest", "/another-owner", 1000, 1<<20, 1<<20, 64); !errors.Is(err, errMemoryGeometry) {
		t.Fatalf("owner mismatch=%v", err)
	}
	c, err = acquire(1000) // exact credit despite a completely full inode pool
	if err != nil {
		t.Fatal(err)
	}
	check(1000, 5)
	if err := c.SetResidentGuestInodes(1500); err != nil {
		t.Fatal(err)
	}
	finishResource(t, c, true, false)
	check(1500, 6)
	if err := c.SetResidentGuestInodes(1500); err == nil {
		t.Fatal("finished claim accepted an update")
	}
	if err := n.ConfirmAbsent("guest", cfg.Root); err != nil {
		t.Fatal(err)
	}
	c, err = acquire()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetResidentGuestInodes(2048); err != nil {
		t.Fatal(err)
	}
	check(0, 8)
	if err := c.BeginNative(); err != nil {
		t.Fatal(err)
	}
	check(2048, 9)
	finishResource(t, c, true, true)
}

func TestStartupSlotBurstFIFO(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	const count = 64
	limit := n.MaxConcurrentStarts()
	if limit != 4 {
		t.Fatalf("start limit=%d", limit)
	}
	n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "queue", MaxQueued: count - limit, MaxWaitSeconds: 5}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type slot struct {
		index   int
		release func()
		err     error
	}
	started := make(chan slot, count)
	var active, peak atomic.Int32
	var wg sync.WaitGroup
	acquire := func(i int) {
		release, err := n.AcquireStartupSlot(ctx, 1000)
		if err != nil {
			started <- slot{index: i, err: err}
			return
		}
		v := active.Add(1)
		for old := peak.Load(); old < v && !peak.CompareAndSwap(old, v); old = peak.Load() {
		}
		started <- slot{i, func() { active.Add(-1); release(); release() }, nil}
	}
	var held []slot
	for i := range count {
		wg.Go(func() { acquire(i) })
		if i < limit {
			s := <-started
			if s.err != nil {
				t.Fatal(s.err)
			}
			held = append(held, s)
		} else {
			waitBatchCondition(t, func() bool { n.startupMu.Lock(); defer n.startupMu.Unlock(); return len(n.startupQueue) == i+1-limit })
		}
	}
	if s := n.Status(); s.Waiting != 0 || s.ClaimedCPU != 0 {
		t.Fatalf("pipeline consumed actual claims: %+v", s)
	}
	if _, err := n.AcquireStartupSlot(ctx, 1); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("overflow: %v", err)
	}
	for i := limit; i < count; i++ {
		held[0].release()
		s := <-started
		if s.err != nil || s.index != i {
			t.Fatalf("FIFO grant %d: index=%d err=%v", i, s.index, s.err)
		}
		held[0] = s
	}
	wg.Wait()
	for _, s := range held {
		s.release()
	}
	if active.Load() != 0 || peak.Load() != int32(limit) || len(n.startupQueue) != 0 || n.startupActiveCPU != 0 {
		t.Fatalf("peak=%d active=%d CPU=%d", peak.Load(), active.Load(), n.startupActiveCPU)
	}
}

func TestStartupSlotCancellationExpiryAndClose(t *testing.T) {
	n, _ := diagnosticResourcePool(t)
	n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "reject"}
	release, err := n.AcquireStartupSlot(context.Background(), 100000)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := n.AcquireStartupSlot(context.Background(), 1); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("reject: %v", err)
	}
	n.cfg.StartupOverflow = &StartupOverflowConfig{Mode: "queue", MaxQueued: 1, MaxWaitSeconds: 1}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := n.AcquireStartupSlot(ctx, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := n.AcquireStartupSlot(context.Background(), 1); !errors.Is(err, ErrResourceUnavailable) {
		t.Fatalf("expiry: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := n.AcquireStartupSlot(context.Background(), 1); done <- err }()
	waitBatchCondition(t, func() bool { n.startupMu.Lock(); defer n.startupMu.Unlock(); return len(n.startupQueue) == 1 })
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errResourcesClosed) {
		t.Fatalf("close: %v", err)
	}
}

func BenchmarkSQLiteConcurrentCommits(b *testing.B) {
	for _, concurrency := range []int{1, 64} {
		for _, batched := range []bool{false, true} {
			name := map[bool]string{false: "unbatched", true: "batched"}[batched]
			b.Run(fmt.Sprintf("%s/c=%d", name, concurrency), func(b *testing.B) {
				db := batchDatabase(b, filepath.Join(b.TempDir(), "commits.sqlite"))
				var batcher SQLiteBatcher
				write := func(tx *sql.Tx) error { _, err := tx.Exec("INSERT INTO writes DEFAULT VALUES"); return err }
				do := batcher.Do
				if !batched {
					do = func(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
						return batcher.single(ctx, db, fn, time.Now())
					}
				}
				var wg sync.WaitGroup
				b.ResetTimer()
				for i := range min(concurrency, b.N) {
					wg.Go(func() {
						for j := i; j < b.N; j += concurrency {
							if err := do(context.Background(), db, write); err != nil {
								b.Error(err)
								return
							}
						}
					})
				}
				wg.Wait()
				b.StopTimer()
				stats := batcher.Stats()
				b.ReportMetric(64*float64(stats.Batches)/float64(b.N), "batches/64ops")
				b.ReportMetric(float64(stats.QueueTime)/float64(b.N), "queue-ns/op")
				b.ReportMetric(float64(stats.TxTime)/float64(stats.Batches), "tx-ns/batch")
				b.ReportMetric(float64(stats.CommitTime)/float64(stats.CommitAttempts), "commit-ns/attempt")
			})
		}
	}
}

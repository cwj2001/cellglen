package nodeagent

import (
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestShardedSandboxLocksShardCountAndPadding(t *testing.T) {
	for _, tc := range []struct{ in, want int }{
		{-1, 128}, {0, 128}, {1, 1}, {2, 2}, {3, 4}, {127, 128}, {128, 128}, {129, 256}, {math.MaxInt, 65536},
	} {
		if got := NewShardedSandboxLocks(tc.in).Shards(); got != tc.want {
			t.Errorf("Shards(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if size := unsafe.Sizeof(sandboxLockShard{}); size < 64 || size%64 != 0 {
		t.Fatalf("shard occupies %d bytes, want whole cache lines", size)
	}
	s := NewShardedSandboxLocks(0)
	for id, hash := range map[string]uint64{"": 0xcbf29ce484222325, "a": 0xaf63dc4c8601ec8c, "foobar": 0x85944171f73967e8} {
		if got := s.ShardIndex(id); got != int(hash&127) {
			t.Errorf("ShardIndex(%q) = %d, want FNV-1a index %d", id, got, hash&127)
		}
	}
	if allocs := testing.AllocsPerRun(1000, func() { s.ShardIndex("sandbox-1234") }); allocs != 0 {
		t.Errorf("ShardIndex allocated %g times per call", allocs)
	}
	counts := make([]int, s.Shards())
	other := NewShardedSandboxLocks(128)
	for i := range 5000 {
		id := "sandbox-" + strconv.Itoa(i)
		index := s.ShardIndex(id)
		if index != s.ShardIndex(id) || index != other.ShardIndex(id) {
			t.Fatalf("unstable shard for %s", id)
		}
		counts[index]++
	}
	mean := 5000 / len(counts)
	for i, count := range counts {
		if count < mean/3 || count > 2*mean {
			t.Errorf("shard %d has %d IDs, mean %d", i, count, mean)
		}
	}
}

// Find a representative of every shard and a second ID on shard zero.
func sandboxLockIDs(t *testing.T, s *ShardedSandboxLocks) ([]string, string) {
	t.Helper()
	ids := make([]string, s.Shards())
	var collision string
	for i := range 1000 {
		id := "sandbox-" + strconv.Itoa(i)
		index := s.ShardIndex(id)
		if ids[index] == "" {
			ids[index] = id
		} else if index == 0 {
			collision = id
		}
		if collision != "" && !slices.Contains(ids, "") {
			return ids, collision
		}
	}
	t.Fatal("could not find representatives and a collision")
	return nil, ""
}

func runSandboxLockWorkers(t *testing.T, workers int, work func(int)) {
	t.Helper()
	start, done := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			<-start
			work(i)
		})
	}
	close(start)
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sandbox lock workers deadlocked")
	}
}

func TestShardedSandboxLocksMutualExclusion(t *testing.T) {
	s := NewShardedSandboxLocks(8)
	ids, collision := sandboxLockIDs(t, s)
	id := ids[0]
	unlock := s.Lock(id)
	if u, ok := s.TryLock(id); ok || u != nil {
		t.Fatal("writer admitted another writer")
	}
	if u, ok := s.TryRLock(collision); ok || u != nil {
		t.Fatal("writer admitted a reader on its shard")
	}
	other, ok := s.TryLock(ids[1])
	if !ok {
		t.Fatal("unrelated shard blocked")
	}
	other()
	unlock()

	read := s.RLock(id)
	runSandboxLockWorkers(t, 8, func(int) {
		defer s.RLock(collision)()
		if u, ok := s.TryLock(id); ok || u != nil {
			t.Error("reader admitted a writer")
		}
	})
	second, ok := s.TryRLock(id)
	if !ok {
		t.Fatal("reader blocked another reader")
	}
	read()
	if u, ok := s.TryLock(id); ok || u != nil {
		t.Fatal("writer entered before last reader left")
	}
	second()

	var count int
	runSandboxLockWorkers(t, 32, func(int) {
		for range 256 {
			release := s.Lock(id)
			count++
			release()
		}
	})
	if count != 32*256 {
		t.Fatalf("lost updates: count = %d", count)
	}
}

func TestShardedSandboxLocksMultipleDeadlockFree(t *testing.T) {
	s := NewShardedSandboxLocks(8)
	ids, collision := sandboxLockIDs(t, s)
	set := []string{ids[7], ids[0], ids[3], collision, ids[3], ids[0]}
	reverse := slices.Clone(set)
	slices.Reverse(reverse)
	for _, group := range [][]string{nil, ids[:1], {ids[0], ids[0]}, {collision, ids[0]}, set, slices.Repeat(set, 4)} {
		runSandboxLockWorkers(t, 1, func(int) {
			unlock := s.LockMultiple(group...)
			for _, id := range group {
				if u, ok := s.TryRLock(id); ok || u != nil {
					t.Errorf("reader passed exclusive group on %s", id)
				}
			}
			if u, ok := s.TryLock(ids[2]); !ok {
				t.Error("group locked an unrelated shard")
			} else {
				u()
			}
			unlock()
			unlock()
			read := s.RLockMultiple(group...)
			for _, id := range group {
				if u, ok := s.TryLock(id); ok || u != nil {
					t.Errorf("writer passed shared group on %s", id)
				}
				if u, ok := s.TryRLock(id); !ok {
					t.Errorf("shared group excluded reader on %s", id)
				} else {
					u()
				}
			}
			read()
			read()
		})
	}
	var left, right int
	runSandboxLockWorkers(t, 32, func(worker int) {
		group := set
		if worker%2 != 0 {
			group = reverse
		}
		for i := range 256 {
			if i%4 == 0 {
				unlock := s.RLockMultiple(group...)
				if left != right {
					t.Error("reader observed a partial update")
				}
				unlock()
				continue
			}
			unlock := s.LockMultiple(group...)
			left++
			right++
			unlock()
		}
	})
	if left != 32*192 || left != right {
		t.Fatalf("lost multi-shard updates: %d, %d", left, right)
	}
}

func TestShardedSandboxLocksLockAll(t *testing.T) {
	s := NewShardedSandboxLocks(8)
	ids, _ := sandboxLockIDs(t, s)
	unlock := s.LockAll()
	for _, id := range ids {
		if u, ok := s.TryLock(id); ok || u != nil {
			t.Fatal("TryLock passed exclusive barrier")
		}
		if u, ok := s.TryRLock(id); ok || u != nil {
			t.Fatal("TryRLock passed exclusive barrier")
		}
	}
	attempts := []func() func(){
		func() func() { return s.Lock(ids[1]) },
		func() func() { return s.RLock(ids[7]) },
		func() func() { return s.LockMultiple(ids[4], ids[2]) },
	}
	started, entered := make(chan struct{}, len(attempts)), make(chan int, len(attempts))
	for i, acquire := range attempts {
		go func() {
			started <- struct{}{}
			release := acquire()
			release()
			entered <- i
		}()
	}
	for range attempts {
		<-started
	}
	select {
	case i := <-entered:
		t.Fatalf("acquisition %d passed exclusive barrier", i)
	case <-time.After(20 * time.Millisecond):
	}
	unlock()
	unlock()
	for range attempts {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("acquisition still blocked after barrier release")
		}
	}
	read := s.RLockAll()
	for _, id := range ids {
		if u, ok := s.TryLock(id); ok || u != nil {
			t.Fatal("writer passed shared barrier")
		}
		if u, ok := s.TryRLock(id); !ok {
			t.Fatal("shared barrier blocked a reader")
		} else {
			u()
		}
	}
	read()
	read()

	counts := make([]int, len(ids))
	runSandboxLockWorkers(t, 32, func(worker int) {
		for i := range 256 {
			index := (worker + i) % len(ids)
			switch i % 4 {
			case 0:
				release := s.LockAll()
				for j := range counts {
					counts[j]++
				}
				release()
			case 1:
				release := s.LockMultiple(ids[index], ids[0])
				counts[index]++
				release()
			case 2:
				release := s.Lock(ids[index])
				counts[index]++
				release()
			case 3:
				release := s.RLock(ids[index])
				if counts[index] == 0 {
					t.Error("reader missed prior barrier update")
				}
				release()
			}
		}
	})
	for i, count := range counts {
		if want := 32 * 64 * (len(ids) + 2) / len(ids); count != want {
			t.Errorf("shard %d: got %d updates, want %d", i, count, want)
		}
	}
}

func BenchmarkShardedSandboxLocks(b *testing.B) {
	const workers = 64
	ids := make([]string, 5000)
	for i := range ids {
		ids[i] = "sandbox-" + strconv.Itoa(i)
	}
	for _, workload := range []string{"Write", "Mixed90Read"} {
		for _, kind := range []string{"Global", "Sharded128"} {
			b.Run(workload+"/"+kind, func(b *testing.B) {
				var lock, rlock func(string) func()
				if kind == "Global" {
					var mu sync.RWMutex
					unlock, runlock := mu.Unlock, mu.RUnlock
					lock = func(string) func() { mu.Lock(); return unlock }
					rlock = func(string) func() { mu.RLock(); return runlock }
				} else {
					s := NewShardedSandboxLocks(128)
					lock, rlock = s.Lock, s.RLock
				}
				leases := make([]struct{ generation, deadline int }, len(ids))
				start := make(chan struct{})
				var wg sync.WaitGroup
				for worker := range workers {
					wg.Go(func() {
						rng := rand.New(rand.NewPCG(42, uint64(worker)))
						var checksum int
						<-start
						for i := worker; i < b.N; i += workers {
							k := rng.IntN(len(ids))
							lease := &leases[k]
							if workload == "Mixed90Read" && rng.IntN(10) != 0 {
								unlock := rlock(ids[k])
								if lease.deadline > i {
									checksum += lease.generation
								}
								unlock()
							} else {
								unlock := lock(ids[k])
								lease.generation++
								lease.deadline = max(lease.deadline, i) + 60000
								unlock()
							}
						}
						runtime.KeepAlive(checksum)
					})
				}
				b.ReportAllocs()
				b.ResetTimer()
				close(start)
				wg.Wait()
			})
		}
	}
}

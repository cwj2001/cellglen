//go:build linux

package worker

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const accountingMeminfo = "MemTotal: 33554432 kB\nMemAvailable: 20971520 kB\n"

func TestRuntimeCPUAccountingUnionUsesOriginalDirectoryIdentity(t *testing.T) {
	management := runtimeCPUAccountingPath{path: "/service/management", identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 2}}
	common := runtimeCPUAccountingPath{path: "/service", identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 3}}
	workload := runtimeCPUAccountingPath{path: "/service/workloads", identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 4}}
	alias := runtimeCPUAccountingPath{path: "/another-mount/service", identity: common.identity}
	union := runtimeCPUMergeAccountingPaths([]runtimeCPUAccountingPath{management, common}, []runtimeCPUAccountingPath{workload, alias})
	if len(union) != 3 || union[0].path != management.path || !union[0].excludeStartingGuest || union[1].path != common.path || union[1].excludeStartingGuest || union[2].path != workload.path || union[2].excludeStartingGuest {
		t.Fatalf("sibling/common domain identity or credit changed: %+v", union)
	}
	if union[0].dedicatedWorkload || union[1].dedicatedWorkload || !union[2].dedicatedWorkload {
		t.Fatalf("only the original workload root should be dedicated: %+v", union)
	}
	shared := runtimeCPUMergeAccountingPaths([]runtimeCPUAccountingPath{management, common}, []runtimeCPUAccountingPath{alias})
	if len(shared) != 2 || shared[1].dedicatedWorkload || shared[1].excludeStartingGuest {
		t.Fatalf("a workload alias of a self ancestor was treated as dedicated: %+v", shared)
	}
	// A lexical child path with a different identity is not a common ancestor.
	foreign := runtimeCPUAccountingPath{path: common.path + "/lookalike", identity: RuntimeCPUDirectoryIdentity{Device: 9, Inode: 3}}
	union = runtimeCPUMergeAccountingPaths([]runtimeCPUAccountingPath{management, common}, []runtimeCPUAccountingPath{workload, foreign})
	if len(union) != 4 || !union[1].excludeStartingGuest || union[3].dedicatedWorkload {
		t.Fatalf("lexical path prefix authorized starting guest credit: %+v", union)
	}
}

func TestRuntimeCPUSiblingDomainsRetainManagementBusyAndBothMemoryEnvelopes(t *testing.T) {
	for _, tc := range []struct {
		name                                                       string
		managementQuota, workloadQuota                             uint64
		managementMemory, workloadMemory                           int64
		wantCapacity, wantFreeCPU, wantMemoryTotal, wantMemoryFree int64
	}{
		{"management-tighter", 100000, 200000, 8 << 30, 16 << 30, 1000, 800, 4 << 30, 2 << 30},
		{"workload-tighter", 200000, 60000, 24 << 30, 8 << 30, 600, 300, 8 << 30, 6 << 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Ordinary files exercise only the existing raw parsers and budget
			// arithmetic. Never invoke sample/constructor or claim cgroup support.
			base := t.TempDir()
			management, common, workload := filepath.Join(base, "management"), filepath.Join(base, "common"), filepath.Join(base, "workloads")
			for _, domain := range []struct {
				path         string
				quota, usage uint64
				memory       int64
			}{
				{management, tc.managementQuota, 20000, tc.managementMemory},
				{common, 400000, 100000, 32 << 30},
				{workload, tc.workloadQuota, 80000, tc.workloadMemory},
			} {
				if err := os.Mkdir(domain.path, 0700); err != nil {
					t.Fatal(err)
				}
				for name, value := range map[string]string{
					"cpu.max":        fmt.Sprintf("%d 100000\n", domain.quota),
					"cpu.stat":       fmt.Sprintf("usage_usec %d\n", domain.usage),
					"memory.max":     fmt.Sprintf("%d\n", domain.memory),
					"memory.current": fmt.Sprintf("%d\n", domain.memory/4),
				} {
					if err := os.WriteFile(filepath.Join(domain.path, name), []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			paths := runtimeCPUMergeAccountingPaths(
				[]runtimeCPUAccountingPath{{path: management, identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 1}}, {path: common, identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 2}}},
				[]runtimeCPUAccountingPath{{path: workload, identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 3}}, {path: common, identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 2}}},
			)
			reader := &linuxResourceReader{cgroup: management, runtimeCPUPaths: paths}
			domains, err := reader.readDomains()
			if err != nil || len(domains) != 3 {
				t.Fatalf("domain union unavailable: %+v %v", domains, err)
			}
			mem, err := reader.memoryEnvelopes(accountingMeminfo)
			if err != nil || mem.effectiveHeadroom() != tc.wantMemoryFree || mem.effectivePoolLimit() != tc.wantMemoryTotal {
				t.Fatalf("wrong headroom or pool limit: %+v err=%v", mem, err)
			}
			now := time.Unix(1, 0)
			previousDomains := append([]cpuDomain(nil), domains...)
			capacity := int64(16000)
			for index := range previousDomains {
				previousDomains[index].usage = 0
				capacity = min(capacity, domains[index].quota)
			}
			before := &linuxSnapshot{at: now, domains: previousDomains, runs: map[string]processCounters{"vm": {start: 1}}}
			current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), busy: 20, domains: domains, runs: map[string]processCounters{"vm": {start: 1, user: 5, guest: 5, claimCPU: 1000}}}
			frame := cpuHeadroom(resourceFrame{capacity: capacity}, current, before, 16000)
			if frame.err != nil || frame.capacity != tc.wantCapacity || frame.freeCPU != tc.wantFreeCPU {
				t.Fatalf("management busy was credited or workload limit lost: capacity=%d free=%d err=%v", frame.capacity, frame.freeCPU, frame.err)
			}
			// Management's 20ms usage is BELOW the guest's 50ms. Its own usage
			// remains busy, while only workload/common ancestors subtract 50ms.
			if !domains[0].excludeStartingGuest || domains[1].excludeStartingGuest || domains[2].excludeStartingGuest {
				t.Fatalf("guest credit leaked across sibling domains: %+v", domains)
			}
		})
	}
}

func TestMemoryEnvelopeReservesForSharedAndEnclosingAncestors(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared-pod=%t", shared), func(t *testing.T) {
			group := func(id uint64, limit, current int64) runtimeCPUAccountingPath {
				dir := t.TempDir()
				runtimeCPUTestWrite(t, dir, "memory.max", fmt.Sprint(limit))
				runtimeCPUTestWrite(t, dir, "memory.current", fmt.Sprint(current))
				return runtimeCPUAccountingPath{path: dir, identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: id}}
			}
			management := group(1, 24<<30, 1<<30)
			parent := group(2, 10<<30, 5<<30)
			workload := group(3, 8<<30, 4<<30)
			self := []runtimeCPUAccountingPath{management}
			if shared {
				self = append(self, parent)
			}
			reader := linuxResourceReader{runtimeCPUPaths: runtimeCPUMergeAccountingPaths(self, []runtimeCPUAccountingPath{workload, parent})}
			m, err := reader.memoryEnvelopes(accountingMeminfo)
			if err != nil || m.effectivePoolLimit() != 6<<30 || m.effectiveHeadroom() != 1<<30 {
				t.Fatalf("enclosing limit lost its reserve: %+v, %v", m, err)
			}
		})
	}
}

func TestMemoryEnvelopeRawCountersAndInheritance(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "workload")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reader := linuxResourceReader{runtimeCPUPaths: []runtimeCPUAccountingPath{{path: dir, dedicatedWorkload: true}}}
	runtimeCPUTestWrite(t, parent, "cgroup.subtree_control", "cpu memory\n")
	if _, err := reader.memoryEnvelopes(accountingMeminfo); err == nil {
		t.Fatal("missing limit under an enabled controller treated as unlimited")
	}
	runtimeCPUTestWrite(t, parent, "cgroup.subtree_control", "cpu\n")
	for _, state := range []string{"inherited", "max"} {
		if state == "max" {
			runtimeCPUTestWrite(t, dir, "memory.max", "max\n")
		}
		m, err := reader.memoryEnvelopes(accountingMeminfo)
		if err != nil || m.dedicatedMemoryValid || m.effectiveHeadroom() != 16<<30 || m.effectivePoolLimit() != 28<<30 {
			t.Fatalf("%s should leave only the host envelope: %+v %v", state, m, err)
		}
	}
	runtimeCPUTestWrite(t, dir, "memory.max", "1073741824\n")
	if _, err := reader.memoryEnvelopes(accountingMeminfo); err == nil {
		t.Fatal("missing usage treated as idle")
	}
	runtimeCPUTestWrite(t, dir, "memory.stat", "inactive_file 536870912\n")
	for _, current := range []int64{1<<30 - 1, 1 << 30, 1<<30 + 1, math.MaxInt64} {
		runtimeCPUTestWrite(t, dir, "memory.current", fmt.Sprint(current))
		m, err := reader.memoryEnvelopes(accountingMeminfo)
		if err != nil || m.effectiveHeadroom() != 1<<30-current || m.effectivePoolLimit() != 1<<30 {
			t.Fatalf("raw usage %d was ignored, clamped or overflowed: %+v %v", current, m, err)
		}
	}
	for _, bad := range []struct{ limit, current string }{
		{"0", "0"}, {"-1", "1"}, {"1 2", "1"}, {"9223372036854775808", "1"},
		{"1", "-1"}, {"1", "max"}, {"1", "9223372036854775808"},
	} {
		runtimeCPUTestWrite(t, dir, "memory.max", bad.limit)
		runtimeCPUTestWrite(t, dir, "memory.current", bad.current)
		if _, err := reader.memoryEnvelopes(accountingMeminfo); err == nil {
			t.Errorf("accepted malformed cgroup counters %+v", bad)
		}
	}
	runtimeCPUTestWrite(t, dir, "memory.max", "max")
	for _, bad := range []string{
		"MemTotal: 8 kB\n", "MemTotal: 8 kB\nMemAvailable: 9 kB\n",
		"MemTotal: 9007199254740992 kB\nMemAvailable: 0 kB\n",
		"MemTotal: 8 kB\nMemAvailable: 1 MB\n", accountingMeminfo + "MemTotal: 1 kB\n",
	} {
		if _, err := reader.memoryEnvelopes(bad); err == nil {
			t.Errorf("accepted invalid host counters %q", bad)
		}
	}
}

type workloadMemoryReader struct {
	*numericResources
	limit, current int64
}

func (r *workloadMemoryReader) sample(at time.Time, runs map[string]*startingRun) resourceFrame {
	frame := r.numericResources.sample(at, runs)
	frame.applyLimit(r.limit, r.current, true)
	return frame
}

func TestWorkloadMemoryPoolOpenReopenAndAdmissionProjections(t *testing.T) {
	cfg := NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "node"), MemoryPolicy: Guaranteed}
	r := &workloadMemoryReader{numericResources: numericReader(), limit: 3 << 30, current: 1 << 30}
	open := func(pool int64, wantErr string) *NodeResources {
		t.Helper()
		cfg.MemoryPoolBytes = pool
		n, err := openNodeResources(cfg, r, time.Hour)
		if n != nil {
			t.Cleanup(func() { n.Close() })
		}
		if wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("pool %d: got %v, want %q", pool, err, wantErr)
			}
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		n.observeSample()
		return n
	}
	open(3<<30+1, "initial assigned memory pool exceeds")
	n := open(0, "")
	if got := n.Status().MemoryPoolBytes; got != 2<<30 {
		t.Fatalf("automatic pool = %d, want 2GiB of dedicated headroom", got)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	open(3<<30+1, "current total memory limit")
	n = open(3<<30, "")
	claim := acquireResource(t, n, "starting", 1000, 1<<30)
	if s := n.Status(); s.MemoryPoolBytes != 3<<30 || s.AvailableMemoryBytes != 2<<30 || s.PendingMemoryBytes != 1<<30 || s.Reason != "" {
		t.Fatalf("status lost physical vs pending split: %+v", s)
	}
	if a := n.Admission(1, 1<<30); !a.Accepting || a.AvailableMemoryBytes != 1<<30 || n.Admission(1, 1<<30+1).Accepting {
		t.Fatalf("pending forecast not charged once against workload headroom: %+v", a)
	}
	if p, ok := n.ObservePhysicalMemory(t.Context()); !ok || p.TotalAllocatableBytes != 3<<30 || p.AvailableBytes != 1<<30 {
		t.Fatalf("physical observation = %+v, ok=%v", p, ok)
	}
	if p := n.ObservePlacementCapacity(t.Context()); p.Capacity.Availability != "available" || p.Capacity.AvailableMemoryBytes != 1<<30 {
		t.Fatalf("inconsistent placement: %+v", p)
	}
	finishResource(t, claim, false, false)
	for _, current := range []int64{r.limit, r.limit + 1, math.MaxInt64} {
		r.current = current
		n.observeSample()
		if a := n.Admission(1, 1); a.Accepting || a.AvailableMemoryBytes != r.limit-current {
			t.Fatalf("exhausted workload admission: %+v", a)
		}
		if p := n.ObservePlacementCapacity(t.Context()); p.Capacity.Availability != "available" || p.Capacity.AvailableMemoryBytes != 0 || p.ResourceSequence == 0 {
			t.Fatalf("exhaustion is not a corrupt sample: %+v", p)
		}
		if p, ok := n.ObservePhysicalMemory(t.Context()); !ok || p.TotalAllocatableBytes != r.limit || p.AvailableBytes != 0 {
			t.Fatalf("exhaustion did not project zero headroom: %+v, %v", p, ok)
		}
	}
	r.limit, r.current = 2<<30, 0
	n.observeSample()
	if a := n.Admission(1, 1); a.Accepting || !strings.Contains(a.Reason, "limit shrank") {
		t.Fatalf("shrunk workload granted admission: %+v", a)
	}
	if s := n.Status(); !strings.Contains(s.Reason, "limit shrank") || s.MemoryPoolBytes != 3<<30 {
		t.Fatalf("shrunk workload lost prior pool: %+v", s)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	n = open(0, "")
	if c := n.ObserveCapacity(t.Context()); c.ReasonCode != "memory_limit_shrank" || c.MemoryPoolBytes != 3<<30 {
		t.Fatalf("reopen did not retain and fence the original pool: %+v", c)
	}
}

func TestRuntimeCPUDomainCreditClassificationMustRemainStable(t *testing.T) {
	now := time.Unix(1, 0)
	before := &linuxSnapshot{at: now, domains: []cpuDomain{{path: "management", quota: 1000, excludeStartingGuest: true}}}
	current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), domains: []cpuDomain{{path: "management", quota: 1000}}}
	if frame := cpuHeadroom(resourceFrame{}, current, before, 1000); frame.err == nil {
		t.Fatal("changed workload ancestry minted fresh guest credit")
	}
}

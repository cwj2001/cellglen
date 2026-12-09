//go:build linux

package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRuntimeCPUAccountingUnionUsesOriginalDirectoryIdentity(t *testing.T) {
	management := runtimeCPUAccountingPath{path: "/service/management", identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 2}}
	common := runtimeCPUAccountingPath{path: "/service", identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 3}}
	workload := runtimeCPUAccountingPath{path: "/service/workloads", identity: RuntimeCPUDirectoryIdentity{Device: 1, Inode: 4}}
	alias := runtimeCPUAccountingPath{path: "/another-mount/service", identity: common.identity}
	union := runtimeCPUMergeAccountingPaths([]runtimeCPUAccountingPath{management, common}, []runtimeCPUAccountingPath{workload, alias})
	if len(union) != 3 || union[0].path != management.path || !union[0].excludeStartingGuest || union[1].path != common.path || union[1].excludeStartingGuest || union[2].path != workload.path || union[2].excludeStartingGuest {
		t.Fatalf("sibling/common domain identity or credit changed: %+v", union)
	}
	// A lexical child path with a different identity is not a common ancestor.
	foreign := runtimeCPUAccountingPath{path: common.path + "/lookalike", identity: RuntimeCPUDirectoryIdentity{Device: 9, Inode: 3}}
	union = runtimeCPUMergeAccountingPaths([]runtimeCPUAccountingPath{management, common}, []runtimeCPUAccountingPath{workload, foreign})
	if len(union) != 4 || !union[1].excludeStartingGuest {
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
		{"management-tighter", 100000, 200000, 16384, 32768, 1000, 800, 16384, 12288},
		{"workload-tighter", 200000, 60000, 32768, 8192, 600, 300, 8192, 6144},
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
				{common, 400000, 100000, 65536},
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
			memoryFree, memoryTotal, err := reader.readMemory()
			if err != nil || memoryFree != tc.wantMemoryFree || memoryTotal != tc.wantMemoryTotal {
				t.Fatalf("one ancestor memory envelope was lost: free=%d total=%d err=%v", memoryFree, memoryTotal, err)
			}
			now := time.Unix(1, 0)
			previousDomains := append([]cpuDomain(nil), domains...)
			capacity := int64(16000)
			for index := range previousDomains {
				previousDomains[index].usage = 0
				capacity = min(capacity, domains[index].quota)
			}
			before := &linuxSnapshot{at: now, domains: previousDomains, runs: map[string]processCounters{"vm": {start: 1}}}
			current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), busy: 20, domains: domains, runs: map[string]processCounters{"vm": {start: 1, user: 5, guest: 5}}}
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

func TestRuntimeCPUDomainCreditClassificationMustRemainStable(t *testing.T) {
	now := time.Unix(1, 0)
	before := &linuxSnapshot{at: now, domains: []cpuDomain{{path: "management", quota: 1000, excludeStartingGuest: true}}}
	current := &linuxSnapshot{at: now.Add(100 * time.Millisecond), domains: []cpuDomain{{path: "management", quota: 1000}}}
	if frame := cpuHeadroom(resourceFrame{}, current, before, 1000); frame.err == nil {
		t.Fatal("changed workload ancestry minted fresh guest credit")
	}
}

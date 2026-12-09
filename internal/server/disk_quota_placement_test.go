package server

import (
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func testPlacementDisk(poolB, availB, poolI, availI, maxDiskB int64) *nodeagent.PlacementDiskCapacity {
	var (
		zero        int64
		committedB        = poolB - availB
		committedI        = poolI - availI
		maxInodes   int64 = 65536
		hostInodes  int64 = 64
		cacheBytes  int64 = 2 << 30
		cacheInodes int64 = 64
	)
	return &nodeagent.PlacementDiskCapacity{
		PoolBytes:            &poolB,
		CommittedBytes:       &committedB,
		PendingBytes:         &zero,
		AvailableBytes:       &availB,
		InodePool:            &poolI,
		CommittedInodes:      &committedI,
		PendingInodes:        &zero,
		AvailableInodes:      &availI,
		MaxSandboxDiskBytes:  &maxDiskB,
		MaxSandboxInodes:     &maxInodes,
		PerSandboxHostInodes: &hostInodes,
		CacheBudgetBytes:     &cacheBytes,
		CacheCommittedBytes:  &zero,
		CacheAvailableBytes:  &cacheBytes,
		CacheBudgetInodes:    &cacheInodes,
		CacheCommittedInodes: &zero,
		CacheAvailableInodes: &cacheInodes,
	}
}

func TestCapacityPlacementRespectsDiskAndInodeHeadroomAndPressure(t *testing.T) {
	now := time.Now()
	profile := imagespec.Profile{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024}
	makeNode := func(id string, disk *nodeagent.PlacementDiskCapacity) *executionNode {
		info := nodeagent.NodeInfo{
			Owner:         core.ExecutionOwner{NodeID: id, Incarnation: "inc-" + id, Generation: 1},
			Heartbeat:     core.NodeHeartbeat{ID: id, Incarnation: "inc-" + id, TemplateID: "tpl", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, Accepting: true},
			MaxInstances:  8,
			MaxSnapshots:  8,
			PortMin:       20000,
			PortMax:       20010,
			PolicyVersion: 1,
		}
		p := capacityTestProjection(info, 1, 4000)
		p.Capacity.Values.Disk = disk
		info.Placement = p
		if err := nodeagent.ValidatePlacementInfo(info); err != nil {
			t.Fatalf("invalid test placement for %s: %v", id, err)
		}
		return &executionNode{
			config:        core.NodeConfig{ID: id, TemplateID: "tpl", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, MaxInstances: 8, PortMin: 20000, PortMax: 20010},
			info:          info,
			policyVersion: 1,
			maxSnapshots:  8,
			seen:          now,
			placement: placementObservation{
				info:             p,
				epoch:            p.ResourceEpoch,
				sequence:         p.ResourceSequence,
				resourceDeadline: now.Add(5 * time.Second),
				envelopeDeadline: now.Add(5 * time.Second),
			},
		}
	}

	fullDisk := makeNode("node-disk-full", testPlacementDisk(4<<30, 512<<20, 256, 256, 1<<30))   // only 512 MiB avail < 1024 MiB
	fullInodes := makeNode("node-inodes-full", testPlacementDisk(4<<30, 4<<30, 256, 32, 1<<30))  // only 32 inodes < 64
	lowMaxDisk := makeNode("node-max-small", testPlacementDisk(4<<30, 4<<30, 256, 256, 512<<20)) // MaxSandboxDiskBytes 512 MiB < 1024 MiB
	busyDisk := makeNode("node-disk-busy", testPlacementDisk(4<<30, 1<<30, 256, 256, 1<<30))     // 75% disk pressure
	freeDisk := makeNode("node-disk-free", testPlacementDisk(4<<30, 3<<30, 256, 256, 1<<30))     // 25% disk pressure

	router := &executionRouter{
		byID:           map[string]*executionNode{},
		defaultProfile: profile,
		lease:          15 * time.Second,
	}
	for _, n := range []*executionNode{fullDisk, fullInodes, lowMaxDisk, busyDisk, freeDisk} {
		router.byID[n.config.ID] = n
	}

	req := &capacityRequest{profile: profile, storage: placementStorage{Mode: "none"}}
	if _, ok := router.rankCapacity(fullDisk, req, now); ok {
		t.Fatal("placement accepted node with insufficient available disk bytes")
	}
	if _, ok := router.rankCapacity(fullInodes, req, now); ok {
		t.Fatal("placement accepted node with insufficient available host inodes")
	}
	if _, ok := router.rankCapacity(lowMaxDisk, req, now); ok {
		t.Fatal("placement accepted node whose maxSandboxDiskBytes is below template diskSizeMB")
	}

	busyRank, ok := router.rankCapacity(busyDisk, req, now)
	if !ok {
		t.Fatal("busyDisk should still be eligible")
	}
	freeRank, ok := router.rankCapacity(freeDisk, req, now)
	if !ok {
		t.Fatal("freeDisk should be eligible")
	}
	if !betterCapacity(freeRank, busyRank) {
		t.Fatalf("placement did not prefer lower disk pressure node: free=%+v busy=%+v", freeRank, busyRank)
	}
}

func TestCapacityV1MultiTemplatePlacementFiltersByTemplateDiskFit(t *testing.T) {
	now := time.Now()
	smallProfile := imagespec.Profile{CPUCount: 1, MemoryMB: 256, DiskSizeMB: 64}
	largeProfile := imagespec.Profile{CPUCount: 1, MemoryMB: 256, DiskSizeMB: 256}
	smallDigest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	largeDigest := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	catalogEpoch := "0123456789abcdef0123456789abcdef"

	makeMultiNode := func(id string, availCPU int64, disk *nodeagent.PlacementDiskCapacity) *executionNode {
		catalog := []nodeagent.TemplateInfo{
			{TemplateID: "tpl-large", ManifestSHA256: largeDigest, Profile: largeProfile, Ready: true},
			{TemplateID: "tpl-small", ManifestSHA256: smallDigest, Profile: smallProfile, Ready: true},
		}
		info := nodeagent.NodeInfo{
			Owner: core.ExecutionOwner{NodeID: id, Incarnation: "inc-" + id, Generation: 1},
			Heartbeat: core.NodeHeartbeat{
				ID:             id,
				Incarnation:    "inc-" + id,
				TemplateID:     "tpl-small",
				CPUCount:       smallProfile.CPUCount,
				MemoryMB:       smallProfile.MemoryMB,
				DiskSizeMB:     smallProfile.DiskSizeMB,
				Accepting:      true,
				ReadyTemplates: []string{"tpl-large", "tpl-small"},
			},
			TemplateCatalog: catalog,
			MaxInstances:    8,
			MaxSnapshots:    8,
			PortMin:         20000,
			PortMax:         20010,
			PolicyVersion:   1,
		}
		p := capacityTestProjection(info, 1, availCPU)
		p.Capacity.Values.Disk = disk
		p.Catalog = &nodeagent.PlacementCatalog{Availability: "available", Epoch: catalogEpoch, Revision: 1, Complete: true}
		info.Placement = p
		if err := nodeagent.ValidatePlacementInfo(info); err != nil {
			t.Fatalf("invalid multi-template placement for %s: %v", id, err)
		}
		return &executionNode{
			config:             core.NodeConfig{ID: id, TemplateID: "tpl-small", CPUCount: smallProfile.CPUCount, MemoryMB: smallProfile.MemoryMB, DiskSizeMB: smallProfile.DiskSizeMB, MaxInstances: 8, PortMin: 20000, PortMax: 20010},
			info:               info,
			heartbeat:          info.Heartbeat,
			capabilityObserved: true,
			policyVersion:      1,
			maxSnapshots:       8,
			seen:               now,
			placement: placementObservation{
				info:             p,
				epoch:            p.ResourceEpoch,
				sequence:         p.ResourceSequence,
				resourceDeadline: now.Add(5 * time.Second),
				envelopeDeadline: now.Add(5 * time.Second),
			},
		}
	}

	// node-tight has MORE CPU headroom (4000 vs 2000) and lower disk pressure for tpl-small,
	// but only 128 MiB available disk -> fits tpl-small (64 MiB), does NOT fit tpl-large (256 MiB).
	tight := makeMultiNode("node-tight", 4000, testPlacementDisk(512<<20, 128<<20, 256, 256, 256<<20))
	roomy := makeMultiNode("node-roomy", 2000, testPlacementDisk(1<<30, 512<<20, 256, 256, 256<<20))

	router := &executionRouter{
		byID:           map[string]*executionNode{"node-tight": tight, "node-roomy": roomy},
		defaultProfile: smallProfile,
		lease:          15 * time.Second,
	}

	// Requesting tpl-large (with empty r.profile, matching real named-template requests):
	// node-tight must be rejected on tpl-large's 256 MiB disk demand, leaving node-roomy.
	largeReq := &capacityRequest{templateID: "tpl-large", storage: placementStorage{Mode: "none"}}
	if _, ok := router.rankCapacity(tight, largeReq, now); ok {
		t.Fatal("placement accepted node-tight (128 MiB avail) for tpl-large (256 MiB disk)")
	}
	if _, ok := router.rankCapacity(roomy, largeReq, now); !ok {
		t.Fatal("placement rejected node-roomy (512 MiB avail) for tpl-large (256 MiB disk)")
	}

	// Requesting tpl-small: BOTH nodes fit, and node-roomy beats node-tight because node-tight has 75% disk pressure vs 50% on node-roomy.
	smallReq := &capacityRequest{templateID: "tpl-small", storage: placementStorage{Mode: "none"}}
	tightSmallRank, ok := router.rankCapacity(tight, smallReq, now)
	if !ok {
		t.Fatal("placement rejected node-tight (128 MiB avail) for tpl-small (64 MiB disk)")
	}
	roomySmallRank, ok := router.rankCapacity(roomy, smallReq, now)
	if !ok {
		t.Fatal("placement rejected node-roomy (512 MiB avail) for tpl-small (64 MiB disk)")
	}
	if !betterCapacity(roomySmallRank, tightSmallRank) {
		t.Fatalf("expected lower aggregate pressure node-roomy (%+v) to beat node-tight (%+v) for tpl-small", roomySmallRank, tightSmallRank)
	}

	// If a node has MaxSandboxDiskBytes = 128 MiB (below tpl-large's 256 MiB but above tpl-small's 64 MiB),
	// it must accept tpl-small and reject tpl-large.
	capped := makeMultiNode("node-capped", 4000, testPlacementDisk(1<<30, 1<<30, 256, 256, 128<<20))
	router.byID[capped.config.ID] = capped
	if _, ok := router.rankCapacity(capped, largeReq, now); ok {
		t.Fatal("placement accepted node with maxSandboxDiskBytes=128MiB for tpl-large (256 MiB)")
	}
	if _, ok := router.rankCapacity(capped, smallReq, now); !ok {
		t.Fatal("placement rejected node with maxSandboxDiskBytes=128MiB for tpl-small (64 MiB)")
	}
}

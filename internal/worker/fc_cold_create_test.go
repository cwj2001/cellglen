package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Watch the actual inode instead of inferring cache hits from timings. Each
// superblock inspection opens the image; Lstat doesn't produce IN_OPEN.
func watchRootfsOpens(t *testing.T, path string) func() {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	fcMust(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	_, err = unix.InotifyAddWatch(fd, path, unix.IN_OPEN)
	fcMust(t, err)
	return func() {
		t.Helper()
		var buf [4096]byte
		if n, err := unix.Read(fd, buf[:]); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("reopened verified %s: event bytes=%d err=%v", path, n, err)
		}
	}
}

func TestPublishedRootfsGeometrySurvivesCloneHandoff(t *testing.T) {
	for _, mode := range []string{"single", "catalog"} {
		t.Run(mode, func(t *testing.T) {
			c, m := fcTemplateFixture(t, 4)
			makeExt4File(t, filepath.Join(c.TemplateDir, "rootfs.ext4"), m.RootfsBytes, 1024)
			m, err := m.Measure(c.TemplateDir)
			fcMust(t, err)
			writeFCTemplateManifest(t, c.TemplateDir, m)
			if mode == "catalog" {
				c.Templates = []TemplateConfig{{ID: "small", Dir: c.TemplateDir, CPUCount: c.CPUCount, MemoryMB: c.MemoryMB, DiskSizeMB: c.DiskSizeMB}}
			}
			cfg := testDiskConfig(filepath.Dir(c.Home))
			r, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "state"), cfg, testDiskFrame(), Guaranteed)
			loaded, err := loadFCTemplatesWithQuota(c, r)
			fcMust(t, err)
			dir := loaded[0].cacheDir
			src := filepath.Join(dir, "rootfs.ext4")
			noTemplateOpens := watchRootfsOpens(t, src)
			for range 3 {
				g, err := validateFCRootfsWithQuota(dir, c.DiskSizeMB, r)
				if err != nil || g.RawBytes != m.RootfsBytes || g.InodesCount == 0 {
					t.Fatalf("template geometry: %+v, %v", g, err)
				}
			}
			if _, err := validateFCRootfsWithQuota(dir, c.DiskSizeMB+1, r); err == nil || !strings.Contains(err.Error(), "raw device length") {
				t.Fatalf("reused wrong raw device length: %v", err)
			}
			noTemplateOpens()

			bin := t.TempDir()
			fcMust(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte(`#!/bin/sh
case $3 in
spawn) /bin/cat >/dev/null; printf '{"PID":123,"StartTicks":456}';;
boot) exit 0;;
*) exit 1;;
esac
`), 0700))
			t.Setenv("PATH", bin)
			t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
			d := fcDriverAdapter{&firecracker.Driver{Root: c.Home, Helper: "/helper", DiskLimits: firecracker.RootfsLimits{MaxDiskBytes: cfg.MaxSandboxDiskBytes, MaxInodes: cfg.MaxSandboxInodes}}}
			input := fcSnapshot{Mem: filepath.Join(dir, "snapshot.mem"), State: filepath.Join(dir, "snapshot.state")}
			for _, id := range []string{"first", "second"} {
				verified, err := verifyFCRootfs(dir, c.DiskSizeMB, r)
				fcMust(t, err)
				disk := filepath.Join(c.Home, "vms", id, "rootfs.ext4")
				fcMust(t, os.Mkdir(filepath.Dir(disk), 0700))
				fcMust(t, cloneFCRootfs(t.Context(), d, src, disk, verified))
				noDiskOpens := watchRootfsOpens(t, disk)
				run, err := d.Restore(t.Context(), id, input, disk, fcNetwork{Namespace: "cgvm-1"}, RuntimeCPUPlacement{})
				if err != nil || run.PID != 123 {
					t.Fatalf("restore: %+v, %v", run, err)
				}
				noDiskOpens()
			}
			fcMust(t, os.Chmod(src, 0600))
			fcMust(t, os.Truncate(src, m.RootfsBytes+4096))
			if _, err := validateFCRootfsWithQuota(dir, c.DiskSizeMB, r); err == nil || !strings.Contains(err.Error(), "raw device length") {
				t.Fatalf("accepted a resized template: %v", err)
			}
			bad := filepath.Join(dir, "invalid")
			fcSparseDisk(t, bad, m.RootfsBytes)
			fcMust(t, os.Rename(bad, src))
			if _, err := validateFCRootfsWithQuota(dir, c.DiskSizeMB, r); err == nil || !strings.Contains(err.Error(), "not ext4") {
				t.Fatalf("accepted a replaced template: %v", err)
			}
		})
	}
}

func TestFirecrackerNetworkedVsockTemplateColdBoots(t *testing.T) {
	f, _, i := fcCycleFixture(t)
	ctx := t.Context()
	fcMust(t, f.Remove(ctx, i))
	driver := new(fcCheckpointColdDriver)
	f.driver = driver
	f.validatedTemplate.Init, f.validatedTemplate.Vsock = fctemplate.OCIInit, true
	// An application port requires a NIC even though the template has none.
	i.Ports = []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}
	if f.AirGappedEligible(i) {
		t.Fatal("fixture must require a network")
	}
	if _, err := f.Provision(ctx, i, core.Storage{}); !errors.Is(err, errColdBootFixture) {
		t.Fatalf("networked vsock template didn't reach cold boot: %v", err)
	}
	if len(driver.bootArgs) != 1 || driver.bootArgs[0] != fctemplate.OCIBootArgs {
		t.Fatalf("networked vsock template boot args = %q, want OCI kernel arguments", driver.bootArgs)
	}
}

func TestFirecrackerColdDriverPassesBootArgsToHelper(t *testing.T) {
	home, bin := t.TempDir(), t.TempDir()
	fcMust(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte(`#!/bin/sh
case "$3" in
spawn) /bin/cat >"$FC_SPAWN_BODY"; printf '{"PID":123,"StartTicks":456}';;
boot) exit 0;;
*) exit 1;;
esac
`), 0700))
	t.Setenv("PATH", bin)
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	body := filepath.Join(bin, "spawn.json")
	t.Setenv("FC_SPAWN_BODY", body)
	d := fcDriverAdapter{&firecracker.Driver{Root: home, Helper: "/helper"}}
	for _, tc := range []struct {
		id, args string
	}{
		{"oci", fctemplate.OCIBootArgs},
		{"legacy", fctemplate.BootArgs},
	} {
		disk := filepath.Join(home, "vms", tc.id, "rootfs.ext4")
		fcMust(t, os.MkdirAll(filepath.Dir(disk), 0700))
		fcSparseDisk(t, disk, fctemplate.MiB)
		_, err := d.Boot(t.Context(), tc.id, firecracker.Machine{VCPUs: 1, MemoryMiB: 128}, disk, fcNetwork{Namespace: "cgvm-1"}, RuntimeCPUPlacement{}, tc.args)
		fcMust(t, err)
		var spawn firecracker.SpawnConfiguration
		fcMust(t, json.Unmarshal(fcBytes(t, body), &spawn))
		if spawn.BootArgs != tc.args {
			t.Errorf("%s helper boot args = %q, want %q", tc.id, spawn.BootArgs, tc.args)
		}
	}
}

func TestStorageFreeCreateConsumesVerifiedPlan(t *testing.T) {
	home, bin := t.TempDir(), t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	i := handshakeInstance(12345)
	policy := guestCapture(t, false, false, 1)
	fcStartupNetwork(t, bin, policy)
	f := &Firecracker{w: &Worker{config: Config{Home: home, Helper: filepath.Join(bin, "helper")}}}
	var err error
	i.Egress, err = f.PlanEgress(t.Context(), i.ID, policy.Request, "none", core.Storage{})
	fcMust(t, err)
	req, err := networkRequest(i.Egress.Request, i.StorageMode, core.Storage{})
	fcMust(t, err)
	if !f.plans[i.ID].matches(req, policy.Digest) {
		t.Fatal("verified storage-free plan was discarded before reservation")
	}
	_, err = f.reserveNetwork("other")
	fcMust(t, err)
	n, err := f.network(t.Context(), i, core.Storage{}, false, fcNetwork{})
	fcMust(t, err)
	if n.Index != 2 || n.Receipt.PolicyDigest != policy.Digest || f.takeNetworkPlan(i.ID) != nil {
		t.Fatalf("incorrect plan handoff to slot %d: %+v", n.Index, n.Receipt)
	}
	if calls := string(fcBytes(t, os.Getenv("N1_CALLS"))); calls != "net-plan\nnet-up\n" {
		t.Fatalf("redundant planning: %q", calls)
	}
}

func TestFreshNetworkPlanMustMatchAdmission(t *testing.T) {
	for _, variant := range []string{"other-slot", "storage", "digest", "expired", "restore", "unplanned", "removed"} {
		t.Run(variant, func(t *testing.T) {
			home, bin := t.TempDir(), t.TempDir()
			fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
			i := handshakeInstance(12345)
			i.StorageMode, i.StorageBindingID = "binding", "dataset"
			i.Egress = guestCapture(t, false, false, 1)
			fcStartupNetwork(t, bin, i.Egress)
			f := &Firecracker{w: &Worker{config: Config{Home: home, Helper: filepath.Join(bin, "helper")}}, driver: &fcAbsentDriver{}}
			f.w.resources = openNumeric(t, filepath.Join(t.TempDir(), "state"), Guaranteed, 8<<30, numericReader())
			storage := core.Storage{Endpoint: "https://storage.example", Addresses: []string{"192.0.2.10"}}
			if variant == "digest" {
				p, err := json.Marshal(firecracker.NetworkPlan{Policy: guestCapture(t, false, false, 2)})
				fcMust(t, err)
				t.Setenv("N1_PLAN", string(p))
			}
			if variant != "unplanned" {
				_, err := f.PlanEgress(t.Context(), i.ID, i.Egress.Request, i.StorageMode, storage)
				fcMust(t, err)
			}
			want := "net-plan\nnet-plan\nnet-up\n"
			switch variant {
			case "other-slot":
				_, err := f.reserveNetwork("reserved")
				fcMust(t, err)
				want = "net-plan\nnet-up\n"
			case "storage":
				storage.Addresses[0] = "192.0.2.11"
			case "expired":
				f.plans[i.ID].expires = time.Now().Add(-time.Second)
			case "unplanned":
				want = "net-plan\nnet-up\n"
			case "removed":
				fcMust(t, f.Remove(t.Context(), i))
			}
			n, err := f.network(t.Context(), i, storage, variant == "restore", fcNetwork{})
			fcMust(t, err)
			if trace := string(fcBytes(t, os.Getenv("N1_CALLS"))); trace != want || (variant == "other-slot" && n.Index != 2) {
				t.Fatalf("slot %d helper calls %q, want %q", n.Index, trace, want)
			}
			if f.takeNetworkPlan(i.ID) != nil {
				t.Fatal("network plan was reusable after consumption")
			}
		})
	}
}

func TestReflinkRejectsNonRegularAndCancelledSource(t *testing.T) {
	dir := t.TempDir()
	fifo, dst := filepath.Join(dir, "fifo"), filepath.Join(dir, "disk")
	fcMust(t, unix.Mkfifo(fifo, 0600))
	if err := reflink(t.Context(), fifo, dst); err == nil || !strings.Contains(err.Error(), "Firecracker rootfs reflink failed") {
		t.Fatalf("FIFO clone: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := reflink(ctx, fifo, dst); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled clone: %v", err)
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatalf("unexpected target: %v", err)
	}
}

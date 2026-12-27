package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestTemplateBuilderAndWorkerShareNetworkSlotAuthority(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 3}
	live, err := f.reserveNetwork("live")
	fcMust(t, err)
	if lock, err := firecracker.ReserveBuildSlot(home, live.Index); err == nil {
		lock.Close()
		t.Fatal("builder stole an existing sandbox slot")
	}
	// The worker has already cached its network records. A concurrent builder
	// in a different process must still be visible to this next allocation.
	builder, err := firecracker.ReserveBuildSlot(home, 2)
	fcMust(t, err)
	defer builder.Close()
	if lock, err := firecracker.ReserveBuildSlot(home, 2); err == nil {
		lock.Close()
		t.Fatal("two builders obtained the same slot")
	}
	next, err := f.reserveNetwork("next")
	fcMust(t, err)
	if next.Index != 3 {
		t.Fatalf("live allocation used slot %d while builder held slot 2", next.Index)
	}
	if _, err := f.reserveNetwork("excess"); err == nil {
		t.Fatal("worker overcommitted all occupied slots")
	}
	fcMust(t, builder.Close())
	last, err := f.reserveNetwork("last")
	fcMust(t, err)
	if last.Index != 2 {
		t.Fatalf("released builder slot not reusable: %+v", last)
	}
}

type builderInventoryDriver struct {
	fcDriverAdapter
	home    string
	entries []firecracker.ListEntry
	killed  []string
	killErr error
}

func (d *builderInventoryDriver) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return d.entries, nil
}

func (d *builderInventoryDriver) KillSlot(_ context.Context, id string, slot int) error {
	if lease, err := firecracker.ReserveBuildSlot(d.home, slot); err == nil {
		lease.Close()
		return errors.New("cleanup did not hold the builder lease")
	}
	d.killed = append(d.killed, id)
	return d.killErr
}

func TestTemplateBuilderStartupReapsOnlyUnleasedReservedVMs(t *testing.T) {
	ctx := t.Context()
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	driver := &builderInventoryDriver{home: home, entries: []firecracker.ListEntry{
		{ID: "template-builder-orphan", Slot: 3, Alive: true},
		{ID: "template-builder-live", Slot: 4, Alive: true},
		{ID: "template-builder-misplaced", Slot: 2, Alive: true},
		{ID: "foreign", Slot: 5, Alive: true},
	}}
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, driver: driver, maxSlots: 5}
	fcMust(t, f.ReapOrphanedBuildVMs(ctx))
	ids, err := f.RunningIDs(ctx)
	fcMust(t, err)
	if len(ids) != 4 || len(driver.killed) != 0 {
		t.Fatal("unpartitioned worker claimed builder custody")
	}
	fcMust(t, f.ReserveBuildSlots(3, 5))
	lease, err := firecracker.ReserveBuildSlot(home, 4)
	fcMust(t, err)
	defer lease.Close()
	for _, entry := range driver.entries {
		fcMust(t, os.MkdirAll(filepath.Join(home, "snapshots", entry.ID), 0700))
	}
	root := t.TempDir()
	f.jail = &firecracker.JailConfig{CgroupRoot: root}
	leaf := filepath.Join(root, "template-builder-orphan")
	fcMust(t, os.Mkdir(leaf, 0700))
	driver.killErr = errors.New("native cleanup failed")
	if err := f.ReapOrphanedBuildVMs(ctx); !errors.Is(err, driver.killErr) {
		t.Fatalf("lost cleanup failure: %v", err)
	}
	if _, err := os.Stat(leaf); err != nil {
		t.Fatalf("removed cgroup after failed kill: %v", err)
	}
	driver.killErr, driver.killed = nil, nil
	f.w.config.Helper = "/helper"
	t.Setenv("PATH", home)
	t.Setenv("NET_LOG", filepath.Join(home, "net.log"))
	fcMust(t, os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
case "$3" in
status) echo '{"slot":3}' ;;
net-down) echo "$*" >> "$NET_LOG" ;;
*) exit 1 ;;
esac
`), 0700))
	fcMust(t, f.ReapOrphanedBuildVMs(ctx))
	if got := string(fcBytes(t, filepath.Join(home, "net.log"))); got != "-n /helper net-down --id template-builder-orphan --slot 3\n" {
		t.Fatalf("unexpected network cleanup: %q", got)
	}
	if len(driver.killed) != 1 || driver.killed[0] != "template-builder-orphan" {
		t.Fatalf("wrong VMs reaped: %v", driver.killed)
	}
	for _, entry := range driver.entries {
		_, err := os.Stat(filepath.Join(home, "snapshots", entry.ID))
		if entry.Slot == 3 && !errors.Is(err, os.ErrNotExist) || entry.Slot != 3 && err != nil {
			t.Fatalf("unexpected capture custody for %s: %v", entry.ID, err)
		}
	}
	if _, err := os.Stat(leaf); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan cgroup remains: %v", err)
	}
	// A repeat inventory may still list a VM whose leaf is already gone.
	fcMust(t, f.ReapOrphanedBuildVMs(ctx))
	reusable, err := firecracker.ReserveBuildSlot(home, 3)
	fcMust(t, err)
	fcMust(t, reusable.Close())
	ids, err = f.RunningIDs(ctx)
	fcMust(t, err)
	if len(ids) != 2 || !ids["template-builder-misplaced"] || !ids["foreign"] {
		t.Fatalf("sandbox inventory: %v", ids)
	}
}

func TestTemplateBuilderReservedRangeExcludedFromLiveRotation(t *testing.T) {
	home := t.TempDir()
	fcMust(t, os.Mkdir(filepath.Join(home, "networks"), 0700))
	f := &Firecracker{w: &Worker{config: Config{Home: home}}, maxSlots: 4}
	if f.ReserveBuildSlots(4, 3) == nil {
		t.Fatal("reversed range accepted")
	}
	if f.ReserveBuildSlots(3, 5) == nil {
		t.Fatal("out-of-jail slot accepted")
	}
	fcMust(t, f.ReserveBuildSlots(3, 4))
	for _, id := range []string{"one", "two"} {
		n, err := f.reserveNetwork(id)
		fcMust(t, err)
		if n.Index > 2 {
			t.Fatalf("worker used reserved index %d", n.Index)
		}
	}
	if _, err := f.reserveNetwork("three"); err == nil {
		t.Fatal("worker allocated a reserved slot at capacity")
	}
	fresh := &Firecracker{w: f.w, maxSlots: 4}
	if err := fresh.ReserveBuildSlots(2, 4); err == nil {
		t.Fatal("reserved a range containing a prior live assignment")
	}
}

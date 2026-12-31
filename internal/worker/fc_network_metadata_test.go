package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func fcNetworkTestBase(t *testing.T, store *templatebuild.BaseStore, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shared.ext4")
	fcMust(t, os.WriteFile(path, []byte(content), 0600))
	base, err := store.AcquireBase(t.Context(), path)
	fcMust(t, err)
	return base.ID
}

func fcCheckNetworkBaseGC(t *testing.T, store *templatebuild.BaseStore, want ...string) {
	t.Helper()
	got, err := store.GCUnreferencedBases(t.Context())
	fcMust(t, err)
	if !slices.Equal(got, want) {
		t.Fatalf("shared bases collected: %v, want %v", got, want)
	}
}

func TestFCFreshNetworkMetadataPinsBase(t *testing.T) {
	for _, transport := range []string{"network", "vsock"} {
		t.Run(transport, func(t *testing.T) {
			ctx := t.Context()
			f, d, i := fcCycleFixture(t)
			fcMust(t, f.Remove(ctx, i))
			store, err := templatebuild.OpenBaseStore(t.TempDir())
			fcMust(t, err)
			base := fcNetworkTestBase(t, store, "fresh")
			f.BaseStore, f.validatedTemplate.BaseImageSHA256 = store, base
			f.validatedTemplate.Vsock = transport == "vsock"

			var published os.FileInfo
			before := filepath.Join(t.TempDir(), "before-net-up.json")
			if transport == "network" {
				// Inspect the actual reservation before the helper performs net-up.
				wrapper := filepath.Join(t.TempDir(), "network-helper")
				fcMust(t, os.WriteFile(wrapper, []byte(`#!/bin/sh
set -eu
if [ "$1" = net-up ]; then
	cat "$CELLGLEN_TEST_NETWORK_RECORD" > "$CELLGLEN_TEST_NETWORK_RESERVATION"
fi
exec "$CELLGLEN_TEST_NETWORK_HELPER" "$@"
`), 0700))
				t.Setenv("CELLGLEN_TEST_NETWORK_HELPER", f.w.config.Helper)
				t.Setenv("CELLGLEN_TEST_NETWORK_RECORD", f.netPath(i.ID))
				t.Setenv("CELLGLEN_TEST_NETWORK_RESERVATION", before)
				f.w.config.Helper = wrapper
				f.auditAttach = func(_ context.Context, _, id string, slot int, receipt firecracker.NetworkReceipt) error {
					n, err := f.readNetwork(id)
					fcMust(t, err)
					if n.BaseImageSHA256 != base || n.RootfsInit == nil || n.Index != slot || n.Receipt != receipt {
						t.Fatalf("first helper receipt lacks startup metadata: %+v", n)
					}
					// Keep the inode open so a later rewrite can't reuse it.
					file, err := os.Open(f.netPath(id))
					fcMust(t, err)
					t.Cleanup(func() { fcMust(t, file.Close()) })
					published, err = file.Stat()
					return err
				}
			}

			_, err = f.Provision(ctx, i, core.Storage{})
			fcMust(t, err)
			n, err := f.readNetwork(i.ID)
			fcMust(t, err)
			if n.Vsock != f.validatedTemplate.Vsock || n.BaseImageSHA256 != base || n.RootfsInit == nil || *n.RootfsInit != f.validatedTemplate.Init {
				t.Fatalf("wrong fresh network metadata: %+v", n)
			}
			if !n.Vsock {
				var reserved fcNetwork
				fcMust(t, json.Unmarshal(fcBytes(t, before), &reserved))
				if reserved.Index != n.Index || reserved.BaseImageSHA256 != "" || reserved.RootfsInit != nil || reserved.Receipt.Birth != "" {
					t.Fatalf("wrong reservation before net-up: %+v", reserved)
				}
				st, err := os.Stat(f.netPath(i.ID))
				fcMust(t, err)
				if published == nil || !os.SameFile(published, st) {
					t.Fatal("fresh startup rewrote the published network receipt")
				}
			}
			fcCheckNetworkBaseGC(t, store) // Only the VM has a reference.
			fcMust(t, f.Remove(ctx, i))
			fcCheckNetworkBaseGC(t, store, base)

			f.auditAttach = nil
			_, err = f.Provision(ctx, i, core.Storage{})
			if startup, ok := errors.AsType[*StartupError](err); !ok || !errors.Is(err, os.ErrNotExist) || !startup.CleanupComplete() || d.process != nil {
				t.Fatalf("missing base did not abort startup and roll back its reservation: %v", err)
			}
			fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
		})
	}
}

func TestFCRewindReleasesReplacedBase(t *testing.T) {
	for _, name := range []string{"replacement", "unpin-failure"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, cycle, i := fcCycleFixture(t)
			fcMust(t, f.Remove(ctx, i))
			root := filepath.Join(t.TempDir(), "bases")
			store, err := templatebuild.OpenBaseStore(root)
			fcMust(t, err)
			captured := fcNetworkTestBase(t, store, "captured base")
			retained := fcNetworkTestBase(t, store, "retained base")
			f.BaseStore, f.validatedTemplate.BaseImageSHA256 = store, captured
			_, err = f.Provision(ctx, i, core.Storage{})
			fcMust(t, err)
			step := fcCycleSnapshot(i, "base-step")
			_, _, err = f.CaptureStepInPlace(ctx, i, step.ID)
			fcMust(t, err)
			fcMust(t, f.Remove(ctx, i))

			f.validatedTemplate.BaseImageSHA256 = retained
			_, err = f.Provision(ctx, i, core.Storage{})
			fcMust(t, err)
			fcCheckNetworkBaseGC(t, store) // The snapshot and replacement hold distinct bases.
			f.validatedTemplate.BaseImageSHA256 = captured
			d := &fcRewindDriver{fcCycleDriver: cycle}
			f.driver = d
			if name == "unpin-failure" {
				d.afterStop = func() { fcMust(t, os.Rename(root, root+"-offline")) }
				err := f.RestoreStepInPlace(ctx, i, core.Storage{}, step)
				fcMust(t, os.Rename(root+"-offline", root))
				if startup, ok := errors.AsType[*StartupError](err); !ok || !errors.Is(err, os.ErrNotExist) || startup.CleanupComplete() || cycle.process != nil {
					t.Fatalf("unpin failure was not reported with retryable network custody: %v", err)
				}
				n, err := f.readNetwork(i.ID)
				fcMust(t, err)
				if n.BaseImageSHA256 != retained {
					t.Fatalf("failed unpin lost the old base owner: %+v", n)
				}
				fcCheckNetworkBaseGC(t, store)
				fcMust(t, f.Remove(ctx, i))
				fcCheckNetworkBaseGC(t, store, retained)
			} else {
				fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, step))
				if d.network.BaseImageSHA256 != captured {
					t.Fatalf("rewind kept the wrong base: %+v", d.network)
				}
				fcCheckNetworkBaseGC(t, store, retained)
			}
			fcMust(t, f.RemoveSnapshot(ctx, step))
			if name == "replacement" {
				fcCheckNetworkBaseGC(t, store) // The rewound VM now has the only pin.
				fcMust(t, f.Remove(ctx, i))
			}
			fcCheckNetworkBaseGC(t, store, captured)
		})
	}
}

func TestFCRewindRetryPinsRetainedBase(t *testing.T) {
	ctx := t.Context()
	f, cycle, i := fcCycleFixture(t)
	fcMust(t, f.Remove(ctx, i))
	root := filepath.Join(t.TempDir(), "bases")
	store, err := templatebuild.OpenBaseStore(root)
	fcMust(t, err)
	base := fcNetworkTestBase(t, store, "captured base")
	f.BaseStore, f.validatedTemplate.BaseImageSHA256 = store, base
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	step := fcCycleSnapshot(i, "base-pin-retry")
	_, _, err = f.CaptureStepInPlace(ctx, i, step.ID)
	fcMust(t, err)
	fcMust(t, f.Remove(ctx, i))

	f.validatedTemplate.BaseImageSHA256 = ""
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	before, err := f.readNetwork(i.ID)
	fcMust(t, err)
	fcMust(t, os.Truncate(os.Getenv("N1_CALLS"), 0))

	f.validatedTemplate.BaseImageSHA256 = base
	rollbackErr := errors.New("injected rollback failure")
	d := &fcRewindDriver{fcCycleDriver: cycle, afterStop: func() {
		// With no previous base to unpin, the outage first affects the
		// replacement pin, after its base has been recorded.
		fcMust(t, os.Rename(root, root+"-offline"))
		cycle.killErr = rollbackErr
	}}
	f.driver = d
	err = f.RestoreStepInPlace(ctx, i, core.Storage{}, step)
	cycle.killErr, d.afterStop = nil, nil
	fcMust(t, os.Rename(root+"-offline", root))
	if startup, ok := errors.AsType[*StartupError](err); !ok || !startup.NativeStarted() ||
		startup.CleanupComplete() || !errors.Is(err, os.ErrNotExist) || !errors.Is(err, rollbackErr) ||
		d.removed != before.Index || cycle.process != nil {
		t.Fatalf("expected pin failure and incomplete rollback on slot %d: %v", before.Index, err)
	}
	retained, err := f.readNetwork(i.ID)
	fcMust(t, err)
	if retained.Index != before.Index || retained.Receipt != before.Receipt || retained.BaseImageSHA256 != base {
		t.Fatalf("failed rollback did not retain replacement metadata: %+v", retained)
	}

	fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, step))
	if cycle.process == nil || d.network.Index != before.Index || d.network.Receipt != before.Receipt {
		t.Fatalf("retry lost retained slot custody: %+v", d.network)
	}
	d.checkNetworkCalls(t, 0)
	fcMust(t, f.RemoveSnapshot(ctx, step))
	fcCheckNetworkBaseGC(t, store) // Only the retried VM's pin can retain the base.
	fcMust(t, f.Remove(ctx, i))
	fcCheckNetworkBaseGC(t, store, base)
}

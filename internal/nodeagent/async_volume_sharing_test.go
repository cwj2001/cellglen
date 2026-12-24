package nodeagent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/volumes"
)

type volumeStartupGate struct {
	entered chan struct{}
	release chan struct{}
}

type gatedVolumeStartupStore struct {
	volumes.Store
	gates map[string]volumeStartupGate
}

func (s gatedVolumeStartupStore) AttachVolume(ctx context.Context, spec volumes.AttachSpec, now time.Time) (volumes.Volume, volumes.Attachment, error) {
	if gate, ok := s.gates[spec.SandboxID]; ok {
		close(gate.entered)
		select {
		case <-gate.release:
		case <-ctx.Done():
			return volumes.Volume{}, volumes.Attachment{}, ctx.Err()
		}
	}
	return s.Store.AttachVolume(ctx, spec, now)
}

func TestSyncAndAsyncCreateShareReadOnlyVolume(t *testing.T) {
	h := asyncHarnessCPU(t, 250, 41150, 41155)
	h.agent.mu.Lock()
	h.agent.engine = &cancellingVolumeEngine{stateEngine: h.engine}
	h.agent.mu.Unlock()
	close(h.engine.release)

	const volumeID = "shared"
	request := func(async, readOnly bool) CreateRequest {
		q := h.request()
		q.Async = async
		q.Volumes = []VolumeAttachmentRequest{{VolumeID: volumeID, ReadOnly: readOnly}}
		return q
	}
	syncReader, cancelledReader, writer := request(false, true), request(true, true), request(true, false)
	gates := map[string]volumeStartupGate{}
	for _, q := range []CreateRequest{syncReader, cancelledReader, writer} {
		gates[q.ID] = volumeStartupGate{entered: make(chan struct{}), release: make(chan struct{})}
	}
	root := t.TempDir()
	store, err := volumes.NewSQLiteStore(filepath.Join(root, "catalog.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { store.Close() })
	t.Cleanup(h.stop)
	driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: filepath.Join(root, "images"), SkipFormat: true})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: gatedVolumeStartupStore{Store: store, gates: gates}, Driver: driver})
	mustOK(t, err)
	h.agent.SetVolumeManager(manager)

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, err = manager.Create(ctx, volumes.VolumeSpec{ID: volumeID, Name: volumeID, SizeMiB: 1})
	mustOK(t, err)
	waitForLeaseAttempt := func(q CreateRequest) {
		t.Helper()
		select {
		case <-gates[q.ID].entered:
		case <-ctx.Done():
			t.Fatalf("create %s did not reach the catalog: %v", q.ID, ctx.Err())
		}
	}
	assertRefused := func(q CreateRequest) {
		t.Helper()
		_, err := h.client.Create(ctx, q)
		var execution *Error
		if !NotAccepted(err) || !errors.As(err, &execution) || !execution.AuthenticatedDisposition() || execution.Code != "volumes_unavailable" {
			t.Fatalf("conflicting create was not refused before admission: %v", err)
		}
	}

	syncDone := make(chan error, 1)
	go func() {
		_, err := h.client.Create(ctx, syncReader)
		syncDone <- err
	}()
	waitForLeaseAttempt(syncReader)
	_, err = h.client.Create(ctx, cancelledReader)
	mustOK(t, err)
	waitForLeaseAttempt(cancelledReader)
	// No SQL lease exists yet. Cancelling one RO start must leave the other
	// start's hold intact, so a writer cannot beat it to BeginAttach.
	mustOK(t, h.client.Remove(ctx, cancelledReader.ID))
	assertRefused(request(true, false))
	close(gates[syncReader.ID].release)
	mustOK(t, <-syncDone)

	asyncReader := request(true, true)
	_, err = h.client.Create(ctx, asyncReader)
	mustOK(t, err)
	if got, err := h.client.WaitReady(ctx, asyncReader.ID); err != nil || got.State != "running" {
		t.Fatalf("async reader could not attach to the already-mounted volume: %q, %v", got.State, err)
	}
	leases, err := store.ListAttachments(ctx, volumeID)
	mustOK(t, err)
	if len(leases) != 2 || !leases[0].ReadOnly || !leases[1].ReadOnly || leases[0].FenceToken == leases[1].FenceToken {
		t.Fatalf("want two independent read-only leases, got %+v", leases)
	}
	mustOK(t, h.client.Remove(ctx, syncReader.ID))
	assertRefused(request(true, false))
	mustOK(t, h.client.Remove(ctx, asyncReader.ID))

	_, err = h.client.Create(ctx, writer)
	mustOK(t, err)
	waitForLeaseAttempt(writer)
	assertRefused(request(false, true)) // A writer still awaiting its lease excludes readers.
	close(gates[writer.ID].release)
	if got, err := h.client.WaitReady(ctx, writer.ID); err != nil || got.State != "running" {
		t.Fatalf("writer could not attach after both readers left: %q, %v", got.State, err)
	}
	assertRefused(request(true, true)) // Once mounted the SQL-backed check excludes readers.
	mustOK(t, h.client.Remove(ctx, writer.ID))
}

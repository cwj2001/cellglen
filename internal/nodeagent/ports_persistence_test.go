package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// These exercise real SQLite/private codecs and HTTP transport with the existing
// lifecycle model. They are not native listener, VM, or product-E2E qualification.
func portSetHarness(t *testing.T, width int) *harness {
	t.Helper()
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 20000, 20000+width-1)
	h.cfg.HTTPPorts = []int{8081, 8080}
	h.cfg.MaxInstances = 10
	h.start()
	return h
}
func allocationRows(t *testing.T, a *Agent) int {
	t.Helper()
	var count int
	mustOK(t, a.journal.db.QueryRow("SELECT COUNT(*) FROM binding_ports").Scan(&count))
	return count
}
func disjointPorts(a, b []core.PortMapping) bool {
	for _, x := range a {
		for _, y := range b {
			if x.HostPort == y.HostPort {
				return false
			}
		}
	}
	return true
}

func TestWholeSetScarcityAtomicityReopenAndTerminalHistory(t *testing.T) {
	h := portSetHarness(t, 5)
	ctx := context.Background()
	first, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	if !slices.Equal(first.GuestPorts(), []int{8080, 8081, core.EnvdPort}) || allocationRows(t, h.agent) != 3 || len(h.agent.freePorts) != 2 {
		t.Fatal("ordinary create did not reserve the whole declaration set")
	}
	denied := h.request()
	_, err = h.client.Create(ctx, denied)
	if !NotAccepted(err) || allocationRows(t, h.agent) != 3 || len(h.agent.freePorts) != 2 {
		t.Fatal("partial free capacity admitted or leaked a partial set")
	}
	var accepted int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM operations WHERE sid=?", denied.ID).Scan(&accepted))
	if accepted != 0 {
		t.Fatal("scarcity persisted an accepted identity")
	}
	// A later uniqueness conflict rolls back both the first mapping and binding.
	tx, err := h.agent.journal.db.Begin()
	mustOK(t, err)
	collision := core.Instance{ID: "collision", Ports: []core.PortMapping{{GuestPort: 8080, HostPort: 20003}, {GuestPort: 8081, HostPort: first.Ports[0].HostPort}, {GuestPort: core.EnvdPort, HostPort: 20004}}}
	if putBinding(tx, collision.ID, "instance", instanceWire(collision), collision.Ports, "starting") == nil {
		tx.Rollback()
		t.Fatal("partial uniqueness conflict accepted")
	}
	mustOK(t, tx.Rollback())
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM bindings WHERE id='collision'").Scan(&accepted))
	if accepted != 0 || allocationRows(t, h.agent) != 3 {
		t.Fatal("failed whole-set transaction retained a partial allocation")
	}
	h.stop()
	h.start()
	replayed, err := h.client.Instance(ctx, first.ID)
	mustOK(t, err)
	if !sameTestPorts(first, replayed) || allocationRows(t, h.agent) != 3 || len(h.agent.freePorts) != 2 {
		t.Fatal("reopen reconstructed a different allocation")
	}
	mustOK(t, h.client.Remove(ctx, first.ID))
	if allocationRows(t, h.agent) != 0 || len(h.agent.freePorts) != 5 {
		t.Fatal("proven terminal removal retained part of its set")
	}
	live, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	h.stop()
	h.start()
	actual, err := h.client.Instance(ctx, live.ID)
	mustOK(t, err)
	if !sameTestPorts(live, actual) || allocationRows(t, h.agent) != 3 || len(h.agent.freePorts) != 2 {
		t.Fatal("terminal historical mappings reclaimed reused live host ports")
	}
}

func TestWholeSetLostCommitRetainsEveryMappingUntilProvenCancellation(t *testing.T) {
	h := portSetHarness(t, 6)
	ctx := context.Background()
	h.agent.mu.Lock()
	h.agent.journal.commitAdmission = func(tx *sql.Tx) error {
		err := tx.Commit()
		if err == nil {
			return errors.New("lost durable commit acknowledgement")
		}
		return err
	}
	h.agent.mu.Unlock()
	request := h.request()
	held, err := h.client.Create(ctx, request)
	requirePending(t, err)
	h.agent.mu.Lock()
	h.agent.journal.commitAdmission = nil
	h.agent.mu.Unlock()
	if len(held.Ports) != 3 || allocationRows(t, h.agent) != 3 || len(h.agent.freePorts) != 3 {
		t.Fatal("unknown admission lost full-set custody")
	}
	other, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	if !disjointPorts(held.Ports, other.Ports) || allocationRows(t, h.agent) != 6 {
		t.Fatal("unknown allocation was reused by another subject")
	}
	mustOK(t, h.client.Remove(ctx, request.ID))
	if allocationRows(t, h.agent) != 3 || len(h.agent.freePorts) != 3 {
		t.Fatal("positive no-effect cancellation did not release the complete set")
	}
	replacement, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	if !disjointPorts(replacement.Ports, other.Ports) || allocationRows(t, h.agent) != 6 {
		t.Fatal("replacement stole another subject's allocation")
	}
}

func TestLocalForkCapturesOnlyDeclarationsAndAllocatesFreshWholeChildSet(t *testing.T) {
	h := portSetHarness(t, 9)
	ctx := context.Background()
	source, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	snapshot, err := h.client.Capture(ctx, source.ID, "whole-set-fork")
	mustOK(t, err)
	var raw []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshot.ID).Scan(&raw))
	var fork forkDTO
	mustOK(t, json.Unmarshal(raw, &fork))
	if bytes.Contains(raw, []byte("hostPort")) || len(fork.Ports) != 0 || !slices.Equal(fork.GuestPorts, source.GuestPorts()) {
		t.Fatal("fork retained source host allocations or lost captured declarations")
	}
	child, err := h.client.RestoreSandbox(ctx, snapshot.ID, h.request())
	mustOK(t, err)
	if !slices.Equal(child.GuestPorts(), source.GuestPorts()) || !disjointPorts(source.Ports, child.Ports) || child.AccessToken == source.AccessToken {
		t.Fatal("local child reused source allocation or changed captured set")
	}
	mustOK(t, h.client.Remove(ctx, source.ID))
	h.stop()
	h.start()
	restored, err := h.client.RestoreSandbox(ctx, snapshot.ID, h.request())
	mustOK(t, err)
	if !slices.Equal(restored.GuestPorts(), source.GuestPorts()) || !disjointPorts(child.Ports, restored.Ports) {
		t.Fatal("source-deleted fork lost exact declarations on reopen")
	}
}

func TestPortableCapturedSubsetNeverGrowsToReceiverPolicy(t *testing.T) {
	for _, apps := range [][]int{{8080}, nil} {
		t.Run(fmt.Sprint(apps), func(t *testing.T) {
			s3 := checkpointS3(t)
			source, _ := checkpointHarnessPorts(t, s3, "source-node", apps)
			target, _ := checkpointHarnessPorts(t, s3, "target-node", []int{8080, 8081})
			original, snapshot, receipt := capturePublished(t, source)
			mustOK(t, source.client.Remove(context.Background(), original.ID))
			mustOK(t, source.client.RemoveSnapshot(context.Background(), snapshot.ID))
			source.stop()
			request := target.request()
			child, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
			mustOK(t, err)
			expected := append(slices.Clone(apps), core.EnvdPort)
			if !slices.Equal(child.GuestPorts(), expected) {
				t.Fatal("restore expanded captured declarations to receiver policy")
			}
			ordinary, err := target.client.Create(context.Background(), target.request())
			mustOK(t, err)
			if !slices.Equal(ordinary.GuestPorts(), []int{8080, 8081, core.EnvdPort}) {
				t.Fatal("ordinary create did not use full receiver policy")
			}
		})
	}
}

func TestPortableUnsupportedCapturedDeclarationRejectsBeforeMaterializationOrNativeEffect(t *testing.T) {
	s3 := checkpointS3(t)
	source, _ := checkpointHarnessPorts(t, s3, "source-node", []int{8080})
	target, receiver := checkpointHarness(t, s3, "target-node")
	_, _, receipt := capturePublished(t, source)
	_, err := target.client.RestoreCheckpoint(context.Background(), receipt, target.request())
	if !NotAccepted(err) || receiver.importAttempts != 0 || receiver.restores != 0 {
		t.Fatal("unsupported capture reached a native effect")
	}
	var imports int
	mustOK(t, target.agent.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_imports").Scan(&imports))
	if imports != 0 || allocationRows(t, target.agent) != 0 {
		t.Fatal("unsupported capture retained new logical custody")
	}
	if _, err = os.Stat(filepath.Join(target.cfg.StateDir, "checkpoint-downloads")); !os.IsNotExist(err) {
		t.Fatal("unsupported capture materialized before declaration policy validation")
	}
}

func TestLocalResultCannotMutateJournalOwnedPortCache(t *testing.T) {
	h := portSetHarness(t, 6)
	instance, err := h.agent.Create(context.Background(), h.request())
	mustOK(t, err)
	original := slices.Clone(instance.Ports)
	instance.Ports[0].HostPort = 65535
	h.agent.mu.Lock()
	owned := slices.Clone(h.agent.reservedPorts[instance.ID])
	h.agent.mu.Unlock()
	if !slices.Equal(owned, original) {
		t.Fatal("local caller mutated the journal-owned allocation cache")
	}
	durable, _, err := h.agent.journal.instance(instance.ID)
	mustOK(t, err)
	if !slices.Equal(durable.Ports, original) {
		t.Fatal("local result mutated durable mappings")
	}
}

func TestCurrentMissingForkNeverGuesses(t *testing.T) {
	h := portSetHarness(t, 9)
	source, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	snapshot, err := h.client.Capture(context.Background(), source.ID, "current-missing-fork")
	mustOK(t, err)
	_, err = h.agent.journal.db.Exec("DELETE FROM forks WHERE id=?", snapshot.ID)
	mustOK(t, err)
	h.stop()
	if agent, err := New(h.cfg, h.engine, h.resources); err == nil {
		agent.Close()
		t.Fatal("current missing fork invented declarations from a live source")
	}
}

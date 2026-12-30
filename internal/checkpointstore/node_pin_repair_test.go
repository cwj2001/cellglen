package checkpointstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestPutPinRepairsOnlyValidSameIdentityOrphanIndex(t *testing.T) {
	for _, mode := range []string{"repair", "exact", "other-node", "other-checkpoint", "other-sandbox", "invalid-pin", "unknown-field", "invalid-etag", "cas-race"} {
		t.Run(mode, func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			pin := checkpointTestPin(Receipt{ID: "checkpoint", ManifestSHA256: digest([]byte("current"))}, "sandbox")
			primary := s.key("pins", pinPath(pin.CheckpointID, pin.SandboxID))
			index := s.nodePinKey(pin.NodeID, pin.CheckpointID, pin.SandboxID)
			encode := func(pin Pin) []byte {
				t.Helper()
				data, err := json.Marshal(pin)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			old := pin
			old.PinnedAt = pin.PinnedAt.Add(-time.Hour)
			old.ManifestSHA256 = digest([]byte("previous"))
			switch mode {
			case "exact":
				old = pin
			case "other-node":
				old.NodeID = "different-node"
			case "other-checkpoint":
				old.CheckpointID = "different-checkpoint"
			case "other-sandbox":
				old.SandboxID = "different-sandbox"
			case "invalid-pin":
				old.PinnedAt = time.Time{}
			}
			original, current := encode(old), encode(pin)
			if mode == "unknown-field" {
				original = append(bytes.TrimSuffix(original, []byte("}")), []byte(`,"unknown":true}`)...)
			}
			winner := pin
			winner.ManifestSHA256 = digest([]byte("winner"))
			winnerData := encode(winner)

			var match string
			f.mu.Lock()
			// Simulate the index left behind by a crash after primary-first removal.
			f.putObject(index, original)
			if mode == "invalid-etag" {
				f.etag[index] = "*"
			}
			originalETag := f.quotedETag(index)
			f.beforeObjectRequest = func(r *http.Request, target string) {
				if target == index && r.Method == http.MethodPut && r.Header.Get("If-Match") != "" {
					f.mu.Lock()
					defer f.mu.Unlock()
					match = r.Header.Get("If-Match")
					if mode == "cas-race" {
						f.putObject(index, winnerData)
					}
				}
			}
			f.mu.Unlock()

			wantErr, wantIndex, wantMatch := ErrConflict, original, ""
			switch mode {
			case "repair":
				wantErr, wantIndex, wantMatch = nil, current, originalETag
			case "exact":
				wantErr, wantIndex = nil, current
			case "cas-race":
				wantIndex, wantMatch = winnerData, originalETag
			}
			if err := s.PutPin(t.Context(), pin); !errors.Is(err, wantErr) {
				t.Fatalf("PutPin: %v, want %v", err, wantErr)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if !bytes.Equal(f.objects[primary], current) || !bytes.Equal(f.objects[index], wantIndex) || match != wantMatch {
				t.Fatalf("primary=%q index=%q index If-Match=%q", f.objects[primary], f.objects[index], match)
			}
		})
	}
}

func TestNodePinCleanupPreservesCASRepairedSuccessor(t *testing.T) {
	for _, operation := range []string{"delete", "delete-before-index-stat", "discovery", "gc", "tombstone-rollback"} {
		t.Run(operation, func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			ctx := t.Context()
			if err := s.BackfillNodePins(ctx); err != nil {
				t.Fatal(err)
			}
			receipt, err := s.Publish(ctx, "checkpoint", privateArchive(t, []byte("archive")), forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			old := checkpointTestPin(receipt, "sandbox")
			primary := s.key("pins", pinPath(old.CheckpointID, old.SandboxID))
			index := s.nodePinKey(old.NodeID, old.CheckpointID, old.SandboxID)
			tombstone := s.key("tombstones", old.CheckpointID+".json")
			successor := old
			successor.PinnedAt = old.PinnedAt.Add(time.Minute)

			if operation != "tombstone-rollback" {
				if err := s.PutPin(ctx, old); err != nil {
					t.Fatal(err)
				}
			}
			trigger := http.MethodDelete
			var fired atomic.Bool
			repair := make(chan error, 1)
			f.mu.Lock()
			switch operation {
			case "delete-before-index-stat":
				trigger = http.MethodHead
			case "discovery", "gc":
				delete(f.objects, primary) // Prior unpin stopped after removing the primary.
			case "tombstone-rollback":
				f.putObject(tombstone, []byte(`{}`))
			}
			f.beforeObjectRequest = func(r *http.Request, key string) {
				if r.Method != trigger || key != index || !fired.CompareAndSwap(false, true) {
					return
				}
				f.mu.Lock()
				if operation == "delete-before-index-stat" {
					delete(f.objects, primary) // A concurrent unpin removed the older primary.
				}
				if operation == "tombstone-rollback" {
					delete(f.objects, tombstone)
				}
				f.mu.Unlock()
				repair <- s.PutPin(r.Context(), successor)
			}
			f.mu.Unlock()

			switch operation {
			case "delete", "delete-before-index-stat":
				if err := s.DeletePin(ctx, old.CheckpointID, old.SandboxID); err != nil {
					t.Fatalf("DeletePin: %v", err)
				}
			case "discovery":
				if _, err := s.ListNodePins(ctx, old.NodeID); err != nil {
					t.Fatalf("stale discovery: %v", err)
				}
			case "gc":
				report, err := s.RunGC(ctx, GCOptions{})
				if err != nil || report.ReclaimableNodePins != 1 || report.DeletedNodePins != 0 {
					t.Fatalf("GC counted a changed index as deleted: %+v, %v", report, err)
				}
			case "tombstone-rollback":
				if err := s.PutPin(ctx, old); !errors.Is(err, ErrConflict) {
					t.Fatalf("PutPin racing tombstone: %v", err)
				}
			}

			select {
			case err := <-repair:
				if err != nil {
					t.Fatalf("CAS-repairing successor: %v", err)
				}
			default:
				t.Fatal("cleanup did not reach the race window")
			}
			f.mu.Lock()
			// The old index existed before the nested PutPin, so its second
			// write had to succeed via CAS, not a fresh create.
			repaired := f.puts[index] == 2 && f.ifMatches[index] > 0
			f.mu.Unlock()
			if !repaired {
				t.Fatal("successor did not CAS-repair the old index")
			}
			got, err := s.ListNodePins(ctx, old.NodeID)
			if err != nil || len(got) != 1 || got[0].Pin != successor {
				t.Fatalf("discovery lost the successor: %+v, %v", got, err)
			}
		})
	}
}

func TestGCDoesNotCountNodePinIndexMissingAtSweep(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	key := s.nodePinKey("node", "checkpoint", "sandbox")
	f.mu.Lock()
	f.putObject(key, []byte(`{}`))
	f.beforeObjectRequest = func(r *http.Request, target string) {
		if r.Method == http.MethodHead && target == key {
			f.mu.Lock()
			delete(f.objects, key)
			f.mu.Unlock()
		}
	}
	f.mu.Unlock()

	report, err := s.RunGC(t.Context(), GCOptions{})
	if err != nil || report.ReclaimableNodePins != 1 || report.DeletedNodePins != 0 {
		t.Fatalf("GC counted a missing index as deleted: %+v, %v", report, err)
	}
}

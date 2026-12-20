package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestStorageBindingRejectedBeforeNativeEffect(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := h.request()
		q.StorageBindingID = "unknown-binding"
		_, e := s.Create(context.Background(), q)
		if !NotAccepted(e) || h.engine.starts != 0 {
			t.Fatal("unknown binding reached native backend")
		}
		q = h.request()
		i, e := s.Create(context.Background(), q)
		mustOK(t, e)
		h.agent.mu.Lock()
		_, e = h.agent.journal.db.Exec("CREATE TRIGGER reject_completion BEFORE UPDATE ON bindings WHEN NEW.phase='ready' BEGIN SELECT RAISE(FAIL,'private disk failure'); END")
		h.agent.mu.Unlock()
		mustOK(t, e)
		_, e = s.RefreshStorage(context.Background(), i.ID, "journal-fault")
		requirePending(t, e)
		_, e = s.Instance(context.Background(), i.ID)
		requirePending(t, e)
		if errors.Is(e, ErrNotFound) {
			t.Fatal("journal failure invented absence")
		}
	})
}

func TestExplicitNoneLifecycleRetainsCapturedStorage(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		for _, selection := range []struct{ mode, binding string }{
			{"future", ""}, {"none", "dataset-a"}, {"binding", ""}, {"", ""},
		} {
			q := h.request()
			q.StorageMode, q.StorageBindingID = selection.mode, selection.binding
			if _, err := s.Create(ctx, q); !NotAccepted(err) {
				t.Fatalf("invalid selection accepted: %+v: %v", selection, err)
			}
		}
		if h.engine.starts != 0 {
			t.Fatal("invalid storage selection reached execution")
		}
		q := h.request()
		q.StorageMode, q.StorageBindingID = "none", ""
		i, err := s.Create(ctx, q)
		mustOK(t, err)
		if i.StorageMode != "none" || i.StorageBindingID != "" || i.Owner != h.agent.owner(1) || !i.ExpiresAt.After(i.CreatedAt) {
			t.Fatal("explicit none lost execution identity, resources or lifetime")
		}
		before := h.engine.starts
		_, err = s.RefreshStorage(ctx, i.ID, "not-applicable")
		if !errors.Is(err, worker.ErrStorageNotApplicable) || h.engine.starts != before {
			t.Fatalf("none fabricated credential refresh: %v", err)
		}
		snapshot, err := s.Capture(ctx, i.ID, "none-capture")
		mustOK(t, err)
		if snapshot.StorageMode != "none" || snapshot.StorageBindingID != "" || snapshot.Endpoint != "" || snapshot.Bucket != "" {
			t.Fatal("capture invented a business binding")
		}
		mustOK(t, s.Remove(ctx, i.ID))
		requireEnvdNotFound(t, s, i)
		conflict := h.request()
		conflict.StorageMode = "binding"
		if _, err = s.RestoreSandbox(ctx, snapshot.ID, conflict); !NotAccepted(err) {
			t.Fatal("restore changed captured storage mode")
		}
		restore := h.request()
		restore.StorageBindingID = ""
		restored, err := s.RestoreSandbox(ctx, snapshot.ID, restore)
		mustOK(t, err)
		if restored.StorageMode != "none" || restored.StorageBindingID != "" || restored.AccessToken == i.AccessToken || restored.ID == i.ID || restored.EnvVars["PRIVATE_VALUE"] != "restored-value" {
			t.Fatal("source-deleted restore lost captured contract or reused token")
		}
		requireDataUnauthorized(t, s, restored.ID, i.AccessToken)
		mustOK(t, s.Remove(ctx, restored.ID))
		mustOK(t, s.RemoveSnapshot(ctx, snapshot.ID))
	})
}

func TestNoneJournalRestartPreservesAcceptedBytes(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarness(t, resources)
	h.stop()
	h.cfg.StorageBindings = nil
	h.start()
	q := h.request()
	q.StorageMode, q.StorageBindingID = "none", ""
	q.OperationID = q.ID
	ctx := context.Background()
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	var intent, result []byte
	var acceptedDigest string
	key := "create:" + q.OperationID
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&intent))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT digest,result FROM operations WHERE key=?", key).Scan(&acceptedDigest, &result))
	witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
	witness, err := os.ReadFile(witnessPath)
	mustOK(t, err)
	incarnation, pool := h.agent.Incarnation(), resources.Identity()
	h.stop()
	h.start()
	var version int
	mustOK(t, h.agent.journal.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 8 || h.agent.Incarnation() != incarnation || resources.Identity() != pool {
		t.Fatal("restart changed ownership instead of preserving fenced journal")
	}
	replayed, err := h.client.Create(ctx, q)
	mustOK(t, err)
	if replayed.StorageMode != "none" || replayed.AccessToken != i.AccessToken || !replayed.ExpiresAt.Equal(i.ExpiresAt) || h.engine.starts != 1 {
		t.Fatal("restart re-executed or changed accepted none instance")
	}
	var afterIntent, afterResult []byte
	var afterDigest string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&afterIntent))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT digest,result FROM operations WHERE key=?", key).Scan(&afterDigest, &afterResult))
	afterWitness, err := os.ReadFile(witnessPath)
	mustOK(t, err)
	if !bytes.Equal(intent, afterIntent) || !bytes.Equal(result, afterResult) || !bytes.Equal(witness, afterWitness) || acceptedDigest != afterDigest {
		t.Fatal("restart rewrote accepted intent, digest, witness or result")
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func TestPrivateStorageDTOsRejectUnknownAndContradictoryFields(t *testing.T) {
	for _, data := range []string{
		`{"storageMode":"future"}`, `{"storageMode":"none","storageBindingId":"dataset-a"}`,
		`{"storageMode":"binding"}`, `{"storageMode":"none","storage":{}}`,
	} {
		var instance instanceDTO
		if json.Unmarshal([]byte(data), &instance) == nil {
			t.Fatalf("private instance accepted contradictory storage: %s", data)
		}
	}
	for _, data := range []string{
		`{"storageMode":"future"}`, `{"storageMode":"none","storageBindingId":"dataset-a"}`,
		`{"storageMode":"none","endpoint":"https://storage.example"}`,
		`{"storageMode":"none","bucket":"business"}`, `{"storageMode":"none","credentials":{}}`,
	} {
		var snapshot snapshotDTO
		if json.Unmarshal([]byte(data), &snapshot) == nil {
			t.Fatalf("private snapshot accepted contradictory storage: %s", data)
		}
	}
	for _, mode := range []string{"", "binding", "none"} {
		i := core.Instance{StorageMode: mode, StorageBindingID: "dataset-a"}
		if mode == "none" {
			i.StorageBindingID = ""
		}
		data, err := json.Marshal(instanceWire(i))
		mustOK(t, err)
		var decoded instanceDTO
		mustOK(t, json.Unmarshal(data, &decoded))
		if decoded.StorageMode != mode || decoded.StorageBindingID != i.StorageBindingID {
			t.Fatal("private DTO rewrote the legacy mode representation")
		}
	}
}

func TestNoneJournalCorruptStorageFailsClosed(t *testing.T) {
	for _, change := range []struct{ mode, binding string }{
		{"future", ""}, {"none", "dataset-a"}, {"binding", ""},
	} {
		t.Run(change.mode+"-"+change.binding, func(t *testing.T) {
			h := recoveryHarness(t)
			q := h.request()
			q.StorageMode, q.StorageBindingID = "none", ""
			i, err := h.client.Create(context.Background(), q)
			mustOK(t, err)
			dto := instanceWire(i)
			dto.StorageMode, dto.StorageBindingID = change.mode, change.binding
			corrupt, err := json.Marshal(dto)
			mustOK(t, err)
			h.stop()
			db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			_, err = db.Exec("UPDATE bindings SET payload=? WHERE id=?", corrupt, i.ID)
			mustOK(t, err)
			mustOK(t, db.Close())
			agent, err := New(h.cfg, h.engine, h.resources)
			if err == nil {
				agent.Close()
				t.Fatal("restart silently interpreted corrupt storage authority")
			}
			db, err = openCheckpointDatabase(filepath.Join(h.cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			defer db.Close()
			var retained []byte
			mustOK(t, db.QueryRow("SELECT payload FROM bindings WHERE id=?", i.ID).Scan(&retained))
			if !bytes.Equal(retained, corrupt) || h.engine.starts != 1 {
				t.Fatal("failed startup rewrote corrupt authority or repeated native execution")
			}
		})
	}
}

func requireEnvdNotFound(t *testing.T, service Service, i core.Instance) {
	t.Helper()
	res, err := budgetDataRequest(t, t.Context(), service, i, "/files")
	if got := envdStatus(t, res, err); got != http.StatusBadGateway {
		t.Fatalf("envd status %d, want 502", got)
	}
}

// Local services reject at the gate; remote services intentionally authorize
// each actual forwarded request rather than DataTarget URL construction.
func requireDataUnauthorized(t *testing.T, service Service, id, token string) {
	t.Helper()
	target, transport, err := service.DataTarget(context.Background(), id, token, core.EnvdPort)
	if err != nil {
		var denied *guestproxy.Error
		if !errors.As(err, &denied) || denied.Status != http.StatusUnauthorized {
			t.Fatalf("data gate did not explicitly reject credentials with HTTP 401: %v", err)
		}
		return
	}
	target.Path += "/files"
	target.RawQuery = "path=%2Fetc%2Fhostname"
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target.String(), nil)
	mustOK(t, err)
	response, err := transport.RoundTrip(request)
	mustOK(t, err)
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forwarded data request accepted stale credentials: HTTP %d", response.StatusCode)
	}
}

package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// completionWitness records backend evidence, not activation. Only the journal
// transaction publishes a result. Missing legacy evidence never grants a lease.
type completionWitness struct {
	Version       int                 `json:"version"`
	Key           string              `json:"key"`
	CommandSHA256 string              `json:"commandSHA256"`
	Entity        string              `json:"entity"`
	Operation     string              `json:"operation"`
	Owner         core.ExecutionOwner `json:"owner"`
	PoolUUID      string              `json:"poolUUID"`
	NativeHome    string              `json:"nativeHome"`
	ReadyAt       time.Time           `json:"readyAt"`
	ExpiresAt     time.Time           `json:"expiresAt"`
	Result        response            `json:"result"`
	SourceHealthy bool                `json:"sourceHealthy"`
	Captured      *capturedCheckpoint `json:"captured,omitempty"`
}

type witnessEnvelope struct {
	SHA256  string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}

func syncDirectory(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("private directory sync unavailable")
	}
	defer f.Close()
	if f.Sync() != nil {
		return errors.New("private directory sync failed")
	}
	return nil
}

func (a *Agent) writeOutcome(name string, data []byte) error {
	dir := filepath.Join(a.cfg.StateDir, "outcomes")
	return writePrivateAtomic(dir, name, data, func() error {
		return a.outcomeSync.Sync(func() error { return syncDirectory(dir) })
	})
}

func writePrivateAtomic(dir, name string, data []byte, syncPublished func() error) error {
	_, statErr := os.Lstat(dir)
	if statErr != nil && !os.IsNotExist(statErr) {
		return errors.New("private evidence directory unavailable")
	}
	if err := protectedDir(dir); err != nil {
		return err
	}
	if os.IsNotExist(statErr) {
		if err := syncDirectory(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return errors.New("private evidence staging unavailable")
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return errors.New("private evidence write failed")
	}
	// Immutable publication: a conflicting existing witness is never replaced.
	if err = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, filepath.Join(dir, name), unix.RENAME_NOREPLACE); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return errors.New("private evidence publication failed")
		}
		existing, openErr := privateFile(filepath.Join(dir, name))
		if openErr != nil {
			return openErr
		}
		defer existing.Close()
		b, readErr := io.ReadAll(io.LimitReader(existing, int64(len(data))+1))
		if readErr != nil || !bytes.Equal(b, data) {
			return errors.New("private evidence identity conflict")
		}
	}
	return syncPublished()
}

func (a *Agent) saveCompletion(q command, entity string, i core.Instance, s core.Snapshot, out response, sourceHealthy bool) (completionWitness, error) {
	var captured *capturedCheckpoint
	if q.Operation == "capture" && out.CaptureEvidence != nil {
		record, captureErr := a.captureRecord(s, out.CaptureEvidence)
		if captureErr != nil {
			return completionWitness{}, captureErr
		}
		captured = &record
	}
	return a.saveCompletionWithCaptured(q, entity, i, s, out, sourceHealthy, captured)
}

// saveCompletionWithCaptured writes the immutable completion witness to disk
// without touching SQLite or Agent mutex state, so callers can perform disk
// fsyncs outside a.mu.
func (a *Agent) saveCompletionWithCaptured(q command, entity string, i core.Instance, s core.Snapshot, out response, sourceHealthy bool, captured *capturedCheckpoint) (completionWitness, error) {
	w := completionWitness{Version: 1, Key: q.Key, CommandSHA256: digest(q), Entity: entity, Operation: q.Operation, Owner: a.owner(1), PoolUUID: a.resources.Identity(), NativeHome: a.entityHomeIdentity(entity), Result: out, SourceHealthy: sourceHealthy, Captured: captured}
	if i.ID == entity {
		w.Owner = i.Owner
	} else if s.ID == entity {
		w.Owner = s.Owner
	}
	if out.Instance != nil {
		w.ReadyAt = i.CreatedAt
		w.ExpiresAt = i.ExpiresAt
	}
	if out.Snapshot != nil {
		w.ReadyAt = s.CreatedAt
	}
	payload, err := json.Marshal(w)
	if err != nil || len(payload) > 2<<20 {
		return w, errors.New("invalid completion evidence")
	}
	data, err := json.Marshal(witnessEnvelope{SHA256: digestPayload(payload), Payload: payload})
	if err != nil || len(data) > 2<<20 {
		return w, errors.New("invalid completion evidence")
	}
	return w, a.writeOutcome(digestPayload([]byte(q.Key))+".json", data)
}

func (a *Agent) readCompletion(key string) (completionWitness, error) {
	data, err := a.readCompletionData(key)
	if err != nil {
		return completionWitness{}, err
	}
	return a.decodeCompletion(key, data)
}

// Every caller reopens and reads the complete private file. Verification reuse
// never treats a path, modification time or prior successful read as custody.
func (a *Agent) readCompletionData(key string) ([]byte, error) {
	f, err := privateFile(filepath.Join(a.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json"))
	if err != nil {
		return nil, errors.New("completion witness missing or private custody invalid")
	}
	defer f.Close()
	if st, e := f.Stat(); e != nil || st.Size() > 2<<20 {
		return nil, errors.New("completion witness size invalid")
	}
	data, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil {
		return nil, errors.New("completion witness corrupt")
	}
	if len(data) > 2<<20 {
		return nil, errors.New("completion witness size invalid")
	}
	return data, nil
}

func (a *Agent) decodeCompletion(key string, data []byte) (completionWitness, error) {
	var w completionWitness
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var envelope witnessEnvelope
	var extra any
	if d.Decode(&envelope) != nil || d.Decode(&extra) != io.EOF || envelope.SHA256 != digestPayload(envelope.Payload) {
		return w, errors.New("completion witness corrupt")
	}
	d = json.NewDecoder(bytes.NewReader(envelope.Payload))
	d.DisallowUnknownFields()
	if d.Decode(&w) != nil || d.Decode(&extra) != io.EOF || w.Version != 1 || w.Key != key || w.Owner.NodeID != a.cfg.ID || w.Owner.Incarnation != a.Incarnation() || w.Owner.Generation == 0 || w.PoolUUID != a.resources.Identity() || w.NativeHome != a.entityHomeIdentity(w.Entity) {
		return completionWitness{}, errors.New("completion witness ownership invalid")
	}
	return w, nil
}

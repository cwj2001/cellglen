package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"log/slog"
	"time"
)

type bindingRecord struct {
	id, kind, phase string
	raw             []byte
}

func (a *Agent) bindingPage(cursor string, readyOnly bool) ([]bindingRecord, error) {
	filter := "phase NOT IN ('removed','cancelled')"
	if readyOnly {
		filter = "phase='ready'"
	}
	rows, err := a.journal.db.Query("SELECT id,kind,phase,payload FROM bindings WHERE id>? AND "+filter+" ORDER BY id LIMIT 64", cursor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]bindingRecord, 0, 64)
	for rows.Next() {
		var r bindingRecord
		if err = rows.Scan(&r.id, &r.kind, &r.phase, &r.raw); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}
func (a *Agent) migrateBindings(ctx context.Context) error {
	cursor := ""
	for {
		records, err := a.bindingPage(cursor, false)
		if err != nil {
			return err
		}
		if len(records) == 0 {
			return nil
		}
		for _, r := range records {
			if err := ctx.Err(); err != nil {
				return err
			}
			cursor = r.id
			if r.kind == "instance" {
				var i instanceDTO
				if json.Unmarshal(r.raw, &i) != nil {
					return errors.New("invalid journal instance")
				}
				provisional, lifetimeErr := a.hasOnlyProvisionalLifetime(r)
				if lifetimeErr != nil {
					return errors.New("canonical lifetime provenance unavailable")
				}
				if provisional {
					if _, err = a.journal.db.ExecContext(ctx, "DELETE FROM deadlines WHERE id=?", i.ID); err != nil {
						return err
					}
					continue
				}
				if !i.ExpiresAt.IsZero() {
					if _, err = a.journal.db.ExecContext(ctx, "INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", i.ID, i.ExpiresAt.UnixNano()); err != nil {
						return err
					}
				}
				continue
			}
			if r.kind != "snapshot" {
				return errors.New("invalid journal binding kind")
			}
			var s snapshotDTO
			if json.Unmarshal(r.raw, &s) != nil {
				return errors.New("invalid journal snapshot")
			}
			var existing bool
			if a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM forks WHERE id=?)", s.ID).Scan(&existing) != nil {
				return errors.New("fork custody unavailable")
			}
			if existing {
				continue
			}
			return errors.New("captured private fork declarations missing")
		}
	}
}

// Execution engines may be external adapters. Only this closed vocabulary and
// actual HTTP-shaped status range may enter the structured warning.
func readinessProofDiagnostic(err error) (string, int) {
	var proof interface {
		ReadinessProofStage() string
		ReadinessProofStatus() int
	}
	if !errors.As(err, &proof) {
		return "unavailable", 0
	}
	stage := proof.ReadinessProofStage()
	switch stage {
	case "configuration", "resident", "accepted-run", "native-lookup", "native-state", "application":
		return stage, 0
	case "envd-health", "ordinary-guest-interaction", "storage-marker":
		status := proof.ReadinessProofStatus()
		if status >= 100 && status <= 599 {
			return stage, status
		}
		return stage, 0
	default:
		return "unavailable", 0
	}
}

func (a *Agent) recoverReady(parent context.Context) error {
	cursor := ""
	for {
		records, err := a.bindingPage(cursor, true)
		if err != nil {
			return err
		}
		if len(records) == 0 {
			return nil
		}
		for _, r := range records {
			if err := parent.Err(); err != nil {
				return err
			}
			cursor = r.id
			if r.kind == "instance" {
				a.mu.Lock()
				fenced := a.egressIntegrityFencedLocked(r.id)
				a.mu.Unlock()
				if fenced {
					continue
				}
			}
			ready := false
			proofStage, proofStatus := "unavailable", 0
			ctx, cancel := context.WithTimeout(parent, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
			if r.kind == "instance" {
				var dto instanceDTO
				if json.Unmarshal(r.raw, &dto) != nil {
					cancel()
					return errors.New("invalid journal instance")
				}
				i := dto.core()
				if !a.validInstance(i) {
					cancel()
					return errors.New("journal instance owner or profile changed")
				}
				if proof, ok := a.engine.(interface {
					ProveInstance(context.Context, core.Instance, core.Storage) error
				}); ok {
					if proofErr := proof.ProveInstance(ctx, i, a.storageBindings[i.StorageBindingID]); proofErr != nil {
						proofStage, proofStatus = readinessProofDiagnostic(proofErr)
					} else if a.proveApplication(ctx, i) != nil {
						proofStage = "application"
					} else {
						ready = true
						if !i.EnvdObservation.IsZero() {
							// Warm only derived verification after the existing
							// readiness proof. Optional metadata refusal must not
							// change backend readiness or execution custody.
							a.mu.Lock()
							a.applicableObservation(instanceWire(i))
							a.mu.Unlock()
						}
					}
				}
			} else if r.kind == "snapshot" {
				var dto snapshotDTO
				if json.Unmarshal(r.raw, &dto) != nil {
					cancel()
					return errors.New("invalid journal snapshot")
				}
				s := dto.core()
				if s.Owner.NodeID != a.cfg.ID || s.Owner.Incarnation != a.Incarnation() || s.Owner.Generation == 0 {
					cancel()
					return errors.New("journal snapshot owner changed")
				}
				var raw []byte
				var source forkDTO
				if a.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", s.ID).Scan(&raw) == nil && json.Unmarshal(raw, &source) == nil && a.validCapturedFork(s, source) && a.validRestoreSource(s, source.core()) {
					ready = a.proveCheckpointArtifact(ctx, s)
				}
			}
			cancel()
			if err := parent.Err(); err != nil {
				return err
			}
			if !ready {
				result, updateErr := a.journal.db.ExecContext(parent, "UPDATE bindings SET phase='unknown' WHERE id=? AND phase='ready'", r.id)
				if updateErr != nil {
					return updateErr
				}
				if updated, _ := result.RowsAffected(); updated > 0 && r.kind == "instance" {
					sandboxID := r.id
					if !identifier.MatchString(sandboxID) {
						sandboxID = "unavailable"
					}
					slog.WarnContext(parent, "execution readiness proof unavailable", "sandboxID", sandboxID, "stage", proofStage, "httpStatus", proofStatus)
				}
			}
		}
	}
}

package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/worker"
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

type readyProof struct {
	id         string
	instance   *core.Instance
	checkpoint func(context.Context) bool

	ready             bool
	instanceErr       error
	applicationFailed bool
}

// Prepare in journal order, including all fork and checkpoint custody reads.
// An unprovable record is demoted; a fenced instance is left entirely alone.
func (a *Agent) prepareReadyProofs(ctx context.Context, records []bindingRecord) ([]readyProof, error) {
	proofs := make([]readyProof, 0, len(records))
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := readyProof{id: r.id}
		switch r.kind {
		case "instance":
			if a.hasUnknownCustody(r.id) || a.egressIntegrityFenced(r.id) {
				continue
			}
			var dto instanceDTO
			if json.Unmarshal(r.raw, &dto) != nil {
				return nil, errors.New("invalid journal instance")
			}
			i := dto.core()
			if !a.validInstance(i) {
				if reg, known := a.dynamicTemplateDirs[i.TemplateID]; known && !a.templateReady(i.TemplateID) &&
					a.validInstanceForTemplate(i, reg.info()) && a.validAllocatedPorts(i.Ports) {
					// Preserve ownership, but withhold readiness until the missing
					// template can be verified again.
					proofs = append(proofs, p)
					continue
				}
				return nil, errors.New("journal instance owner or profile changed")
			}
			p.instance = &i
		case "snapshot":
			var dto snapshotDTO
			if json.Unmarshal(r.raw, &dto) != nil {
				return nil, errors.New("invalid journal snapshot")
			}
			s := dto.core()
			if s.Owner.NodeID != a.cfg.ID || s.Owner.Incarnation != a.Incarnation() || s.Owner.Generation == 0 {
				return nil, errors.New("journal snapshot owner changed")
			}
			var raw []byte
			var source forkDTO
			if a.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", s.ID).Scan(&raw) == nil && json.Unmarshal(raw, &source) == nil && a.validCapturedFork(s, source) && a.validRestoreSource(s, source.core()) {
				p.checkpoint = a.prepareCheckpointProof(s)
			}
		}
		proofs = append(proofs, p)
	}
	return proofs, nil
}

func (a *Agent) recoverReady(parent context.Context) error {
	proof, _ := a.engine.(interface {
		ProveInstance(context.Context, core.Instance, core.Storage) error
	})
	timeout := time.Duration(a.cfg.Worker.OperationTimeoutSeconds) * time.Second
	cursor := ""
	for {
		if err := parent.Err(); err != nil {
			return err
		}
		records, err := a.bindingPage(cursor, true)
		if err != nil || len(records) == 0 {
			return err
		}
		cursor = records[len(records)-1].id
		proofs, err := a.prepareReadyProofs(parent, records)
		if err != nil {
			return err
		}
		startup.For(len(proofs), 16, func(idx int) {
			if parent.Err() != nil {
				return
			}
			p := &proofs[idx]
			ctx, cancel := context.WithTimeout(parent, timeout)
			defer cancel()
			if i := p.instance; i != nil && proof != nil {
				// An audit reader can fence a queued or in-flight instance.
				// Check before each call without holding a.mu across native I/O.
				if a.egressIntegrityFenced(i.ID) || ctx.Err() != nil {
					return
				}
				p.instanceErr = proof.ProveInstance(ctx, *i, a.storageBindings[i.StorageBindingID])
				if p.instanceErr == nil && !a.egressIntegrityFenced(i.ID) && ctx.Err() == nil {
					p.applicationFailed = a.proveApplication(ctx, *i) != nil
					p.ready = !p.applicationFailed && ctx.Err() == nil
				}
			} else if p.checkpoint != nil {
				p.ready = p.checkpoint(ctx) && ctx.Err() == nil
			}
		})

		for idx := range proofs {
			if err := parent.Err(); err != nil {
				return err
			}
			p := &proofs[idx]
			demoted, err := a.commitReadyProof(parent, p)
			if err != nil {
				return err
			}
			if demoted && p.instance != nil {
				sandboxID := p.id
				if !identifier.MatchString(sandboxID) {
					sandboxID = "unavailable"
				}
				stage, status := readinessProofDiagnostic(p.instanceErr)
				if p.applicationFailed {
					stage = "application"
				}
				slog.WarnContext(parent, "execution readiness proof unavailable", "sandboxID", sandboxID, "stage", stage, "httpStatus", status)
			}
		}
	}
}

// Failed health or pause proof alone is not evidence of death. Let canonical
// removal reserve and inspect the exact missing run; the phase-guarded
// demotion below cannot overwrite an admitted removal.
func (a *Agent) recoverUnexpectedExit(ctx context.Context, i core.Instance) error {
	inspector, ok := a.engine.(worker.UnexpectedExitInspector)
	if !ok || a.rebootDetected || a.hasUnknownCustody(i.ID) || a.egressIntegrityFenced(i.ID) {
		return nil
	}
	probe, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	if live, err := a.engine.IsRunning(probe, i); err != nil || live {
		return nil
	}
	q := command{Operation: "remove", ID: i.ID, Key: "remove:" + i.ID}
	out := a.executeWithOptions(probe, q, executionOptions{exitInspector: inspector})
	// An inconclusive inspection returns no effect. A pending removal must
	// have a durable retry or an exclusive emergency reservation before serving.
	if out.Pending && !out.CustodyUnknown {
		a.mu.Lock()
		owned := a.pendingExits[i.ID] != nil
		a.mu.Unlock()
		if !owned {
			if obs, err := a.pendingUnexpectedExit(ctx, i.ID); err != nil || obs == nil {
				return errors.New("unexpected exit removal admission unavailable")
			}
		}
	}
	return nil
}

// Keep the final fence check and its journal effect atomic with respect to
// audit failures, even when a fence could only be recorded in memory.
func (a *Agent) commitReadyProof(ctx context.Context, p *readyProof) (demoted bool, err error) {
	if i := p.instance; i != nil {
		if !p.ready {
			if err := a.recoverUnexpectedExit(ctx, *i); err != nil {
				return false, err
			}
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.active[p.id] || a.custodyUnknown[p.id] || a.egressIntegrityFencedLocked(p.id) {
			return false, nil
		}
		if p.ready && !i.EnvdObservation.IsZero() {
			// Optional metadata verification never determines readiness.
			a.applicableObservation(instanceWire(*i))
		}
	}
	if p.ready {
		return false, nil
	}
	result, err := a.journal.db.ExecContext(ctx, "UPDATE bindings SET phase='unknown' WHERE id=? AND phase='ready'", p.id)
	if err != nil {
		return false, err
	}
	updated, err := result.RowsAffected()
	return updated > 0, err
}

package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
)

var canonicalBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validBootID(id string) bool {
	return id != "00000000-0000-0000-0000-000000000000" && canonicalBootID.MatchString(id)
}

func readHostBootID() (string, error) {
	fd, err := unix.Open("/proc/sys/kernel/random/boot_id", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	file := os.NewFile(uintptr(fd), "boot_id")
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 38))
	return strings.TrimSuffix(string(data), "\n"), err
}

func (a *Agent) loadBootIdentity(ctx context.Context) (stored, current string, err error) {
	read := a.cfg.BootIDReader
	if read == nil {
		read = readHostBootID
	}
	current, err = read()
	if err != nil {
		return "", "", fmt.Errorf("read host boot identity: %w", err)
	}
	if !validBootID(current) {
		return "", "", errors.New("invalid host boot identity")
	}
	var saved sql.NullString
	var verificationPending bool
	err = a.journal.db.QueryRowContext(ctx, `SELECT
		(SELECT value FROM authority WHERE key='bootID'),
		EXISTS(SELECT 1 FROM authority WHERE key='bootFencePending')`).Scan(&saved, &verificationPending)
	if err != nil {
		return "", "", fmt.Errorf("load persisted boot identity: %w", err)
	}
	if saved.String != "" && !validBootID(saved.String) {
		return "", "", errors.New("invalid persisted boot identity")
	}
	a.rebootDetected = saved.String != "" && saved.String != current
	a.bootFencePending = !a.local && (a.rebootDetected || verificationPending)
	return saved.String, current, nil
}

// Commit the fence marker with the new boot ID, so a process restart on the
// new boot cannot bypass verification if the controller was unreachable.
func (a *Agent) persistBootID(ctx context.Context, current string) error {
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES('bootID',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, current); err != nil {
		return err
	}
	if a.bootFencePending {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO authority(key,value) VALUES('bootFencePending','1')`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Used by volume recovery to recover but not renew the attachments of guests
// that the reboot has already killed. Such a lease may have expired offline.
func (a *Agent) bootVolatile(ctx context.Context, id string) (bool, error) {
	i, phase, err := a.journal.instanceContext(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return a.isVolatileAfterBoot(ctx, id, i, phase)
}

func (a *Agent) isVolatileAfterBoot(ctx context.Context, id string, i core.Instance, phase string) (bool, error) {
	if i.ID != id || i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) {
		return false, errors.New("invalid boot recovery execution owner")
	}
	switch phase {
	case "removed", "cancelled", "hibernated", "remote-hibernated":
		return false, nil
	case "suspension-unknown":
		proof, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
		defer cancel()
		r, err := a.suspensionContext(proof, id)
		if err == nil {
			switch r.Stage {
			case "hibernated":
				if s, ok := a.suspensionSnapshot(r, i); ok && a.proveCheckpointArtifact(proof, s) {
					return false, nil
				}
			case "remote-hibernated":
				if backend, ok := a.suspensionBackend(i); ok && a.proveRemoteSuspension(proof, i, r, backend) {
					return false, nil
				}
			}
		}
	}
	return true, ctx.Err()
}

func (a *Agent) recoverBootIDChange(ctx context.Context, current string) error {
	ids, err := a.volatileBindingIDs(ctx)
	if err != nil {
		return err
	}
	// A reboot destroys residents but not the journal's physical charges. Keep
	// a failed binding retryable until its lease, native state and artifacts
	// have all been cleaned; do not retire it just because the VM is gone.
	for _, id := range ids {
		i, phase, err := a.journal.instanceContext(ctx, id)
		if err != nil {
			return err
		}
		volatile, err := a.isVolatileAfterBoot(ctx, id, i, phase)
		if err != nil {
			return err
		}
		if !volatile {
			continue
		}
		reclaim, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
		err = a.reclaimBootBinding(reclaim, i)
		cancel()
		if err != nil {
			return fmt.Errorf("reclaim sandbox %s after reboot: %w", id, err)
		}
	}
	if err := a.validateStartupOwnership(ctx); err != nil {
		return err
	}
	return a.persistBootID(ctx, current)
}

func (a *Agent) reclaimBootBinding(ctx context.Context, i core.Instance) error {
	if err := a.releaseVolatileBootVolumes(ctx, i.ID); err != nil {
		return err
	}
	if err := a.engine.Remove(ctx, i); err != nil {
		return err
	}
	if err := a.purgeSteps(ctx, i.ID); err != nil {
		return err
	}
	if err := a.removeSuspensionArtifacts(ctx, i.ID); err != nil {
		return err
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := terminalBinding(tx, i.ID, "removed"); err != nil {
		return err
	}
	for _, stmt := range []string{
		"DELETE FROM deadlines WHERE id=?",
		"DELETE FROM cancellations WHERE id=?",
		"DELETE FROM authority WHERE key='suspension:'||?",
	} {
		if _, err := tx.ExecContext(ctx, stmt, i.ID); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(refused("execution_failed"))
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE operations SET phase='done',result=? WHERE sid=? AND phase!='done'", raw, i.ID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.mu.Lock()
	a.releaseAdmission(i.ID, "instance")
	a.mu.Unlock()
	return nil
}

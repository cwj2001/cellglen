package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"golang.org/x/sys/unix"
)

const (
	volumeStageDirectory = "staged-volumes"
	volumeStageClaimKey  = "volume-stage-owner:"
)

// A physical directory has one logical owner. The exact volume and fence are
// needed to recover a working image; the directory claim outlives its leases
// so an orphan sweep can still prove absence after the native alias is retired.
type volumeStageClaim struct {
	SandboxID string            `json:"sandboxID"`
	Fences    map[string]uint64 `json:"fences"`
}

func validPhysicalVolumeStageID(id string) bool {
	_, logical := core.ExecutionIDTag(id)
	return !logical && volumes.ValidateSandboxID(id) == nil
}

func decodeVolumeStageClaim(physical, raw string) (claim volumeStageClaim, err error) {
	if !validPhysicalVolumeStageID(physical) || strictPersisted([]byte(raw), &claim) != nil ||
		claim.SandboxID == physical || volumes.ValidateSandboxID(claim.SandboxID) != nil ||
		len(claim.Fences) == 0 || len(claim.Fences) > volumes.MaxVolumesPerSandbox {
		return claim, errors.New("invalid volume stage claim")
	}
	for volume, fence := range claim.Fences {
		if volumes.ValidateVolumeID(volume) != nil || fence == 0 {
			return claim, errors.New("invalid volume stage fence")
		}
	}
	return claim, nil
}

type volumeStageClaims struct {
	byPhysical map[string]volumeStageClaim
	byOwner    map[string][]string
}

func (a *Agent) volumeStageClaims(ctx context.Context) (volumeStageClaims, error) {
	var claims volumeStageClaims
	rows, err := a.journal.reader().QueryContext(ctx, `SELECT key,value FROM authority WHERE key GLOB 'volume-stage-owner:*'`)
	if err != nil {
		return claims, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, raw string
		if err := rows.Scan(&key, &raw); err != nil {
			return claims, err
		}
		physical := strings.TrimPrefix(key, volumeStageClaimKey)
		claim, err := decodeVolumeStageClaim(physical, raw)
		if err != nil {
			return claims, err
		}
		if claims.byPhysical == nil {
			claims.byPhysical = make(map[string]volumeStageClaim)
			claims.byOwner = make(map[string][]string)
		}
		claims.byPhysical[physical] = claim
		claims.byOwner[claim.SandboxID] = append(claims.byOwner[claim.SandboxID], physical)
	}
	return claims, rows.Err()
}

func (c volumeStageClaims) stageID(lease volumes.Attachment) (string, error) {
	var stageID string
	for _, physical := range c.byOwner[lease.SandboxID] {
		if lease.FenceToken != 0 && c.byPhysical[physical].Fences[lease.VolumeID] == lease.FenceToken {
			if stageID != "" {
				return "", errors.New("duplicate volume stage claim for lease")
			}
			stageID = physical
		}
	}
	return stageID, nil
}

func (a *Agent) volumeStageRoot() string {
	return filepath.Join(a.cfg.StateDir, volumeStageDirectory)
}

func (a *Agent) volumeStageDir(id string) string {
	return filepath.Join(a.volumeStageRoot(), id)
}

func (a *Agent) liveVolumeStageID(sid string) string {
	if engine, ok := a.engine.(interface{ LiveVolumeStageID(string) string }); ok {
		return engine.LiveVolumeStageID(sid)
	}
	return sid
}

// A receipt can survive alias retirement, but cannot override current worker
// ownership if this physical ID now resolves to a different logical sandbox.
func (a *Agent) volumeStageOwnedBy(sid, physical string) bool {
	current := a.liveVolumeStageID(sid)
	return current != "" && (physical == sid || physical == current || a.liveVolumeStageID(physical) == physical)
}

func (a *Agent) readVolumeStageClaim(ctx context.Context, physical string) (volumeStageClaim, string, error) {
	var raw string
	err := a.journal.db.QueryRowContext(ctx, `SELECT value FROM authority WHERE key=?`, volumeStageClaimKey+physical).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return volumeStageClaim{}, "", nil
	}
	if err != nil {
		return volumeStageClaim{}, "", err
	}
	claim, err := decodeVolumeStageClaim(physical, raw)
	return claim, raw, err
}

// Claim before even creating the directory or asking the staging driver to
// write. The slot journal still independently records permission to dispatch.
func (a *Agent) claimVolumeStage(ctx context.Context, physical string, set *sandboxVolumes, lease volumes.Attachment) error {
	if !validPhysicalVolumeStageID(physical) || physical == lease.SandboxID || a.liveVolumeStageID(lease.SandboxID) != physical {
		return volumes.ErrPreconditionFailed
	}
	claim, previous, err := a.readVolumeStageClaim(ctx, physical)
	if err != nil {
		return err
	}
	if previous == "" {
		// Do not claim an existing legacy or otherwise unattributed directory.
		if _, err := os.Lstat(a.volumeStageDir(physical)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(volumes.ErrPreconditionFailed, err)
		}
	} else if claim.SandboxID != lease.SandboxID {
		return volumes.ErrPreconditionFailed
	}
	fences := make(map[string]uint64, len(set.bindings)+1)
	for _, b := range set.bindings {
		if b.stageID == physical && b.FenceToken != 0 {
			fences[b.VolumeID] = b.FenceToken
		}
	}
	fences[lease.VolumeID] = lease.FenceToken
	raw, err := json.Marshal(volumeStageClaim{SandboxID: lease.SandboxID, Fences: fences})
	if err != nil {
		return err
	}
	key := volumeStageClaimKey + physical
	var result sql.Result
	if previous == "" {
		result, err = a.journal.db.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, key, string(raw))
	} else {
		result, err = a.journal.db.ExecContext(ctx, `UPDATE authority SET value=? WHERE key=? AND value=?`, string(raw), key, previous)
	}
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return volumes.ErrPreconditionFailed
	}
	return err
}

func (a *Agent) createVolumeStageDir(ctx context.Context, sid, stageID string) (string, error) {
	if err := volumes.ValidateSandboxID(stageID); err != nil {
		return "", err
	}
	if !a.volumeStageOwnedBy(sid, stageID) {
		return "", volumes.ErrPreconditionFailed
	}
	claim, _, err := a.readVolumeStageClaim(ctx, stageID)
	if err != nil {
		return "", err
	}
	if stageID == sid && claim.SandboxID != "" || stageID != sid && claim.SandboxID != sid {
		return "", volumes.ErrPreconditionFailed
	}
	if err := protectedDir(a.volumeStageRoot()); err != nil {
		return "", err
	}
	dir := a.volumeStageDir(stageID)
	return dir, protectedDir(dir)
}

// Stage files are disposed of by the driver or the vetted orphan sweep. Only
// remove an empty directory here; neither a symlink nor a regular file counts.
func (a *Agent) removeEmptyVolumeStageDir(id string, durable bool) error {
	fd, err := unix.Open(a.volumeStageRoot(), unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0077 != 0 {
		return errors.New("staged volume root is not private")
	}
	if err := unix.Fstatat(fd, id, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if stat.Uid != uint32(os.Geteuid()) || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
			return errors.New("invalid staged volume directory")
		}
		if err := unix.Unlinkat(fd, id, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if durable {
		// The directory must not reappear without its claim after power loss.
		return unix.Fsync(fd)
	}
	return nil
}

func (a *Agent) removeClaimedVolumeStageDir(ctx context.Context, owner, physical string) error {
	claim, raw, err := a.readVolumeStageClaim(ctx, physical)
	if err != nil || raw == "" {
		return err
	}
	if claim.SandboxID != owner || !a.volumeStageOwnedBy(owner, physical) {
		return volumes.ErrPreconditionFailed
	}
	if err := a.removeEmptyVolumeStageDir(physical, true); err != nil {
		return err
	}
	_, err = a.journal.db.ExecContext(ctx, `DELETE FROM authority WHERE key=? AND value=?`, volumeStageClaimKey+physical, raw)
	return err
}

func (a *Agent) removeVolumeStageDirs(ctx context.Context, sid string) error {
	claims, err := a.volumeStageClaims(ctx)
	if err != nil {
		return err
	}
	return a.removeOwnedVolumeStageDirs(ctx, sid, claims)
}

func (a *Agent) removeOwnedVolumeStageDirs(ctx context.Context, sid string, claims volumeStageClaims) error {
	if err := volumes.ValidateSandboxID(sid); err != nil {
		return err
	}
	if claims.byPhysical[sid].SandboxID == "" && a.volumeStageOwnedBy(sid, sid) {
		if err := a.removeEmptyVolumeStageDir(sid, false); err != nil {
			return err
		}
	}
	for _, physical := range claims.byOwner[sid] {
		if err := a.removeClaimedVolumeStageDir(ctx, sid, physical); err != nil {
			return err
		}
	}
	return nil
}

// The sweep receives physical paths, but only validated logical ownership
// determines which liveness proof is required before unlinking an orphan.
func (a *Agent) sweepVolumeStages(ctx context.Context, claims volumeStageClaims, leases []volumes.Attachment) error {
	if err := volumes.DiscardOrphanStages(ctx, a.volumeStageRoot(), leases, func(ctx context.Context, physical string) error {
		owner := claims.byPhysical[physical].SandboxID
		if owner == "" {
			owner = physical
		}
		if !a.volumeStageOwnedBy(owner, physical) {
			return fs.SkipDir
		}
		if err := a.proveVolumeSandboxStopped(ctx, owner); err != nil {
			return err
		}
		if physical != owner && a.liveVolumeStageID(owner) != physical {
			return a.proveVolumeSandboxStopped(ctx, physical)
		}
		return nil
	}); err != nil {
		return err
	}
	// Preserve the location of exact retained leases (including suspended
	// ones) even when there is no current image. Future resumes reuse it.
	leased := make(map[string]bool)
	for _, lease := range leases {
		if claims.byPhysical[lease.SandboxID].SandboxID != "" {
			leased[lease.SandboxID] = true
		}
	}
	for physical, claim := range claims.byPhysical {
		if !leased[physical] && !a.hasUnknownCustody(claim.SandboxID) && a.volumeStageOwnedBy(claim.SandboxID, physical) {
			if err := a.removeClaimedVolumeStageDir(ctx, claim.SandboxID, physical); err != nil && !errors.Is(err, unix.ENOTEMPTY) {
				return fmt.Errorf("retire volume stage directory for %s: %w", claim.SandboxID, err)
			}
		}
	}
	return nil
}

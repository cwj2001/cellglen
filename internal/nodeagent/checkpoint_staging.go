package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

const (
	downloadPrefix       = "staging-download:"
	remoteDownloadPrefix = "staging-remote-download:"
	exportPrefix         = "staging-export:"
	templateBasePrefix   = "staging-template-base:"
	rangeScratchPrefix   = "staging-range-scratch:"

	templateBaseDirPrefix = "tpl-base-"
	rangeScratchDirPrefix = "range-scratch-"
)

func (a *Agent) newCheckpointScratch(ctx context.Context, dirPrefix, claimPrefix string, bytes, inodes int64) (string, *worker.DiskCacheClaim, func(), error) {
	parent := filepath.Join(a.cfg.StateDir, "checkpoint-exports")
	if err := protectedDir(parent); err != nil {
		return "", nil, nil, err
	}
	dir, err := os.MkdirTemp(parent, dirPrefix)
	if err != nil {
		return "", nil, nil, err
	}
	name := filepath.Base(dir)
	var claim *worker.DiskCacheClaim
	if a.resources.DiskQuotaEnabled() {
		claim, err = a.resources.ReserveCache(ctx, claimPrefix+name, worker.DiskCacheStaging, a.cfg.Worker.Home, bytes, inodes)
		if err != nil {
			_ = os.Remove(dir)
			return "", nil, nil, err
		}
	}
	cleanup := func() {
		removed := false
		root, err := checkpointstore.OpenStagingRoot(parent)
		if err == nil {
			removed = removeCheckpointScratch(root, name)
			root.Close()
		}
		if removed {
			_ = claim.Release()
		} else {
			_ = claim.MarkUnknown("checkpoint-scratch-cleanup-pending")
		}
	}
	return dir, claim, cleanup, nil
}

func isCheckpointScratchDir(name, prefix string) bool {
	suffix, ok := strings.CutPrefix(name, prefix)
	return ok && suffix != "" && strings.IndexFunc(suffix, func(r rune) bool { return r < '0' || r > '9' }) == -1
}

func isLegacyRangeDownloadDir(name string) bool {
	suffix, ok := strings.CutPrefix(name, "checkpoint-")
	return ok && len(suffix) == 32 && strings.IndexFunc(suffix, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f')
	}) == -1
}

func stagingInventory(root *os.File, name string) (*os.File, []string, error) {
	dir, err := checkpointstore.OpenStagingDir(root, name)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	names, err := dir.Readdirnames(-1)
	if err != nil {
		dir.Close()
		return nil, nil, err
	}
	return dir, names, nil
}

func removeCheckpointScratch(parent *os.File, name string) bool {
	dir, err := checkpointstore.OpenStagingDir(parent, name)
	if err != nil {
		return errors.Is(err, unix.ENOENT)
	}
	defer dir.Close()
	return checkpointstore.RemoveStagingDir(parent, dir) == nil
}

// A materialization subdirectory is scratch even if delivery is pending.
// Never recursively remove the publication directory itself: a retained
// archive is the input to exact delivery replay after an unknown commit.
func cleanExportDir(exports *os.File, name string, retireArchive bool) bool {
	dir, files, err := stagingInventory(exports, name)
	if err != nil || dir == nil {
		return err == nil
	}
	defer dir.Close()
	settled := true
	for _, file := range files {
		switch {
		case strings.HasPrefix(file, ".fc-export-"), isLegacyRangeDownloadDir(file):
			if !removeCheckpointScratch(dir, file) {
				settled = false
			}
		case file == "archive.fc.partial" || file == "archive.fc" && retireArchive:
			var st unix.Stat_t
			fd := int(dir.Fd())
			if unix.Fstatat(fd, file, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
				int(st.Uid) != os.Geteuid() || st.Nlink != 1 || unix.Unlinkat(fd, file, 0) != nil {
				return false
			}
		}
	}
	return settled && unix.Unlinkat(int(exports.Fd()), name, unix.AT_REMOVEDIR) == nil &&
		checkpointstore.StagingEntryAbsent(exports, name) && exports.Sync() == nil
}

type stagedPublication struct {
	id     string
	done   bool
	hasRow bool
}

// Publication IDs and directory names are different hashes. Preserve a
// surviving archive if its row exists but cannot be validated.
func (a *Agent) stagedPublications(ctx context.Context, names []string) (map[string]stagedPublication, map[string]bool, error) {
	byDir := make(map[string]stagedPublication)
	for _, name := range names {
		if validCheckpointDigest(name) {
			byDir[name] = stagedPublication{}
		}
	}
	if len(byDir) == 0 {
		return byDir, nil, nil
	}
	knownIDs := make(map[string]bool)
	rows, err := a.journal.db.QueryContext(ctx, "SELECT key,digest,phase,payload FROM checkpoint_publications")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, savedDigest, phase string
		var raw []byte
		if err := rows.Scan(&key, &savedDigest, &phase, &raw); err != nil {
			return nil, nil, err
		}
		name := digestPayload([]byte(key))
		_, present := byDir[name]
		if present {
			byDir[name] = stagedPublication{hasRow: true}
		}
		var record checkpointPublication
		if json.Unmarshal(raw, &record) != nil || record.Owner.Generation == 0 || record.Owner != a.owner(record.Owner.Generation) ||
			record.ArchivePath != filepath.Join(a.cfg.StateDir, "checkpoint-exports", name, "archive.fc") ||
			record.ID != "c"+digestPayload([]byte(a.cfg.ID+"\x00"+a.Incarnation()+"\x00"+key)) ||
			savedDigest != digest(command{Operation: "checkpointPublish", ID: record.SnapshotID, Key: key}) {
			continue
		}
		knownIDs[record.ID] = true
		if present {
			done := phase == "done" && checkpointstore.ValidReceiptVersion(record.Receipt.Version) &&
				record.Receipt.ID == record.ID && validCheckpointDigest(record.Receipt.ManifestSHA256)
			byDir[name] = stagedPublication{id: record.ID, done: done, hasRow: true}
		}
	}
	return byDir, knownIDs, rows.Err()
}

// Called under agent.lock before serving, when no publisher or download reader
// can still be active. Legacy template reservations used the base ID instead of
// the directory name, so only those claims need namespace-wide reconciliation.
func (a *Agent) sweepCheckpointStaging(ctx context.Context) error {
	root, err := checkpointstore.OpenStagingRoot(a.cfg.StateDir)
	if err != nil {
		return err
	}
	defer root.Close()
	keys, err := a.resources.ListCacheKeys(a.cfg.Worker.Home, downloadPrefix, remoteDownloadPrefix, exportPrefix, templateBasePrefix, rangeScratchPrefix)
	if err != nil {
		return err
	}
	downloads, names, err := stagingInventory(root, "checkpoint-downloads")
	if err != nil {
		return err
	}
	if downloads != nil {
		defer downloads.Close()
	}
	for _, name := range names {
		id, ok := strings.CutPrefix(name, "dl-")
		if ok && identifier.MatchString(strings.TrimPrefix(id, "remote-")) {
			removeCheckpointScratch(downloads, name)
		}
	}
	exports, names, err := stagingInventory(root, "checkpoint-exports")
	if err != nil {
		return err
	}
	if exports != nil {
		defer exports.Close()
	}
	publications, knownIDs, err := a.stagedPublications(ctx, names)
	if err != nil {
		return err
	}
	basesAbsent := true
	retained := make(map[string]bool)
	unmappedRetained := false
	for _, name := range names {
		switch {
		case isCheckpointScratchDir(name, templateBaseDirPrefix):
			if !removeCheckpointScratch(exports, name) {
				basesAbsent = false
			}
		case isCheckpointScratchDir(name, rangeScratchDirPrefix):
			removeCheckpointScratch(exports, name)
		default:
			if pub, ok := publications[name]; ok && !cleanExportDir(exports, name, pub.done || !pub.hasRow) {
				if pub.id != "" {
					retained[pub.id] = true
				} else {
					// An unidentified directory can still own quota, but
					// cannot own the claim of a different, mapped export.
					unmappedRetained = true
				}
			}
		}
	}
	for _, key := range keys {
		var absent bool
		switch {
		case strings.HasPrefix(key, downloadPrefix):
			absent = downloads == nil || checkpointstore.StagingEntryAbsent(downloads, "dl-"+strings.TrimPrefix(key, downloadPrefix))
		case strings.HasPrefix(key, remoteDownloadPrefix):
			absent = downloads == nil || checkpointstore.StagingEntryAbsent(downloads, "dl-remote-"+strings.TrimPrefix(key, remoteDownloadPrefix))
		case strings.HasPrefix(key, templateBasePrefix):
			name := strings.TrimPrefix(key, templateBasePrefix)
			if isCheckpointScratchDir(name, templateBaseDirPrefix) {
				absent = exports == nil || checkpointstore.StagingEntryAbsent(exports, name)
			} else {
				absent = basesAbsent
			}
		case strings.HasPrefix(key, rangeScratchPrefix):
			name := strings.TrimPrefix(key, rangeScratchPrefix)
			absent = isCheckpointScratchDir(name, rangeScratchDirPrefix) && (exports == nil || checkpointstore.StagingEntryAbsent(exports, name))
		case strings.HasPrefix(key, exportPrefix):
			id := strings.TrimPrefix(key, exportPrefix)
			absent = !retained[id] && (knownIDs[id] || !unmappedRetained)
		}
		if absent {
			err = a.resources.ConfirmCacheAbsent(key, a.cfg.Worker.Home)
		} else {
			err = a.resources.MarkCacheUnknown(key, a.cfg.Worker.Home, "checkpoint-staging-retained")
		}
		if err != nil {
			return err
		}
	}
	if sweeper, ok := a.engine.(interface {
		SweepOrphanedCheckpointImports(context.Context, func(string) (bool, error)) error
	}); ok {
		return sweeper.SweepOrphanedCheckpointImports(ctx, func(id string) (bool, error) {
			return a.checkpointImportActive(ctx, id)
		})
	}
	return nil
}

func (a *Agent) checkpointImportActive(ctx context.Context, id string) (bool, error) {
	var active bool
	err := a.journal.db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM bindings WHERE id=? AND phase NOT IN ('removed','cancelled')) OR
		EXISTS(SELECT 1 FROM checkpoint_imports WHERE id=? AND phase!='cancelled') OR
		EXISTS(SELECT 1 FROM authority a WHERE a.key GLOB 'suspension:*'
			AND (json_extract(CAST(a.value AS TEXT),'$.snapshotID')=? OR `+suspensionBackingMatch+`))`,
		id, id, id, id).Scan(&active)
	return active, err
}

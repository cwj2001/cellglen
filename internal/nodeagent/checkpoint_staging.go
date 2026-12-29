package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"golang.org/x/sys/unix"
)

const (
	downloadPrefix       = "staging-download:"
	remoteDownloadPrefix = "staging-remote-download:"
	exportPrefix         = "staging-export:"
	templateBasePrefix   = "staging-template-base:"
)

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
	for _, file := range files {
		switch {
		case strings.HasPrefix(file, ".fc-export-"):
			if !removeCheckpointScratch(dir, file) {
				return false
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
	return unix.Unlinkat(int(exports.Fd()), name, unix.AT_REMOVEDIR) == nil &&
		checkpointstore.StagingEntryAbsent(exports, name) && exports.Sync() == nil
}

type stagedPublication struct {
	id   string
	done bool
}

// Publication IDs and directory names are different hashes. Only an exact
// journal projection can authorize deletion of a surviving archive.
func (a *Agent) stagedPublications(ctx context.Context, names []string) (map[string]stagedPublication, error) {
	byDir := make(map[string]stagedPublication)
	for _, name := range names {
		if validCheckpointDigest(name) {
			byDir[name] = stagedPublication{}
		}
	}
	if len(byDir) == 0 {
		return byDir, nil
	}
	rows, err := a.journal.db.QueryContext(ctx, "SELECT key,digest,phase,payload FROM checkpoint_publications")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, savedDigest, phase string
		var raw []byte
		if err := rows.Scan(&key, &savedDigest, &phase, &raw); err != nil {
			return nil, err
		}
		name := digestPayload([]byte(key))
		if _, ok := byDir[name]; !ok {
			continue
		}
		var record checkpointPublication
		if json.Unmarshal(raw, &record) != nil || record.Owner.Generation == 0 || record.Owner != a.owner(record.Owner.Generation) ||
			record.ArchivePath != filepath.Join(a.cfg.StateDir, "checkpoint-exports", name, "archive.fc") ||
			record.ID != "c"+digestPayload([]byte(a.cfg.ID+"\x00"+a.Incarnation()+"\x00"+key)) ||
			savedDigest != digest(command{Operation: "checkpointPublish", ID: record.SnapshotID, Key: key}) {
			continue
		}
		done := phase == "done" && checkpointstore.ValidReceiptVersion(record.Receipt.Version) &&
			record.Receipt.ID == record.ID && validCheckpointDigest(record.Receipt.ManifestSHA256)
		byDir[name] = stagedPublication{record.ID, done}
	}
	return byDir, rows.Err()
}

// Called under agent.lock before serving, when no publisher or download reader
// can still be active. A pre-mkdir crash leaves just a reservation; template
// base directories have random names, so reconcile their namespace as a unit.
func (a *Agent) sweepCheckpointStaging(ctx context.Context) error {
	root, err := checkpointstore.OpenStagingRoot(a.cfg.StateDir)
	if err != nil {
		return err
	}
	defer root.Close()
	keys, err := a.resources.ListCacheKeys(a.cfg.Worker.Home, downloadPrefix, remoteDownloadPrefix, exportPrefix, templateBasePrefix)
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
	publications, err := a.stagedPublications(ctx, names)
	if err != nil {
		return err
	}
	basesAbsent := true
	retained := make(map[string]bool)
	for _, name := range names {
		if strings.HasPrefix(name, "tpl-base-") {
			if !removeCheckpointScratch(exports, name) {
				basesAbsent = false
			}
		} else if pub, ok := publications[name]; ok && !cleanExportDir(exports, name, pub.done) {
			// Without a valid journal mapping no unassigned export claim
			// can safely be released on the strength of its ID alone.
			retained[pub.id] = true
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
			absent = basesAbsent
		case strings.HasPrefix(key, exportPrefix):
			absent = !retained[""] && !retained[strings.TrimPrefix(key, exportPrefix)]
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

package nodeagent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestCheckpointExportSweepSeparatesKnownClaimsFromUnmappedDirectories(t *testing.T) {
	ctx := t.Context()
	a, _, resources, _ := openDiskCheckpointTestAgent(t, t.TempDir(), 64<<10)
	exports := filepath.Join(a.cfg.StateDir, "checkpoint-exports")
	plant := func(path string) {
		t.Helper()
		mustOK(t, os.MkdirAll(filepath.Dir(path), 0700))
		mustOK(t, os.WriteFile(path, []byte("preserved"), 0600))
	}
	reserve := func(id string) {
		t.Helper()
		claim, err := resources.ReserveCache(ctx, exportPrefix+id, worker.DiskCacheStaging, a.cfg.Worker.Home, 4096, 3)
		mustOK(t, err)
		mustOK(t, claim.MarkUnknown("crash"))
	}
	publication := func(suffix, phase string, valid bool) checkpointPublication {
		t.Helper()
		key := "publish:" + suffix
		q := command{Operation: "checkpointPublish", Key: key, ID: "snapshot-" + suffix}
		record := checkpointPublication{
			ID:         "c" + digestPayload([]byte(a.cfg.ID+"\x00"+a.Incarnation()+"\x00"+key)),
			SnapshotID: q.ID, Owner: a.owner(1), ArchivePath: filepath.Join(exports, digestPayload([]byte(key)), "archive.fc"),
		}
		record.Captured.Spec = checkpointstore.ForkSpec{
			SourceID: "sb-source", Origin: record.Owner, AccessToken: strings.Repeat("b", 32),
			StorageMode: "none", TemplateID: a.cfg.TemplateID,
			Runtime: checkpointstore.RuntimeIdentity{
				Architecture: "x86_64", Format: "firecracker.checkpoint/2",
				EngineSHA256: strings.Repeat("1", 64), FirmwareSHA256: strings.Repeat("2", 64), EnvdSHA256: strings.Repeat("3", 64),
				CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, RAMBytes: 512 << 20,
			},
		}
		if phase == "done" {
			record.Receipt = checkpointstore.Receipt{Version: 1, ID: record.ID, ManifestSHA256: strings.Repeat("a", 64)}
		}
		if !valid {
			record.Owner.Generation = 0
		}
		payload, err := json.Marshal(record)
		mustOK(t, err)
		_, err = a.journal.db.Exec("INSERT INTO checkpoint_publications VALUES(?,?,?,?)", key, digest(q), phase, payload)
		mustOK(t, err)
		reserve(record.ID)
		return record
	}
	assertAbsent := func(paths ...string) {
		t.Helper()
		for _, path := range paths {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("staging %s was not retired: %v", path, err)
			}
		}
	}
	assertPreserved := func(paths ...string) {
		t.Helper()
		for _, path := range paths {
			if data, err := os.ReadFile(path); err != nil || string(data) != "preserved" {
				t.Errorf("lost staged work at %s: %v", path, err)
			}
		}
	}
	assertClaims := func(ids ...string) {
		t.Helper()
		keys, err := resources.ListCacheKeys(a.cfg.Worker.Home, exportPrefix)
		mustOK(t, err)
		want := make([]string, 0, len(ids))
		for _, id := range ids {
			want = append(want, exportPrefix+id)
		}
		slices.Sort(keys)
		slices.Sort(want)
		if !slices.Equal(keys, want) {
			t.Errorf("staging claims = %q, want %q", keys, want)
		}
		if st := resources.Status(); st.CommittedCacheBytes != int64(len(ids))*4096 || st.CommittedCacheInodes != int64(len(ids))*3 {
			t.Errorf("wrong staging quota for %d claims: %d bytes, %d inodes", len(ids), st.CommittedCacheBytes, st.CommittedCacheInodes)
		}
	}

	done := publication("complete", "done", true)
	plant(done.ArchivePath)
	publication("missing-dir", "export", true)
	pending := publication("pending", "delivery", true)
	plant(pending.ArchivePath)
	plant(pending.ArchivePath + ".partial")
	invalid := publication("invalid", "delivery", false)
	plant(invalid.ArchivePath)
	cleanOrphan := filepath.Join(exports, digestPayload([]byte("clean-orphan")))
	plant(filepath.Join(cleanOrphan, "archive.fc"))
	plant(filepath.Join(cleanOrphan, ".fc-export-123", "scratch"))
	blockedOrphan := filepath.Join(exports, digestPayload([]byte("blocked-orphan")))
	plant(filepath.Join(blockedOrphan, "archive.fc"))
	unknownWork := filepath.Join(blockedOrphan, "unexpected-work")
	plant(unknownWork)
	reserve("unmapped-orphan")

	mustOK(t, a.sweepCheckpointStaging(ctx))
	assertAbsent(filepath.Dir(done.ArchivePath), pending.ArchivePath+".partial", cleanOrphan, filepath.Join(blockedOrphan, "archive.fc"))
	assertPreserved(pending.ArchivePath, invalid.ArchivePath, unknownWork)
	assertClaims(pending.ID, invalid.ID, "unmapped-orphan")

	mustOK(t, os.Remove(unknownWork))
	_, err := a.journal.db.Exec("DELETE FROM checkpoint_publications WHERE key='publish:invalid'")
	mustOK(t, err)
	mustOK(t, a.sweepCheckpointStaging(ctx))
	assertAbsent(blockedOrphan, filepath.Dir(invalid.ArchivePath))
	assertPreserved(pending.ArchivePath)
	assertClaims(pending.ID)
}

package nodeagent

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func remoteAuthorityFixture() suspensionRecord {
	return suspensionRecord{
		Format: 1, Key: "hibernate:original:cycle", Digest: strings.Repeat("a", 64),
		Stage: "remote-publish-intent", Origin: "ready", FreezeKey: "hibernate:original:cycle", SnapshotID: "original-snapshot",
		Remote: &remoteSuspensionSource{Version: 1, PublicationKey: "publish:" + strings.Repeat("b", 64)},
	}
}

func remoteAuthorityReceipt() checkpointstore.Receipt {
	return checkpointstore.Receipt{Version: 1, ID: "immutable-original-archive", ManifestSHA256: strings.Repeat("c", 64)}
}

func remoteAuthorityImport(t *testing.T, r suspensionRecord) *remoteSuspensionImport {
	t.Helper()
	graph := worker.CheckpointGraph{
		HeadID: "native-head", CapturedAt: time.Date(2026, 10, 29, 1, 2, 3, 0, time.UTC),
		Members: []worker.CheckpointMember{
			{ID: "native-head", Name: "capture", Scope: "full", Digest: "sha256:" + strings.Repeat("d", 64), ParentID: "native-parent"},
			{ID: "native-parent", Name: "ancestor", Scope: "disk", Digest: "sha256:" + strings.Repeat("e", 64)},
		},
	}
	fence, err := worker.NewCheckpointImportFence(r.SnapshotID, "00000000-0000-4000-8000-000000000001", "/original/native", strings.Repeat("f", 64), graph)
	mustOK(t, err)
	return &remoteSuspensionImport{OperationKey: "resume:original:original-import", Phase: "effect", Graph: graph, Fence: fence}
}

func backingAuthorityFixture(t *testing.T) suspensionRecord {
	t.Helper()
	r := remoteAuthorityFixture()
	imported := remoteAuthorityImport(t, r)
	r.Remote = nil
	r.SnapshotID = ""
	r.Key = "resume:original:later-resume"
	r.Stage = "running"
	r.Origin = "hibernated"
	r.Backings = []suspensionBacking{
		{
			Version: 1, SnapshotID: "original-snapshot", Kind: "imported",
			OperationKey: imported.OperationKey, FreezeKey: "remoteHibernate:original:first-freeze",
			Graph: &imported.Graph, Fence: &imported.Fence,
		},
		{
			Version: 1, SnapshotID: "later-local-snapshot", Kind: "captured",
			OperationKey: "resume:original:local-resume", FreezeKey: "hibernate:original:local-freeze",
			Captured: &worker.CheckpointMember{
				ID: "snap_0123456789abcdef0123456789abcdef", Digest: "sha256:" + strings.Repeat("1", 64), Name: "capture", Scope: "full",
			},
		},
	}
	return r
}

func TestSuspensionAuthorityPreservesLocalAndRemoteIdentity(t *testing.T) {
	local := suspensionRecord{Key: "resume:original:cycle", Digest: strings.Repeat("a", 64), Stage: "running", Origin: "hibernated", FreezeKey: "hibernate:original:cycle"}
	remote := remoteAuthorityFixture()
	imported := remoteAuthorityFixture()
	imported.Remote.Receipt = remoteAuthorityReceipt()
	imported.Remote.Import = remoteAuthorityImport(t, imported)
	imported.Stage = "remote-import-effect"
	verified := remoteAuthorityFixture()
	verified.Remote.Receipt = remoteAuthorityReceipt()
	verified.Remote.Import = remoteAuthorityImport(t, verified)
	verified.Remote.Import.Phase = "verified"
	verified.Remote.LocalRetired = true
	verified.Stage = "remote-imported"
	verified.Key = "resume:original:later-operation"
	for _, original := range []suspensionRecord{local, remote, imported, verified} {
		raw := fixtureJSON(t, original)
		before := bytes.Clone(raw)
		got, err := decodeSuspensionAuthority(raw)
		mustOK(t, err)
		if !reflect.DeepEqual(got, original) || !bytes.Equal(raw, before) {
			t.Fatal("decoding changed accepted identity or original bytes")
		}
	}
}

func TestRemoteSuspensionAuthorityReceiptBoundaries(t *testing.T) {
	for _, stage := range []string{"accepted", "pause-intent", "resident-paused", "paused", "capture-intent", "captured", "remove-intent", "hibernated", "remote-publish-intent"} {
		r := remoteAuthorityFixture()
		r.Stage = stage
		_, err := decodeSuspensionAuthority(fixtureJSON(t, r))
		mustOK(t, err)
	}
	for _, stage := range []string{"remote-published", "remote-hibernated", "remote-materialize-intent", "remote-cleanup", "restore-intent", "restored", "running"} {
		t.Run(stage, func(t *testing.T) {
			r := remoteAuthorityFixture()
			r.Stage = stage
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
				t.Fatal("committed source accepted without a receipt")
			}
			r.Remote.Receipt = remoteAuthorityReceipt()
			for _, version := range []int{1, 2} {
				r.Remote.Receipt.Version = version
				got, err := decodeSuspensionAuthority(fixtureJSON(t, r))
				mustOK(t, err)
				if got.Remote.Receipt != r.Remote.Receipt || got.Remote.LocalRetired {
					t.Fatal("committed receipt changed or invented completed local cleanup")
				}
			}
		})
	}
	for _, receipt := range []checkpointstore.Receipt{
		{Version: 1}, {ID: "partial"}, {ManifestSHA256: strings.Repeat("a", 64)},
		{Version: 3, ID: "archive", ManifestSHA256: strings.Repeat("a", 64)},
		{Version: 1, ID: "../foreign", ManifestSHA256: strings.Repeat("a", 64)},
		{Version: 1, ID: "archive", ManifestSHA256: strings.Repeat("A", 64)},
	} {
		r := remoteAuthorityFixture()
		r.Remote.Receipt = receipt
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
			t.Fatal("partial or malformed receipt was treated as precommit")
		}
	}
	r := remoteAuthorityFixture()
	r.Remote.LocalRetired = true
	if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
		t.Fatal("local source retirement accepted without committed remote custody")
	}
	r.Remote.LocalRetired = false
	r.Origin = "remote-hibernated"
	if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
		t.Fatal("remote origin accepted without committed source")
	}
}

func TestRemoteSuspensionAuthorityRejectsMalformedAndForeignBindings(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*suspensionRecord)
	}{
		{"future-format", func(r *suspensionRecord) { r.Format = 2 }},
		{"legacy-remote", func(r *suspensionRecord) { r.Format = 0 }},
		{"missing-source", func(r *suspensionRecord) { r.Remote = nil }},
		{"future-source", func(r *suspensionRecord) { r.Remote.Version = 2 }},
		{"missing-snapshot", func(r *suspensionRecord) { r.SnapshotID = "" }},
		{"foreign-snapshot", func(r *suspensionRecord) { r.SnapshotID = "other-snapshot" }},
		{"missing-key", func(r *suspensionRecord) { r.Key = "" }},
		{"missing-freeze", func(r *suspensionRecord) { r.FreezeKey = "" }},
		{"invalid-digest", func(r *suspensionRecord) { r.Digest = "not-a-digest" }},
		{"unknown-stage", func(r *suspensionRecord) { r.Stage = "invented" }},
		{"foreign-publication-scope", func(r *suspensionRecord) { r.Remote.PublicationKey = "hibernate:foreign" }},
		{"missing-publication-id", func(r *suspensionRecord) { r.Remote.PublicationKey = "publish:" }},
		{"oversized-publication-id", func(r *suspensionRecord) { r.Remote.PublicationKey = "publish:" + strings.Repeat("a", 65) }},
		{"invalid-publication-id", func(r *suspensionRecord) { r.Remote.PublicationKey = "publish:../foreign" }},
		{"foreign-import-scope", func(r *suspensionRecord) { r.Remote.Import.OperationKey = "hibernate:original:old-cycle" }},
		{"missing-import-key", func(r *suspensionRecord) { r.Remote.Import.OperationKey = "" }},
		{"unscoped-import-key", func(r *suspensionRecord) { r.Remote.Import.OperationKey = "resume:original" }},
		{"invalid-import-subject", func(r *suspensionRecord) { r.Remote.Import.OperationKey = "resume:../foreign:old-cycle" }},
		{"unaccepted-import-phase", func(r *suspensionRecord) { r.Remote.Import.Phase = "accepted" }},
		{"phase-stage-mismatch", func(r *suspensionRecord) { r.Remote.Import.Phase = "verified" }},
		{"missing-import", func(r *suspensionRecord) { r.Remote.Import = nil }},
		{"empty-graph", func(r *suspensionRecord) { r.Remote.Import.Graph = worker.CheckpointGraph{} }},
		{"missing-capture-time", func(r *suspensionRecord) { r.Remote.Import.Graph.CapturedAt = time.Time{} }},
		{"foreign-fence-artifact", func(r *suspensionRecord) { r.Remote.Import.Fence.ArtifactID = "other-snapshot" }},
		{"future-fence", func(r *suspensionRecord) { r.Remote.Import.Fence.Version = 2 }},
		{"bad-archive-hash", func(r *suspensionRecord) { r.Remote.Import.Fence.ArchiveSHA256 = "not-a-hash" }},
		{"stale-graph-hash", func(r *suspensionRecord) { r.Remote.Import.Fence.GraphSHA256 = strings.Repeat("0", 64) }},
		{"relative-home", func(r *suspensionRecord) { r.Remote.Import.Fence.NativeHome = "foreign/native" }},
		{"bad-pool", func(r *suspensionRecord) { r.Remote.Import.Fence.PoolUUID = "foreign" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := remoteAuthorityFixture()
			r.Stage = "remote-import-effect"
			r.Remote.Receipt = remoteAuthorityReceipt()
			r.Remote.Import = remoteAuthorityImport(t, r)
			test.mutate(&r)
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
				t.Fatal("malformed or foreign source/import authority accepted")
			}
		})
	}
}

func TestRemoteSuspensionAuthorityRejectsMalformedGraphEvenWithMatchingFence(t *testing.T) {
	for _, mutate := range []func(*worker.CheckpointGraph){
		func(g *worker.CheckpointGraph) { g.Members[0].Name = "foreign-head" },
		func(g *worker.CheckpointGraph) { g.Members[0].Scope = "disk" },
		func(g *worker.CheckpointGraph) { g.Members[1].Scope = "unknown" },
		func(g *worker.CheckpointGraph) { g.Members[1].Digest = "sha256:invalid" },
		func(g *worker.CheckpointGraph) { g.Members[1].Name = "../foreign" },
		func(g *worker.CheckpointGraph) { g.Members[1].ID = "" },
		func(g *worker.CheckpointGraph) { g.Members[1].Name = "capture" },
		func(g *worker.CheckpointGraph) { g.Members[1].ID = g.HeadID },
		func(g *worker.CheckpointGraph) { g.Members[0].ParentID = "absent-parent" },
		func(g *worker.CheckpointGraph) { g.Members[0].ParentID = "" },
		func(g *worker.CheckpointGraph) { g.Members[1].ParentID = g.HeadID },
	} {
		r := remoteAuthorityFixture()
		r.Stage = "remote-import-effect"
		r.Remote.Receipt = remoteAuthorityReceipt()
		r.Remote.Import = remoteAuthorityImport(t, r)
		imported := r.Remote.Import
		mutate(&imported.Graph)
		fence, err := worker.NewCheckpointImportFence(r.SnapshotID, imported.Fence.PoolUUID, imported.Fence.NativeHome, imported.Fence.ArchiveSHA256, imported.Graph)
		mustOK(t, err)
		imported.Fence = fence
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
			t.Fatal("recomputed fence authenticated an invalid native graph")
		}
	}
}

func TestSuspensionAuthorityStrictKnownFieldsAndTrailingData(t *testing.T) {
	r := remoteAuthorityFixture()
	for _, raw := range [][]byte{
		[]byte(`null`), []byte(`[]`), []byte(`{}`),
		append(fixtureJSON(t, r), []byte(` {}`)...),
		append(fixtureJSON(t, r), []byte(` true`)...),
		bytes.Replace(fixtureJSON(t, r), []byte(`"format":1`), []byte(`"format":null`), 1),
		bytes.Replace(fixtureJSON(t, r), []byte(`"format":1`), []byte(`"format":1,"future":true`), 1),
		bytes.Replace(fixtureJSON(t, r), []byte(`"version":1`), []byte(`"version":1,"future":true`), 1),
	} {
		if _, err := decodeSuspensionAuthority(raw); err == nil {
			t.Fatal("unknown, malformed or trailing authority accepted")
		}
	}
	r.Remote.Receipt = remoteAuthorityReceipt()
	r.Remote.Import = remoteAuthorityImport(t, r)
	r.Stage = "remote-import-effect"
	var fields map[string]any
	mustOK(t, json.Unmarshal(fixtureJSON(t, r), &fields))
	remote := fields["remote"].(map[string]any)
	for _, target := range []map[string]any{remote["receipt"].(map[string]any), remote["import"].(map[string]any), remote["import"].(map[string]any)["graph"].(map[string]any), remote["import"].(map[string]any)["fence"].(map[string]any)} {
		target["future"] = true
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, fields)); err == nil {
			t.Fatal("nested unknown authority field accepted")
		}
		delete(target, "future")
	}
}

func TestSuspensionAuthorityPreservesBackingIdentityAcrossLocalAndRemoteStates(t *testing.T) {
	for _, test := range []struct {
		name     string
		stage    string
		origin   string
		key      string
		snapshot string
		remote   bool
	}{
		{"running", "running", "hibernated", "resume:original:later-resume", "", false},
		{"resident-running", "running", "paused", "resume:original:resident-resume", "", false},
		{"remote-transferred-restored", "restored", "remote-hibernated", "resume:original:remote-resume", "", false},
		{"remote-transferred-running", "running", "remote-hibernated", "resume:original:remote-resume", "", false},
		{"local-transferred-restored", "restored", "hibernated", "resume:original:local-resume", "", false},
		{"resident-restored", "restored", "paused", "resume:original:resident-resume", "", false},
		{"accepted-pause", "accepted", "ready", "pause:original:next-pause", "", false},
		{"pause-intent", "pause-intent", "ready", "pause:original:next-pause", "", false},
		{"resident-paused", "resident-paused", "ready", "pause:original:next-pause", "", false},
		{"paused", "paused", "ready", "pause:original:next-pause", "", false},
		{"resident-resume", "resume-intent", "paused", "resume:original:resident-resume", "", false},
		{"local-capture-intent", "capture-intent", "paused", "hibernate:original:next-local", "current-local", false},
		{"local-captured", "captured", "paused", "hibernate:original:next-local", "current-local", false},
		{"local-remove", "remove-intent", "paused", "hibernate:original:next-local", "current-local", false},
		{"local-hibernated", "hibernated", "paused", "hibernate:original:next-local", "current-local", false},
		{"local-restore", "restore-intent", "hibernated", "resume:original:next-restore", "current-local", false},
		{"local-restored", "restored", "hibernated", "resume:original:next-restore", "current-local", false},
		{"remote-precommit", "remote-publish-intent", "ready", "remoteHibernate:original:next-remote", "current-remote", true},
		{"remote-committed", "remote-published", "ready", "remoteHibernate:original:next-remote", "current-remote", true},
		{"remote-hibernated", "remote-hibernated", "ready", "remoteHibernate:original:next-remote", "current-remote", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := backingAuthorityFixture(t)
			r.Stage, r.Origin, r.Key, r.SnapshotID = test.stage, test.origin, test.key, test.snapshot
			if test.remote {
				r.Remote = remoteAuthorityFixture().Remote
				if test.stage != "remote-publish-intent" {
					r.Remote.Receipt = remoteAuthorityReceipt()
				}
			}
			raw := fixtureJSON(t, r)
			before := bytes.Clone(raw)
			got, err := decodeSuspensionAuthority(raw)
			mustOK(t, err)
			if !reflect.DeepEqual(got, r) || !bytes.Equal(raw, before) {
				t.Fatal("decoding changed backing order, original lineage, artifact identity or bytes")
			}
		})
	}
	// Each kind is independently sufficient authority; neither requires a
	// remote source or a second backing to keep its native dependency.
	for _, index := range []int{0, 1} {
		r := backingAuthorityFixture(t)
		r.Backings = r.Backings[index : index+1]
		got, err := decodeSuspensionAuthority(fixtureJSON(t, r))
		mustOK(t, err)
		if !reflect.DeepEqual(got, r) {
			t.Fatal("single backing authority changed")
		}
	}
}

func TestSuspensionBackingAuthorityRejectsMalformedOrForeignCustody(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*suspensionRecord)
	}{
		{"legacy-backings", func(r *suspensionRecord) { r.Format = 0 }},
		{"future-format", func(r *suspensionRecord) { r.Format = 2 }},
		{"missing-authority", func(r *suspensionRecord) { r.Backings = nil }},
		{"empty-authority", func(r *suspensionRecord) { r.Backings = []suspensionBacking{} }},
		{"future-backing", func(r *suspensionRecord) { r.Backings[0].Version = 2 }},
		{"missing-backing-version", func(r *suspensionRecord) { r.Backings[0].Version = 0 }},
		{"missing-snapshot", func(r *suspensionRecord) { r.Backings[0].SnapshotID = "" }},
		{"invalid-snapshot", func(r *suspensionRecord) { r.Backings[0].SnapshotID = "../foreign" }},
		{"invalid-current-snapshot", func(r *suspensionRecord) { r.SnapshotID = "../foreign" }},
		{"duplicate-snapshot", func(r *suspensionRecord) { r.Backings[1].SnapshotID = r.Backings[0].SnapshotID }},
		{"active-capture-alias", func(r *suspensionRecord) { r.SnapshotID = r.Backings[0].SnapshotID }},
		{"active-captured-alias", func(r *suspensionRecord) { r.SnapshotID = r.Backings[1].SnapshotID }},
		{"missing-kind", func(r *suspensionRecord) { r.Backings[0].Kind = "" }},
		{"unsupported-kind", func(r *suspensionRecord) { r.Backings[0].Kind = "shared" }},
		{"missing-resume", func(r *suspensionRecord) { r.Backings[0].OperationKey = "" }},
		{"unscoped-resume", func(r *suspensionRecord) { r.Backings[0].OperationKey = "resume:original" }},
		{"invalid-resume-subject", func(r *suspensionRecord) { r.Backings[0].OperationKey = "resume:../foreign:old" }},
		{"foreign-resume", func(r *suspensionRecord) { r.Backings[0].OperationKey = "resume:foreign:old" }},
		{"capture-not-resume", func(r *suspensionRecord) { r.Backings[1].OperationKey = "hibernate:original:old" }},
		{"missing-resume-id", func(r *suspensionRecord) { r.Backings[0].OperationKey = "resume:original:" }},
		{"oversized-resume-id", func(r *suspensionRecord) { r.Backings[0].OperationKey = "resume:original:" + strings.Repeat("a", 65) }},
		{"missing-freeze", func(r *suspensionRecord) { r.Backings[0].FreezeKey = "" }},
		{"foreign-freeze", func(r *suspensionRecord) { r.Backings[0].FreezeKey = "hibernate:foreign:old" }},
		{"resume-not-freeze", func(r *suspensionRecord) { r.Backings[0].FreezeKey = "resume:original:old" }},
		{"invalid-freeze-id", func(r *suspensionRecord) { r.Backings[1].FreezeKey = "pause:original:../foreign" }},
		{"foreign-current-key", func(r *suspensionRecord) { r.Key = "resume:foreign:current" }},
		{"unscoped-current-key", func(r *suspensionRecord) { r.Key = "unscoped" }},
		{"unsupported-current-operation", func(r *suspensionRecord) { r.Key = "delete:original:current" }},
		{"foreign-current-freeze", func(r *suspensionRecord) { r.FreezeKey = "hibernate:foreign:current" }},
		{"missing-import-graph", func(r *suspensionRecord) { r.Backings[0].Graph = nil }},
		{"missing-import-fence", func(r *suspensionRecord) { r.Backings[0].Fence = nil }},
		{"captured-with-graph", func(r *suspensionRecord) { r.Backings[1].Graph = r.Backings[0].Graph }},
		{"captured-with-fence", func(r *suspensionRecord) { r.Backings[1].Fence = r.Backings[0].Fence }},
		{"empty-import-graph", func(r *suspensionRecord) { r.Backings[0].Graph = &worker.CheckpointGraph{} }},
		{"missing-capture-time", func(r *suspensionRecord) { r.Backings[0].Graph.CapturedAt = time.Time{} }},
		{"foreign-fence-artifact", func(r *suspensionRecord) { r.Backings[0].Fence.ArtifactID = "foreign-snapshot" }},
		{"future-fence", func(r *suspensionRecord) { r.Backings[0].Fence.Version = 2 }},
		{"stale-graph-hash", func(r *suspensionRecord) { r.Backings[0].Fence.GraphSHA256 = strings.Repeat("0", 64) }},
		{"bad-archive-hash", func(r *suspensionRecord) { r.Backings[0].Fence.ArchiveSHA256 = "invalid" }},
		{"relative-native-home", func(r *suspensionRecord) { r.Backings[0].Fence.NativeHome = "foreign/native" }},
		{"unclean-native-home", func(r *suspensionRecord) { r.Backings[0].Fence.NativeHome = "/original/../native" }},
		{"invalid-pool", func(r *suspensionRecord) { r.Backings[0].Fence.PoolUUID = "foreign" }},
		{"unknown-stage", func(r *suspensionRecord) { r.Stage = "invented" }},
		{"early-remote-source-clear", func(r *suspensionRecord) { r.Origin, r.Stage = "remote-hibernated", "accepted" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := backingAuthorityFixture(t)
			test.mutate(&r)
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
				t.Fatal("malformed, foreign or aliased backing custody accepted")
			}
		})
	}
}

func TestSuspensionBackingAuthorityRequiresCurrentCaptureAndRemoteSource(t *testing.T) {
	for _, stage := range []string{"captured", "remove-intent", "hibernated", "restore-intent", "remote-publish-intent", "remote-published", "remote-hibernated", "remote-materialize-intent", "remote-import-effect", "remote-imported", "remote-cleanup"} {
		t.Run(stage, func(t *testing.T) {
			r := backingAuthorityFixture(t)
			r.Stage = stage
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
				t.Fatal("backing accepted as substitute for current capture or remote source")
			}
			if strings.HasPrefix(stage, "remote-") {
				r.SnapshotID = "distinct-current"
				if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
					t.Fatal("remote stage accepted without remote source")
				}
			}
		})
	}
}

func TestSuspensionBackingAuthorityTransferredRestoreRetainsResponsibility(t *testing.T) {
	for _, origin := range []string{"remote-hibernated", "hibernated", "paused"} {
		for _, stage := range []string{"restored", "running"} {
			t.Run(origin+"/"+stage, func(t *testing.T) {
				r := backingAuthorityFixture(t)
				r.Origin, r.Stage = origin, stage
				raw := fixtureJSON(t, r)
				got, err := decodeSuspensionAuthority(raw)
				mustOK(t, err)
				if !reflect.DeepEqual(got, r) || got.SnapshotID != "" || got.Remote != nil {
					t.Fatal("transferred restore changed retained backing responsibility")
				}
				for _, backings := range [][]suspensionBacking{nil, {}} {
					r.Backings = backings
					if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
						t.Fatal("cleared current restore source accepted without backing custody")
					}
				}
				r = backingAuthorityFixture(t)
				r.Origin, r.Stage = origin, stage
				r.Backings[0].Fence.ArtifactID = "foreign-snapshot"
				if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
					t.Fatal("transferred restore bypassed exact backing validation")
				}
			})
		}
	}
}

func TestSuspensionBackingAuthorityRejectsEarlyRemoteSourceClear(t *testing.T) {
	for _, stage := range []string{"accepted", "pause-intent", "resident-paused", "paused", "capture-intent", "captured", "remove-intent", "hibernated", "resume-intent", "restore-intent", "remote-publish-intent", "remote-published", "remote-hibernated", "remote-materialize-intent", "remote-import-effect", "remote-imported", "remote-cleanup"} {
		t.Run(stage, func(t *testing.T) {
			r := backingAuthorityFixture(t)
			r.Origin, r.Stage = "remote-hibernated", stage
			// A distinct current ID cannot compensate for the missing remote
			// source before its verified transfer into runtime backing custody.
			r.SnapshotID = "distinct-current"
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
				t.Fatal("remote restore source cleared before verified custody transfer")
			}
		})
	}
}

func TestSuspensionBackingRetirementMarkerPreservesOriginalArtifactIdentity(t *testing.T) {
	for _, retiring := range []bool{false, true} {
		r := backingAuthorityFixture(t)
		for index := range r.Backings {
			r.Backings[index].Retiring = retiring
		}
		raw := fixtureJSON(t, r)
		before := bytes.Clone(raw)
		got, err := decodeSuspensionAuthority(raw)
		mustOK(t, err)
		if !reflect.DeepEqual(got, r) || !bytes.Equal(raw, before) {
			t.Fatal("retirement marker changed original artifact or lineage responsibility")
		}
	}
	// An explicitly false marker and an absent marker both retain the
	// original artifact responsibility; neither is a cleanup proof.
	r := backingAuthorityFixture(t)
	for _, index := range []int{0, 1} {
		var fields map[string]any
		mustOK(t, json.Unmarshal(fixtureJSON(t, r), &fields))
		backing := fields["backings"].([]any)[index].(map[string]any)
		backing["retiring"] = false
		got, err := decodeSuspensionAuthority(fixtureJSON(t, fields))
		mustOK(t, err)
		if !reflect.DeepEqual(got, r) {
			t.Fatal("explicit false retirement marker changed old authority")
		}
		for _, malformed := range []any{nil, "true", 1, []any{}, map[string]any{}} {
			backing["retiring"] = malformed
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, fields)); err == nil {
				t.Fatal("nonboolean retirement marker accepted")
			}
		}
		backing["retiring"] = true
		backing["future"] = true
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, fields)); err == nil {
			t.Fatal("retirement marker bypassed unknown-field rejection")
		}
	}
}

func TestSuspensionBackingRetirementDoesNotRelaxReconstructibleIdentity(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*suspensionRecord)
	}{
		{"foreign-artifact", func(r *suspensionRecord) { r.Backings[0].Fence.ArtifactID = "foreign-snapshot" }},
		{"stale-graph-hash", func(r *suspensionRecord) { r.Backings[0].Fence.GraphSHA256 = strings.Repeat("0", 64) }},
		{"missing-fence", func(r *suspensionRecord) { r.Backings[0].Fence = nil }},
		{"missing-graph", func(r *suspensionRecord) { r.Backings[0].Graph = nil }},
		{"partial-graph", func(r *suspensionRecord) { r.Backings[0].Graph.Members = r.Backings[0].Graph.Members[:1] }},
		{"foreign-resume", func(r *suspensionRecord) { r.Backings[0].OperationKey = "resume:foreign:old" }},
		{"captured-with-fence", func(r *suspensionRecord) { r.Backings[1].Fence = r.Backings[0].Fence }},
		{"aliased-current", func(r *suspensionRecord) { r.SnapshotID = r.Backings[0].SnapshotID }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := backingAuthorityFixture(t)
			for index := range r.Backings {
				r.Backings[index].Retiring = true
			}
			test.mutate(&r)
			if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
				t.Fatal("retiring authority lost original reconstructible artifact identity")
			}
		})
	}
}

func TestSuspensionCapturedBackingRequiresOriginalFullIdentityEvenWhileRetiring(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*suspensionRecord)
	}{
		{"missing-captured", func(r *suspensionRecord) { r.Backings[1].Captured = nil }},
		{"missing-native-id", func(r *suspensionRecord) { r.Backings[1].Captured.ID = "" }},
		{"invalid-native-id", func(r *suspensionRecord) { r.Backings[1].Captured.ID = "../foreign" }},
		{"short-native-id", func(r *suspensionRecord) { r.Backings[1].Captured.ID = "snap_0123456789abcdef" }},
		{"uppercase-native-id", func(r *suspensionRecord) { r.Backings[1].Captured.ID = "snap_0123456789ABCDEF0123456789ABCDEF" }},
		{"missing-digest", func(r *suspensionRecord) { r.Backings[1].Captured.Digest = "" }},
		{"unprefixed-digest", func(r *suspensionRecord) { r.Backings[1].Captured.Digest = strings.Repeat("a", 64) }},
		{"wrong-digest-algorithm", func(r *suspensionRecord) { r.Backings[1].Captured.Digest = "sha512:" + strings.Repeat("a", 64) }},
		{"short-digest", func(r *suspensionRecord) { r.Backings[1].Captured.Digest = "sha256:" + strings.Repeat("a", 63) }},
		{"uppercase-digest", func(r *suspensionRecord) { r.Backings[1].Captured.Digest = "sha256:" + strings.Repeat("A", 64) }},
		{"nonhex-digest", func(r *suspensionRecord) { r.Backings[1].Captured.Digest = "sha256:" + strings.Repeat("g", 64) }},
		{"foreign-name", func(r *suspensionRecord) { r.Backings[1].Captured.Name = "ancestor" }},
		{"missing-name", func(r *suspensionRecord) { r.Backings[1].Captured.Name = "" }},
		{"disk-only", func(r *suspensionRecord) { r.Backings[1].Captured.Scope = "disk" }},
		{"missing-scope", func(r *suspensionRecord) { r.Backings[1].Captured.Scope = "" }},
		{"parent-assertion", func(r *suspensionRecord) { r.Backings[1].Captured.ParentID = "snap_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }},
		{"self-parent", func(r *suspensionRecord) { r.Backings[1].Captured.ParentID = r.Backings[1].Captured.ID }},
		{"captured-with-graph", func(r *suspensionRecord) { r.Backings[1].Graph = r.Backings[0].Graph }},
		{"captured-with-fence", func(r *suspensionRecord) { r.Backings[1].Fence = r.Backings[0].Fence }},
		{"imported-with-captured", func(r *suspensionRecord) { r.Backings[0].Captured = r.Backings[1].Captured }},
		{"captured-as-imported", func(r *suspensionRecord) { r.Backings[1].Kind = "imported" }},
		{"imported-as-captured", func(r *suspensionRecord) { r.Backings[0].Kind = "captured" }},
		{"foreign-captured-resume", func(r *suspensionRecord) { r.Backings[1].OperationKey = "resume:foreign:local-resume" }},
		{"foreign-captured-freeze", func(r *suspensionRecord) { r.Backings[1].FreezeKey = "hibernate:foreign:local-freeze" }},
		{"duplicate-captured-snapshot", func(r *suspensionRecord) { r.Backings = append(r.Backings, r.Backings[1]) }},
		{"current-capture-alias", func(r *suspensionRecord) { r.SnapshotID = r.Backings[1].SnapshotID }},
		{"future-captured-version", func(r *suspensionRecord) { r.Backings[1].Version = 2 }},
	} {
		for _, retiring := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/retiring=%t", test.name, retiring), func(t *testing.T) {
				r := backingAuthorityFixture(t)
				for index := range r.Backings {
					r.Backings[index].Retiring = retiring
				}
				test.mutate(&r)
				if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
					t.Fatal("captured cleanup custody accepted without exact original Full identity")
				}
			})
		}
	}
}

func TestSuspensionBackingAuthorityValidatesRemoteSourceIndependently(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*suspensionRecord)
	}{
		{"valid-current-import", func(r *suspensionRecord) {}},
		{"missing-current-snapshot", func(r *suspensionRecord) { r.SnapshotID = "" }},
		{"aliased-current-snapshot", func(r *suspensionRecord) { r.SnapshotID = r.Backings[0].SnapshotID }},
		{"foreign-current-import", func(r *suspensionRecord) { r.Remote.Import.OperationKey = "resume:foreign:current" }},
		{"unsupported-source", func(r *suspensionRecord) { r.Remote.Version = 2 }},
		{"missing-committed-receipt", func(r *suspensionRecord) { r.Remote.Receipt = checkpointstore.Receipt{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := backingAuthorityFixture(t)
			r.Remote = remoteAuthorityFixture().Remote
			r.Remote.Receipt = remoteAuthorityReceipt()
			r.SnapshotID = "distinct-current"
			r.Stage = "remote-import-effect"
			r.Remote.Import = remoteAuthorityImport(t, r)
			test.mutate(&r)
			got, err := decodeSuspensionAuthority(fixtureJSON(t, r))
			if test.name == "valid-current-import" {
				mustOK(t, err)
				if !reflect.DeepEqual(got, r) {
					t.Fatal("combined source/backing custody changed")
				}
			} else if err == nil {
				t.Fatal("retained backing bypassed current remote source validation")
			}
		})
	}
}

func TestSuspensionBackingAuthorityRejectsMalformedGraphWithReconstructedFence(t *testing.T) {
	for _, mutate := range []func(*worker.CheckpointGraph){
		func(g *worker.CheckpointGraph) { g.Members[0].Name = "foreign-head" },
		func(g *worker.CheckpointGraph) { g.Members[0].Scope = "disk" },
		func(g *worker.CheckpointGraph) { g.Members[1].Digest = "sha256:invalid" },
		func(g *worker.CheckpointGraph) { g.Members[1].Name = "capture" },
		func(g *worker.CheckpointGraph) { g.Members[1].ID = g.HeadID },
		func(g *worker.CheckpointGraph) { g.Members[0].ParentID = "missing" },
		func(g *worker.CheckpointGraph) { g.Members[0].ParentID = "" },
		func(g *worker.CheckpointGraph) { g.Members[1].ParentID = g.HeadID },
	} {
		r := backingAuthorityFixture(t)
		backing := &r.Backings[0]
		mutate(backing.Graph)
		fence, err := worker.NewCheckpointImportFence(backing.SnapshotID, backing.Fence.PoolUUID, backing.Fence.NativeHome, backing.Fence.ArchiveSHA256, *backing.Graph)
		mustOK(t, err)
		backing.Fence = &fence
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
			t.Fatal("matching fence authenticated invalid backing graph")
		}
	}
}

func TestSuspensionBackingAuthorityStrictEncoding(t *testing.T) {
	r := backingAuthorityFixture(t)
	for _, raw := range [][]byte{
		append(fixtureJSON(t, r), []byte(` {}`)...),
		append(fixtureJSON(t, r), []byte(` true`)...),
		bytes.Replace(fixtureJSON(t, r), []byte(`"format":1`), []byte(`"format":null`), 1),
		bytes.Replace(fixtureJSON(t, r), []byte(`"backings":[`), []byte(`"backings":[null,`), 1),
		bytes.Replace(fixtureJSON(t, r), []byte(`"backings":[`), []byte(`"backings":[{},`), 1),
	} {
		if _, err := decodeSuspensionAuthority(raw); err == nil {
			t.Fatal("malformed or trailing backing authority accepted")
		}
	}
	var fields map[string]any
	mustOK(t, json.Unmarshal(fixtureJSON(t, r), &fields))
	backing := fields["backings"].([]any)[0].(map[string]any)
	graph := backing["graph"].(map[string]any)
	captured := fields["backings"].([]any)[1].(map[string]any)
	for _, target := range []map[string]any{backing, graph, graph["members"].([]any)[0].(map[string]any), backing["fence"].(map[string]any), captured, captured["captured"].(map[string]any)} {
		target["future"] = true
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, fields)); err == nil {
			t.Fatal("unknown nested backing field accepted")
		}
		delete(target, "future")
	}
}

func TestSuspensionCapturedBackingRejectsOldIdentitylessAndMalformedEncoding(t *testing.T) {
	for _, retiring := range []bool{false, true} {
		for _, test := range []struct {
			name    string
			present bool
			value   any
		}{
			{name: "old-identityless"},
			{name: "null", present: true, value: nil},
			{name: "empty", present: true, value: map[string]any{}},
			{name: "string", present: true, value: "capture"},
			{name: "array", present: true, value: []any{}},
			{name: "boolean", present: true, value: true},
			{name: "number", present: true, value: 1},
		} {
			t.Run(fmt.Sprintf("%s/retiring=%t", test.name, retiring), func(t *testing.T) {
				r := backingAuthorityFixture(t)
				r.Backings = r.Backings[1:]
				r.Backings[0].Retiring = retiring
				var fields map[string]any
				mustOK(t, json.Unmarshal(fixtureJSON(t, r), &fields))
				backing := fields["backings"].([]any)[0].(map[string]any)
				delete(backing, "captured")
				if test.present {
					backing["captured"] = test.value
				}
				raw := fixtureJSON(t, fields)
				before := bytes.Clone(raw)
				if _, err := decodeSuspensionAuthority(raw); err == nil {
					t.Fatal("identityless or malformed captured backing was adopted")
				}
				if !bytes.Equal(raw, before) {
					t.Fatal("rejection rewrote original captured authority")
				}
			})
		}
	}
}

func TestRemoteSuspensionJournalAcceptanceTransactionRollbackCommitAndReopen(t *testing.T) {
	h := recoveryHarness(t)
	j := h.agent.journal
	incarnation := j.incarnation
	r := remoteAuthorityFixture()
	raw := fixtureJSON(t, r)
	original := fixtureJSON(t, command{Operation: "pause", Key: "pause:original:old"})
	_, err := j.db.Exec("INSERT INTO intents VALUES('current-original',?)", original)
	mustOK(t, err)
	for _, commit := range []bool{false, true} {
		tx, err := j.db.Begin()
		mustOK(t, err)
		_, err = tx.Exec("INSERT INTO authority(key,value) VALUES('suspension:original',?)", raw)
		mustOK(t, err)
		var inside int
		mustOK(t, tx.QueryRow("PRAGMA user_version").Scan(&inside))
		if inside != 8 {
			t.Fatal("remote acceptance changed the current schema")
		}
		if commit {
			mustOK(t, tx.Commit())
		} else {
			mustOK(t, tx.Rollback())
			var version, count int
			mustOK(t, j.db.QueryRow("PRAGMA user_version").Scan(&version))
			mustOK(t, j.db.QueryRow("SELECT COUNT(*) FROM authority WHERE key='suspension:original'").Scan(&count))
			if version != 8 || count != 0 {
				t.Fatal("rollback retained unaccepted Remote authority")
			}
		}
	}
	h.stop()
	reopened, err := openJournal(h.cfg, h.resources.Identity())
	mustOK(t, err)
	defer reopened.close()
	var version int
	var retained, retainedOriginal []byte
	mustOK(t, reopened.db.QueryRow("PRAGMA user_version").Scan(&version))
	mustOK(t, reopened.db.QueryRow("SELECT value FROM authority WHERE key='suspension:original'").Scan(&retained))
	mustOK(t, reopened.db.QueryRow("SELECT payload FROM intents WHERE key='current-original'").Scan(&retainedOriginal))
	mustOK(t, validateAgentSchema(reopened.db, version))
	if version != 8 || reopened.incarnation != incarnation || !bytes.Equal(raw, retained) || !bytes.Equal(original, retainedOriginal) {
		t.Fatal("reopen downgraded version, rotated identity or rewrote accepted bytes")
	}
}

// This is the pre-remote source-compatible version gate, not an old executable
// or a qualification of binary downgrade/native behavior.

func TestRemoteSuspensionJournalUnknownVersionReopenRetainsAuthority(t *testing.T) {
	for _, version := range []int{9, 99} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			h := recoveryHarness(t)
			cfg, pool, incarnation := h.cfg, h.resources.Identity(), h.agent.Incarnation()
			h.stop()
			db, err := sql.Open("sqlite3", filepath.Join(cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			raw := fixtureJSON(t, remoteAuthorityFixture())
			_, err = db.Exec("INSERT INTO authority VALUES('suspension:retained',?)", raw)
			mustOK(t, err)
			_, err = db.Exec(fmt.Sprintf("PRAGMA user_version=%d", version))
			mustOK(t, err)
			mustOK(t, db.Close())
			if j, err := openJournal(cfg, pool); err == nil {
				j.close()
				t.Fatal("future authority accepted on reopen")
			}
			db, err = openCheckpointDatabase(filepath.Join(cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			var gotVersion int
			var gotIncarnation string
			var retained []byte
			mustOK(t, db.QueryRow("PRAGMA user_version").Scan(&gotVersion))
			mustOK(t, db.QueryRow("SELECT incarnation FROM identity WHERE id=1").Scan(&gotIncarnation))
			mustOK(t, db.QueryRow("SELECT value FROM authority WHERE key='suspension:retained'").Scan(&retained))
			mustOK(t, db.Close())
			if gotVersion != version || gotIncarnation != incarnation || !bytes.Equal(raw, retained) {
				t.Fatal("rejected reopen modified original authority")
			}
		})
	}
}

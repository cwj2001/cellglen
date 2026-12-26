package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
	"regexp"
	"strings"
)

type remoteSuspensionSource struct {
	Version        int                     `json:"version"`
	PublicationKey string                  `json:"publicationKey"`
	Receipt        checkpointstore.Receipt `json:"receipt"`
	LocalRetired   bool                    `json:"localRetired"`
	Import         *remoteSuspensionImport `json:"import,omitempty"`
}

type remoteSuspensionImport struct {
	OperationKey string                       `json:"operationKey"`
	Phase        string                       `json:"phase"`
	Graph        worker.CheckpointGraph       `json:"graph"`
	Fence        worker.CheckpointImportFence `json:"fence"`
}

type suspensionBacking struct {
	Version      int                           `json:"version"`
	SnapshotID   string                        `json:"snapshotID"`
	Kind         string                        `json:"kind"`
	Retiring     bool                          `json:"retiring,omitempty"`
	OperationKey string                        `json:"operationKey"`
	FreezeKey    string                        `json:"freezeKey"`
	Captured     *worker.CheckpointMember      `json:"captured,omitempty"`
	Graph        *worker.CheckpointGraph       `json:"graph,omitempty"`
	Fence        *worker.CheckpointImportFence `json:"fence,omitempty"`
}

func (backing *suspensionBacking) UnmarshalJSON(raw []byte) error {
	type fields suspensionBacking
	var encoded struct {
		fields
		Retiring json.RawMessage `json:"retiring"`
	}
	if err := strictPersisted(raw, &encoded); err != nil {
		return err
	}
	if len(encoded.Retiring) != 0 && (bytes.Equal(bytes.TrimSpace(encoded.Retiring), []byte("null")) || json.Unmarshal(encoded.Retiring, &encoded.fields.Retiring) != nil) {
		return errors.New("invalid suspension backing retirement marker")
	}
	*backing = suspensionBacking(encoded.fields)
	return nil
}

// Receipt IDs have the checkpoint store's namespace, not the shorter local
// operation identifier namespace.
var remoteSuspensionReceiptID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

var suspensionCapturedNativeID = regexp.MustCompile(`^snap_[0-9a-f]{32}$`)

// Decoding authenticates the shape and internal bindings of retained authority.
// It does not establish current ownership, archive contents or native custody.
func decodeSuspensionAuthority(raw []byte) (suspensionRecord, error) {
	var encoded struct {
		suspensionRecord
		Format              json.RawMessage `json:"format"`
		PreviousKey         json.RawMessage `json:"previousKey"`
		SealedDynamicRoutes json.RawMessage `json:"sealedDynamicRoutes"`
		VolumesSynced       json.RawMessage `json:"volumesSynced"`
	}
	bad := func() (suspensionRecord, error) {
		return suspensionRecord{}, errors.New("invalid suspension authority")
	}
	if strictPersisted(raw, &encoded) != nil {
		return bad()
	}
	r := encoded.suspensionRecord
	if len(encoded.Format) != 0 && (bytes.Equal(bytes.TrimSpace(encoded.Format), []byte("null")) || json.Unmarshal(encoded.Format, &r.Format) != nil) {
		return bad()
	}
	if b := encoded.SealedDynamicRoutes; len(b) != 0 {
		if bytes.Equal(bytes.TrimSpace(b), []byte("null")) || json.Unmarshal(b, &r.SealedDynamicRoutes) != nil || len(r.SealedDynamicRoutes) > maxSealedDynamicRoutes {
			return bad()
		}
	}
	if len(encoded.PreviousKey) != 0 {
		if bytes.Equal(bytes.TrimSpace(encoded.PreviousKey), []byte("null")) || json.Unmarshal(encoded.PreviousKey, &r.PreviousKey) != nil {
			return bad()
		}
		operation, subject, ok := suspensionAuthorityKey(r.PreviousKey)
		_, currentSubject, currentOK := suspensionAuthorityKey(r.Key)
		if !ok || !currentOK || operation != "resume" || subject != currentSubject || r.PreviousKey == r.Key {
			return bad()
		}
	}
	if b := encoded.VolumesSynced; len(b) != 0 {
		if bytes.Equal(bytes.TrimSpace(b), []byte("null")) || json.Unmarshal(b, &r.VolumesSynced) != nil ||
			(r.VolumesSynced && r.Origin == "paused") {
			return bad()
		}
	}
	if r.Key == "" || r.Digest == "" || r.Stage == "" {
		return bad()
	}
	if !r.EnvdObservation.IsZero() {
		operation, subject, ok := suspensionAuthorityKey(r.Key)
		if !r.EnvdObservation.Valid() || !ok || operation != "resume" || r.Stage != "running" ||
			r.EnvdObservation.Origin.OperationKey != r.Key || r.EnvdObservation.Origin.SandboxID != subject ||
			(r.Origin != "paused" && !hibernatedSuspensionOrigin(r.Origin)) {
			return bad()
		}
	}
	// Current local-only suspension records have no Remote or backing payload.
	if r.Format == 0 {
		if r.Remote != nil || r.Backings != nil {
			return bad()
		}
		return r, nil
	}
	if r.Format != 1 || r.Remote == nil && len(r.Backings) == 0 || !validDiagnosticKey(r.Key) || !validCheckpointDigest(r.Digest) || !validDiagnosticKey(r.FreezeKey) {
		return bad()
	}
	if r.Remote != nil && (r.Remote.Version != 1 || !identifier.MatchString(r.SnapshotID)) || r.SnapshotID != "" && !identifier.MatchString(r.SnapshotID) {
		return bad()
	}
	if len(r.Backings) != 0 && !validSuspensionBackings(r) {
		return bad()
	}
	// After verified restore, custody moves atomically from the current source
	// into Backings before the final running publication.
	if r.Remote == nil && r.Origin == "remote-hibernated" && (r.Stage != "restored" && r.Stage != "running") {
		return bad()
	}
	switch r.Origin {
	case "ready", "paused", "hibernated", "remote-hibernated":
	default:
		return bad()
	}
	receiptRequired := false
	switch r.Stage {
	case "accepted", "pause-intent", "resident-paused", "paused", "capture-intent", "resume-intent":
	case "captured", "remove-intent", "hibernated":
		if r.Remote == nil && r.SnapshotID == "" {
			return bad()
		}
	case "restore-intent", "restored", "running":
		receiptRequired = true
	case "remote-publish-intent":
	case "remote-published", "remote-hibernated", "remote-materialize-intent", "remote-import-effect", "remote-imported", "remote-cleanup":
		receiptRequired = true
	default:
		return bad()
	}
	if r.Remote == nil {
		switch r.Stage {
		case "remote-publish-intent", "remote-published", "remote-hibernated", "remote-materialize-intent", "remote-import-effect", "remote-imported", "remote-cleanup":
			return bad()
		case "restore-intent":
			if r.SnapshotID == "" {
				return bad()
			}
		}
		return r, nil
	}
	source := r.Remote
	if !strings.HasPrefix(source.PublicationKey, "publish:") || !validSuspensionOperationID(strings.TrimPrefix(source.PublicationKey, "publish:")) {
		return bad()
	}
	receipt := source.Receipt
	validReceipt := checkpointstore.ValidReceiptVersion(receipt.Version) && remoteSuspensionReceiptID.MatchString(receipt.ID) && validCheckpointDigest(receipt.ManifestSHA256)
	if !validReceipt && receipt != (checkpointstore.Receipt{}) {
		return bad()
	}
	if (receiptRequired || r.Origin == "remote-hibernated" || source.LocalRetired || source.Import != nil) && !validReceipt {
		return bad()
	}
	if imported := source.Import; imported != nil {
		operation, rest, scoped := strings.Cut(imported.OperationKey, ":")
		subject, operationID, scopedID := strings.Cut(rest, ":")
		if !scoped || !scopedID || operation != "resume" || !identifier.MatchString(subject) || !validSuspensionOperationID(operationID) || (imported.Phase != "effect" && imported.Phase != "verified") {
			return bad()
		}
		if !validSuspensionImport(r.SnapshotID, &imported.Graph, &imported.Fence) {
			return bad()
		}
		if len(r.Backings) != 0 {
			_, currentSubject, ok := suspensionAuthorityKey(r.Key)
			if !ok || subject != currentSubject {
				return bad()
			}
		}
	}
	// F1 atomically retires a verified marker only after owned graph absence,
	// retaining this original stage and committed receipt. An unretired source
	// still needs its verified import; an effect marker is never upgraded here.
	if r.Stage == "remote-import-effect" && (source.Import == nil || source.Import.Phase != "effect") ||
		r.Stage == "remote-imported" && (source.Import == nil && !source.LocalRetired || source.Import != nil && source.Import.Phase != "verified") {
		return bad()
	}
	return r, nil
}

func suspensionAuthorityKey(key string) (operation, subject string, ok bool) {
	operation, rest, scoped := strings.Cut(key, ":")
	subject, operationID, scopedID := strings.Cut(rest, ":")
	return operation, subject, scoped && scopedID && identifier.MatchString(subject) && validSuspensionOperationID(operationID)
}

func validSuspensionFreezeKey(key, subject string) bool {
	operation, freezeSubject, ok := suspensionAuthorityKey(key)
	return ok && freezeSubject == subject && (operation == "pause" || operation == "hibernate" || operation == "remoteHibernate")
}

func validSuspensionBackings(r suspensionRecord) bool {
	operation, subject, ok := suspensionAuthorityKey(r.Key)
	if !ok || (operation != "pause" && operation != "hibernate" && operation != "remoteHibernate" && operation != "resume") || !validSuspensionFreezeKey(r.FreezeKey, subject) {
		return false
	}
	seen := make(map[string]bool, len(r.Backings))
	for _, backing := range r.Backings {
		resumeOperation, resumeSubject, scoped := suspensionAuthorityKey(backing.OperationKey)
		if backing.Version != 1 || !identifier.MatchString(backing.SnapshotID) || backing.SnapshotID == r.SnapshotID || seen[backing.SnapshotID] || !scoped || resumeOperation != "resume" || resumeSubject != subject || !validSuspensionFreezeKey(backing.FreezeKey, subject) {
			return false
		}
		seen[backing.SnapshotID] = true
		switch backing.Kind {
		case "imported":
			if backing.Captured != nil || !validSuspensionImport(backing.SnapshotID, backing.Graph, backing.Fence) {
				return false
			}
		case "captured":
			// Retain the original local Full's exact identity, not a synthesized
			// complete graph or ancestry claim. Missing identity is not upgraded.
			captured := backing.Captured
			if backing.Graph != nil || backing.Fence != nil || captured == nil || !suspensionCapturedNativeID.MatchString(captured.ID) || captured.Name != "capture" || captured.Scope != "full" || captured.ParentID != "" || !strings.HasPrefix(captured.Digest, "sha256:") || !validCheckpointDigest(strings.TrimPrefix(captured.Digest, "sha256:")) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validSuspensionImport(snapshotID string, graph *worker.CheckpointGraph, recorded *worker.CheckpointImportFence) bool {
	if graph == nil || recorded == nil || graph.CapturedAt.IsZero() {
		return false
	}
	head, ok := graph.Head()
	if !ok || head.Name != "capture" || head.Scope != "full" {
		return false
	}
	for _, member := range graph.Members {
		if member.ID == "" || !identifier.MatchString(member.Name) || !strings.HasPrefix(member.Digest, "sha256:") || !validCheckpointDigest(strings.TrimPrefix(member.Digest, "sha256:")) || (member.Scope != "full" && member.Scope != "disk") {
			return false
		}
	}
	if _, err := graph.DeletionOrder(nil); err != nil {
		return false
	}
	// Materialization independently binds the archive hash to the receipt.
	// Reconstructing here binds this exact artifact, native home and graph.
	fence, err := worker.NewCheckpointImportFence(snapshotID, recorded.PoolUUID, recorded.NativeHome, recorded.ArchiveSHA256, *graph)
	return err == nil && fence == *recorded
}

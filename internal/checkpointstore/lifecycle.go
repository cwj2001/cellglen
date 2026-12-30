package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"regexp"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
)

const lifecycleVersion = 1
const maxLifecycleBytes = 32 * 1024
const nodePinsKind = "node-pins"
const nodePinIndexMarker = ".indexed"

var pinSandboxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

type Pin struct {
	Version        int       `json:"version"`
	CheckpointID   string    `json:"checkpointID"`
	ManifestSHA256 string    `json:"manifestSHA256"`
	SandboxID      string    `json:"sandboxID"`
	NodeID         string    `json:"nodeID"`
	PinnedAt       time.Time `json:"pinnedAt"`
	// Immediate predecessor on this manifest, not necessarily the fork's
	// original source. Empty on capture pins and older handoffs.
	AdoptedFrom string `json:"adoptedFrom,omitempty"`
}

type Tombstone struct {
	Version        int       `json:"version"`
	ID             string    `json:"id"`
	ManifestSHA256 string    `json:"manifestSHA256"`
	DeletedAt      time.Time `json:"deletedAt"`
}

type Summary struct {
	ID                 string    `json:"id"`
	Version            int       `json:"version"`
	ManifestSHA256     string    `json:"manifestSHA256"`
	ArchiveBytes       int64     `json:"archiveBytes"`
	BaseArchiveBytes   int64     `json:"baseArchiveBytes,omitempty"`
	TotalBytes         int64     `json:"totalBytes"`
	CreatedAt          time.Time `json:"createdAt"`
	ParentCheckpointID string    `json:"parentCheckpointID,omitempty"`
	PinnedCount        int       `json:"pinnedCount"`
	Pinned             bool      `json:"pinned"`
}

type ListOptions struct {
	Limit  int
	Cursor string
}

type ListPage struct {
	Items      []Summary `json:"items"`
	NextCursor string    `json:"nextCursor,omitempty"`
}

func (s *Store) prefix(kind string) string {
	prefix := s.key(kind, "")
	if kind == "" {
		return strings.TrimSuffix(prefix, "/")
	}
	return prefix
}

func pinPath(id, sandbox string) string { return id + "/" + sandbox + ".json" }

func validPin(pin Pin) bool {
	return pin.Version == lifecycleVersion && checkpointID.MatchString(pin.CheckpointID) && pinSandboxID.MatchString(pin.SandboxID) &&
		sha256Hex.MatchString(pin.ManifestSHA256) && pinSandboxID.MatchString(pin.NodeID) && !pin.PinnedAt.IsZero() &&
		(pin.AdoptedFrom == "" || pin.AdoptedFrom != pin.SandboxID && pinSandboxID.MatchString(pin.AdoptedFrom))
}

type storedPin struct {
	Pin
	data []byte
	etag string
}

func (s *Store) nodePinKey(nodeID, id, sandbox string) string {
	return s.key(nodePinsKind, nodeID+"/"+pinPath(id, sandbox))
}

func (s *Store) PutPin(ctx context.Context, pin Pin) error {
	if !validPin(pin) {
		return ErrInvalid
	}
	data, err := json.Marshal(pin)
	if err != nil || len(data) > maxLifecycleBytes {
		return ErrInvalid
	}
	key := s.key("pins", pinPath(pin.CheckpointID, pin.SandboxID))
	primaryETag, err := s.putLifecycleBytes(ctx, key, data, "")
	created := err == nil
	if err == ErrConflict {
		current, err := s.readPin(ctx, key, pin.CheckpointID, pin.SandboxID)
		if err == ErrCorrupt || err == ErrNotFound {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if current.ManifestSHA256 != pin.ManifestSHA256 || current.NodeID != pin.NodeID || current.AdoptedFrom != pin.AdoptedFrom {
			return ErrConflict
		}
		data = current.data
	} else if err != nil {
		return err
	}

	index := s.nodePinKey(pin.NodeID, pin.CheckpointID, pin.SandboxID)
	indexETag, indexErr := s.putNodePin(ctx, index, &pin, data)
	deleted, err := s.isTombstoned(ctx, pin.CheckpointID)
	if deleted {
		if created {
			rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			// If the index write's outcome is unknown, leave it for GC.
			if err := s.removeVersionedPin(rollback, key, primaryETag, index, indexETag); err != nil {
				return errors.Join(ErrConflict, err)
			}
		}
		return ErrConflict
	}
	if indexErr != nil {
		// Keep the authoritative pin so a retry can finish indexing it.
		return indexErr
	}
	return err
}

func (s *Store) putNodePin(ctx context.Context, key string, pin *Pin, data []byte) (string, error) {
	if etag, err := s.putLifecycleBytes(ctx, key, data, ""); err != ErrConflict {
		return etag, err
	}
	current, etag, err := s.readObjectWithETag(ctx, key, maxLifecycleBytes)
	switch err {
	case ErrNotFound, ErrCorrupt:
		return "", ErrConflict
	case nil:
	default:
		return "", err
	}
	if bytes.Equal(current, data) {
		return etag, nil
	}

	var old Pin
	etag = strings.Trim(etag, `"`) // SetMatchETag adds its own quotes.
	if !validETag(etag) || decodeStrict(current, &old) != nil || !validPin(old) ||
		old.NodeID != pin.NodeID || old.CheckpointID != pin.CheckpointID || old.SandboxID != pin.SandboxID {
		return "", ErrConflict
	}
	// A crash after deleting the primary can leave an older, same-identity index.
	return s.putLifecycleBytes(ctx, key, data, etag)
}

// BackfillNodePins builds the node index from authoritative pins. Run it only
// after all writers have upgraded to v0.9.0 or newer, including when initializing
// an empty store. Until the backfill completes, discovery scans primary pins.
// It is safe to run again after failure or to repair missing index entries.
func (s *Store) BackfillNodePins(ctx context.Context) error {
	for pin, err := range s.scanPins(ctx, s.prefix("pins")) {
		if err != nil {
			return err
		}
		if _, err := s.putNodePin(ctx, s.nodePinKey(pin.NodeID, pin.CheckpointID, pin.SandboxID), &pin.Pin, pin.data); err != nil {
			return err
		}
	}
	err := s.putLifecycleJSON(ctx, s.key(nodePinsKind, nodePinIndexMarker), struct{}{}, "")
	if err == ErrConflict {
		return nil // A completed backfill already marked the store.
	}
	return err
}

func (s *Store) DeletePin(ctx context.Context, id, sandbox string) error {
	if !checkpointID.MatchString(id) || !pinSandboxID.MatchString(sandbox) {
		return ErrInvalid
	}
	key := s.key("pins", pinPath(id, sandbox))
	pin, err := s.readPin(ctx, key, id, sandbox)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil // Any orphan index is handled by discovery or GC.
	case errors.Is(err, ErrCorrupt), err == nil && !validETag(pin.etag):
		// Without a valid primary body and ETag, leave index cleanup to GC.
		_, err := s.removeLifecycleObject(ctx, key)
		return err
	case err != nil:
		return err
	}
	index := s.nodePinKey(pin.NodeID, id, sandbox)
	// Snapshot the index before removing the primary, which lets a successor
	// be created and CAS-repair this index.
	info, indexErr := s.client.StatObject(ctx, s.config.Bucket, index, minio.StatObjectOptions{})
	if err := s.removeVersionedPin(ctx, key, pin.etag, index, info.ETag); err != nil {
		return err
	}
	if indexErr != nil {
		if err := safeError(ctx, indexErr); err != ErrNotFound {
			return err
		}
	}
	return nil
}

func (s *Store) removeVersionedPin(ctx context.Context, primary, primaryETag, index, indexETag string) error {
	// If another unpin already removed our primary, the index observed
	// before this DELETE may already belong to a successor.
	removed, err := s.removeLifecycleObjectIfMatch(ctx, primary, primaryETag)
	if err != nil || !removed {
		return err
	}
	_, err = s.removeLifecycleObjectIfMatch(ctx, index, indexETag)
	return err
}

func (s *Store) HasPin(ctx context.Context, id, sandbox string) (bool, error) {
	if !checkpointID.MatchString(id) || !pinSandboxID.MatchString(sandbox) {
		return false, ErrInvalid
	}
	return s.hasObject(ctx, s.key("pins", pinPath(id, sandbox)))
}

func parsePinPath(path string) (string, string, error) {
	id, name, split := strings.Cut(path, "/")
	sandbox, found := strings.CutSuffix(name, ".json")
	if !split || !found || !checkpointID.MatchString(id) || !pinSandboxID.MatchString(sandbox) {
		return "", "", ErrCorrupt
	}
	return id, sandbox, nil
}

func (s *Store) scanPins(ctx context.Context, prefix string) iter.Seq2[storedPin, error] {
	return func(yield func(storedPin, error) bool) {
		root := s.prefix("pins")
		for obj, err := range s.listObjects(ctx, prefix) {
			if err != nil {
				yield(storedPin{}, err)
				return
			}
			id, sandbox, err := parsePinPath(strings.TrimPrefix(obj.Key, root))
			if err != nil {
				yield(storedPin{}, err)
				return
			}
			pin, err := s.readPin(ctx, obj.Key, id, sandbox)
			if err == ErrNotFound {
				continue // The pin was removed after listing.
			}
			if !yield(pin, err) || err != nil {
				return
			}
		}
	}
}

func (s *Store) ListPins(ctx context.Context, id string) ([]Pin, error) {
	if !checkpointID.MatchString(id) {
		return nil, ErrInvalid
	}
	var pins []Pin
	for pin, err := range s.scanPins(ctx, s.key("pins", id+"/")) {
		if err != nil {
			return nil, err
		}
		pins = append(pins, pin.Pin)
	}
	return pins, nil
}

// NodePin includes the other pins on the same manifest so discovery can
// recognize a pending handoff without listing the checkpoint a second time.
// Peers is shared and read-only, and includes the source pin.
type NodePin struct {
	Pin
	ManifestVersion    int
	ParentCheckpointID string
	Peers              []Pin
}

// ListNodePins reads the node's index and verifies it against primary pins.
// Without a completed backfill, only a full primary scan can find legacy pins.
func (s *Store) ListNodePins(ctx context.Context, nodeID string) ([]NodePin, error) {
	if !pinSandboxID.MatchString(nodeID) {
		return nil, ErrInvalid
	}
	indexed, err := s.hasObject(ctx, s.key(nodePinsKind, nodePinIndexMarker))
	if err != nil {
		return nil, err
	}
	if !indexed {
		return s.listUnindexedNodePins(ctx, nodeID)
	}
	return s.listIndexedNodePins(ctx, nodeID)
}

func (s *Store) listIndexedNodePins(ctx context.Context, nodeID string) ([]NodePin, error) {
	prefix := s.key(nodePinsKind, nodeID+"/")
	var result []NodePin
	var checkpoint string
	candidates := make(map[string]string) // sandbox -> observed index ETag
	flush := func() error {
		if checkpoint == "" {
			return nil
		}
		deleted, err := s.isTombstoned(ctx, checkpoint)
		if err != nil || deleted {
			return err // GC handles stale hints for retired checkpoints.
		}
		peers, err := s.ListPins(ctx, checkpoint)
		if err != nil {
			return err
		}
		matches := false
		for _, pin := range peers {
			if pin.NodeID == nodeID {
				delete(candidates, pin.SandboxID)
				matches = true
			}
		}
		for sandbox, etag := range candidates {
			// A writer may have pinned this node since the primary scan.
			pin, err := s.readPin(ctx, s.key("pins", pinPath(checkpoint, sandbox)), checkpoint, sandbox)
			if errors.Is(err, ErrNotFound) || err == nil && pin.NodeID != nodeID {
				_, _ = s.removeLifecycleObjectIfMatch(ctx, s.nodePinKey(nodeID, checkpoint, sandbox), etag)
			}
		}
		if matches {
			// A stale hint can still lead to live same-node siblings.
			result, err = s.appendNodePins(ctx, result, nodeID, peers)
		}
		return err
	}
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		id, sandbox, err := parsePinPath(strings.TrimPrefix(obj.Key, prefix))
		if err != nil {
			return nil, err
		}
		if id != checkpoint {
			if err := flush(); err != nil {
				return nil, err
			}
			checkpoint = id
			clear(candidates)
		}
		candidates[sandbox] = obj.ETag
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) listUnindexedNodePins(ctx context.Context, nodeID string) ([]NodePin, error) {
	var result []NodePin
	var group []Pin
	var matches bool
	flush := func() error {
		if !matches {
			return nil
		}
		id := group[0].CheckpointID
		deleted, err := s.isTombstoned(ctx, id)
		if err != nil || deleted {
			return err
		}
		result, err = s.appendNodePins(ctx, result, nodeID, group)
		return err
	}
	for pin, err := range s.scanPins(ctx, s.prefix("pins")) {
		if err != nil {
			return nil, err
		}
		if len(group) != 0 && pin.CheckpointID != group[0].CheckpointID {
			if err := flush(); err != nil {
				return nil, err
			}
			group, matches = nil, false
		}
		group = append(group, pin.Pin)
		matches = matches || pin.NodeID == nodeID
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) appendNodePins(ctx context.Context, dst []NodePin, nodeID string, peers []Pin) ([]NodePin, error) {
	m, sha, err := s.readManifest(ctx, peers[0].CheckpointID)
	if err != nil {
		return nil, err
	}
	for _, pin := range peers {
		if pin.ManifestSHA256 != sha {
			return nil, ErrConflict
		}
		if pin.NodeID == nodeID {
			dst = append(dst, NodePin{Pin: pin, ManifestVersion: m.Version, ParentCheckpointID: m.ParentCheckpointID, Peers: peers})
		}
	}
	return dst, nil
}

func (s *Store) readPin(ctx context.Context, key, id, sandbox string) (storedPin, error) {
	data, etag, err := s.readObjectWithETag(ctx, key, maxLifecycleBytes)
	if err != nil {
		return storedPin{}, err
	}
	var pin Pin
	if decodeStrict(data, &pin) != nil || !validPin(pin) || pin.CheckpointID != id || pin.SandboxID != sandbox {
		return storedPin{}, ErrCorrupt
	}
	return storedPin{Pin: pin, data: data, etag: etag}, nil
}

func (s *Store) List(ctx context.Context, opts ListOptions) (ListPage, error) {
	if opts.Limit < 0 || opts.Limit > 200 {
		return ListPage{}, ErrInvalid
	}
	if opts.Limit == 0 {
		opts.Limit = 50
	}
	// Merge the two ordered listings only as far as the page's lookahead.
	// Seek to the bare cursor, not cursor+".json": a-b.json precedes a.json.
	manifests, tombstones := s.prefix("manifests"), s.prefix("tombstones")
	next, stop := iter.Pull2(s.listObjectsAfter(ctx, tombstones, opts.Cursor, opts.Limit+1))
	defer stop()
	var deletedID string
	var exhausted bool
	page := ListPage{Items: make([]Summary, 0, opts.Limit)}
	for obj, err := range s.listObjectsAfter(ctx, manifests, opts.Cursor, opts.Limit+1) {
		if err != nil {
			return ListPage{}, err
		}
		id := strings.TrimPrefix(obj.Key, manifests)
		if !checkpointID.MatchString(id) {
			return ListPage{}, ErrCorrupt
		}
		for !exhausted && deletedID < id {
			tomb, err, ok := next()
			if err != nil {
				return ListPage{}, err
			}
			if !ok {
				exhausted = true
				break
			}
			deletedID, ok = strings.CutSuffix(strings.TrimPrefix(tomb.Key, tombstones), ".json")
			if !ok || !checkpointID.MatchString(deletedID) {
				return ListPage{}, ErrCorrupt
			}
		}
		if deletedID == id {
			continue
		}
		// '-' is the only allowed continuation byte sorting before '.'.
		// A later tombstone for id itself may be hidden behind id-... .
		if strings.HasPrefix(deletedID, id+"-") {
			deleted, err := s.isTombstoned(ctx, id)
			if err != nil {
				return ListPage{}, err
			}
			if deleted {
				continue
			}
		}
		if len(page.Items) == opts.Limit {
			page.NextCursor = page.Items[len(page.Items)-1].ID
			break
		}
		m, sha, err := s.readManifest(ctx, id)
		if err == ErrNotFound {
			continue // A concurrent GC removed this checkpoint after listing.
		}
		if err != nil {
			return ListPage{}, err
		}
		var baseBytes int64
		if m.BaseArchive != nil {
			baseBytes = m.BaseArchive.Bytes
		}
		page.Items = append(page.Items, Summary{
			ID: id, Version: m.Version, ManifestSHA256: sha, ArchiveBytes: m.Archive.Bytes, BaseArchiveBytes: baseBytes,
			TotalBytes: m.Archive.Bytes + baseBytes, CreatedAt: obj.LastModified.UTC(),
			ParentCheckpointID: m.ParentCheckpointID,
		})
	}
	if err := s.countPagePins(ctx, page.Items); err != nil {
		return ListPage{}, err
	}
	return page, nil
}

// Seek directly to this page's pin directories. The slash is significant:
// directory order can differ from ID order when one ID prefixes another.
func (s *Store) countPagePins(ctx context.Context, items []Summary) error {
	if len(items) == 0 {
		return nil
	}
	byID := make(map[string]*Summary, len(items))
	first, last := items[0].ID+"/", items[0].ID+"/"
	for i := range items {
		id := items[i].ID
		dir := id + "/"
		first, last = min(first, dir), max(last, dir)
		byID[id] = &items[i]
	}
	prefix := s.prefix("pins")
	for obj, err := range s.listObjectsAfter(ctx, prefix, first, len(items)+1) {
		if err != nil {
			return err
		}
		path := strings.TrimPrefix(obj.Key, prefix)
		if path > last && !strings.HasPrefix(path, last) {
			break
		}
		id, _, err := parsePinPath(path)
		if err != nil {
			return err
		}
		if item := byID[id]; item != nil {
			item.PinnedCount++
			item.Pinned = true
		}
	}
	return nil
}

func (s *Store) Delete(ctx context.Context, id string) (Tombstone, error) {
	if !checkpointID.MatchString(id) {
		return Tombstone{}, ErrInvalid
	}
	deleted, err := s.isTombstoned(ctx, id)
	if err != nil {
		return Tombstone{}, err
	}
	if deleted {
		return Tombstone{}, ErrNotFound
	}
	_, sha, err := s.readManifest(ctx, id)
	if err != nil {
		return Tombstone{}, err
	}
	if err := s.checkUnpinned(ctx, id); err != nil {
		return Tombstone{}, err
	}
	tombstone := Tombstone{Version: lifecycleVersion, ID: id, ManifestSHA256: sha, DeletedAt: time.Now().UTC()}
	key := s.key("tombstones", id+".json")
	if err := s.putLifecycleJSON(ctx, key, tombstone, ""); err != nil {
		if err == ErrConflict {
			return Tombstone{}, ErrNotFound
		}
		return Tombstone{}, err
	}
	// A pin that succeeded before the tombstone was visible wins. A pin
	// written later must see the tombstone and roll itself back.
	if err := s.checkUnpinned(ctx, id); err != nil {
		return Tombstone{}, s.rollbackLifecycleWrite(ctx, key, err)
	}
	return tombstone, nil
}

func (s *Store) checkUnpinned(ctx context.Context, id string) error {
	for _, err := range s.listObjects(ctx, s.key("pins", id+"/")) {
		if err != nil {
			return err
		}
		return ErrPinned // Even an unreadable pin must block deletion.
	}
	return nil
}

func (s *Store) isTombstoned(ctx context.Context, id string) (bool, error) {
	return s.hasObject(ctx, s.key("tombstones", id+".json"))
}

func (s *Store) hasObject(ctx context.Context, key string) (bool, error) {
	_, err := s.client.StatObject(ctx, s.config.Bucket, key, minio.StatObjectOptions{})
	if err == nil {
		return true, nil
	}
	if err = safeError(ctx, err); err == ErrNotFound {
		return false, nil
	}
	return false, err
}

func (s *Store) listObjects(ctx context.Context, prefix string) iter.Seq2[minio.ObjectInfo, error] {
	return s.listObjectsAfter(ctx, prefix, "", 0)
}

func (s *Store) listObjectsAfter(ctx context.Context, prefix, after string, maxKeys int) iter.Seq2[minio.ObjectInfo, error] {
	return func(yield func(minio.ObjectInfo, error) bool) {
		opts := minio.ListObjectsOptions{Prefix: prefix, Recursive: true, MaxKeys: maxKeys}
		if after != "" {
			opts.StartAfter = prefix + after
		}
		ctx, cancel := context.WithCancel(ctx)
		objects := s.client.ListObjects(ctx, s.config.Bucket, opts)
		defer func() {
			// On early exit the SDK sends a final cancellation error. Drain
			// the channel even if a prefetched object filled its buffer.
			cancel()
			for range objects {
			}
		}()
		for obj := range objects {
			if obj.Err != nil {
				yield(minio.ObjectInfo{}, safeError(ctx, obj.Err))
				return
			}
			if !strings.HasPrefix(obj.Key, prefix) {
				yield(minio.ObjectInfo{}, ErrCorrupt)
				return
			}
			if obj.Key <= opts.StartAfter {
				continue // Some S3-compatible backends ignore StartAfter.
			}
			if !yield(obj, nil) {
				return
			}
		}
		if err := ctx.Err(); err != nil {
			yield(minio.ObjectInfo{}, err)
		}
	}
}

// GC needs only the checkpoint identities, not the SDK object metadata.
func (s *Store) listCheckpointObjectsForGC(ctx context.Context, kind, suffix string, report *GCReport) ([]string, error) {
	prefix := s.prefix(kind)
	var ids []string
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		id, found := strings.CutSuffix(strings.TrimPrefix(obj.Key, prefix), suffix)
		if !found || !checkpointID.MatchString(id) {
			report.skipMalformedKey(ctx, kind)
			continue
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (s *Store) listPinsForGC(ctx context.Context, report *GCReport) (map[string]int, map[gcPinRef]int, error) {
	prefix := s.prefix("pins")
	counts := make(map[string]int)
	primaries := make(map[gcPinRef]int)
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, nil, err
		}
		path := strings.TrimPrefix(obj.Key, prefix)
		id, sandbox, err := parsePinPath(path)
		if err != nil {
			report.skipMalformedKey(ctx, "pins")
			id, _, _ = strings.Cut(path, "/")
			if !checkpointID.MatchString(id) {
				continue
			}
		} else {
			primaries[gcPinRef{id, sandbox}] = 0
		}
		// Existence alone protects the checkpoint, even when its pin is malformed.
		counts[id]++
	}
	return counts, primaries, nil
}

func (s *Store) putLifecycleJSON(ctx context.Context, key string, value any, matchETag string) error {
	_, err := s.putLifecycleJSONWithETag(ctx, key, value, matchETag)
	return err
}

func (s *Store) putLifecycleJSONWithETag(ctx context.Context, key string, value any, matchETag string) (string, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxLifecycleBytes {
		return "", ErrInvalid
	}
	return s.putLifecycleBytes(ctx, key, data, matchETag)
}

func (s *Store) putLifecycleBytes(ctx context.Context, key string, data []byte, matchETag string) (string, error) {
	opts := minio.PutObjectOptions{ContentType: "application/json", DisableMultipart: true}
	if matchETag == "" {
		opts.SetMatchETagExcept("*")
	} else {
		opts.SetMatchETag(matchETag)
	}
	info, err := s.client.PutObject(ctx, s.config.Bucket, key, bytes.NewReader(data), int64(len(data)), opts)
	if err == nil {
		return strings.Trim(info.ETag, `"`), nil
	}
	response := minio.ToErrorResponse(err)
	if response.StatusCode == 412 || response.Code == "PreconditionFailed" {
		return "", ErrConflict
	}
	return "", safeError(ctx, err)
}

func (s *Store) removeLifecycleObjectIfMatch(ctx context.Context, key, etag string) (bool, error) {
	if !validETag(etag) {
		return false, nil
	}
	return s.removeLifecycleObject(context.WithValue(ctx, gcDeleteETag{}, etag), key)
}

func (s *Store) removeLifecycleObject(ctx context.Context, key string) (bool, error) {
	err := s.client.RemoveObject(ctx, s.config.Bucket, key, minio.RemoveObjectOptions{})
	if err == nil {
		return true, nil
	}
	if ctx.Value(gcDeleteETag{}) != nil {
		response := minio.ToErrorResponse(err)
		if response.StatusCode == 412 || response.Code == "PreconditionFailed" {
			return false, nil
		}
	}
	if err = safeError(ctx, err); err == ErrNotFound {
		return false, nil
	}
	return false, err
}

func (s *Store) rollbackLifecycleWrite(ctx context.Context, key string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if _, err := s.removeLifecycleObject(ctx, key); err != nil {
		cause = errors.Join(cause, err)
	}
	return cause
}

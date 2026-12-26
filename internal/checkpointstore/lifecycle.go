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
		sha256Hex.MatchString(pin.ManifestSHA256) && pin.NodeID != "" && !pin.PinnedAt.IsZero() &&
		(pin.AdoptedFrom == "" || pin.AdoptedFrom != pin.SandboxID && pinSandboxID.MatchString(pin.AdoptedFrom))
}

func (s *Store) PutPin(ctx context.Context, pin Pin) error {
	if !validPin(pin) || len(pin.NodeID) > maxLifecycleBytes {
		return ErrInvalid
	}
	key := s.key("pins", pinPath(pin.CheckpointID, pin.SandboxID))
	err := s.putLifecycleJSON(ctx, key, pin, "")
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
	} else if err != nil {
		return err
	}
	deleted, err := s.isTombstoned(ctx, pin.CheckpointID)
	if err != nil {
		return err
	}
	if deleted {
		if created {
			return s.rollbackLifecycleWrite(ctx, key, ErrConflict)
		}
		return ErrConflict
	}
	return nil
}

func (s *Store) DeletePin(ctx context.Context, id, sandbox string) error {
	if !checkpointID.MatchString(id) || !pinSandboxID.MatchString(sandbox) {
		return ErrInvalid
	}
	_, err := s.removeLifecycleObject(ctx, s.key("pins", pinPath(id, sandbox)))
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

func (s *Store) scanPins(ctx context.Context, prefix string) iter.Seq2[Pin, error] {
	return func(yield func(Pin, error) bool) {
		root := s.prefix("pins")
		for obj, err := range s.listObjects(ctx, prefix) {
			if err != nil {
				yield(Pin{}, err)
				return
			}
			id, sandbox, err := parsePinPath(strings.TrimPrefix(obj.Key, root))
			if err != nil {
				yield(Pin{}, err)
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
		pins = append(pins, pin)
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

// ListNodePins makes one ordered pass over pins/. Only matching groups need
// a manifest lookup; unrelated archives and private fork specs are not read.
func (s *Store) ListNodePins(ctx context.Context, nodeID string) ([]NodePin, error) {
	if nodeID == "" {
		return nil, ErrInvalid
	}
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
		m, sha, err := s.readManifest(ctx, id)
		if err != nil {
			return err
		}
		for _, pin := range group {
			if pin.ManifestSHA256 != sha {
				return ErrConflict
			}
			if pin.NodeID == nodeID {
				result = append(result, NodePin{Pin: pin, ManifestVersion: m.Version, ParentCheckpointID: m.ParentCheckpointID, Peers: group})
			}
		}
		return nil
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
		group = append(group, pin)
		matches = matches || pin.NodeID == nodeID
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) readPin(ctx context.Context, key, id, sandbox string) (Pin, error) {
	var pin Pin
	data, err := s.readObject(ctx, key, maxLifecycleBytes)
	if err != nil {
		return pin, err
	}
	if decodeStrict(data, &pin) != nil || !validPin(pin) || pin.CheckpointID != id || pin.SandboxID != sandbox {
		return Pin{}, ErrCorrupt
	}
	return pin, nil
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

func (s *Store) countPinsForGC(ctx context.Context, report *GCReport) (map[string]int, error) {
	prefix := s.prefix("pins")
	counts := make(map[string]int)
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		path := strings.TrimPrefix(obj.Key, prefix)
		id, _, err := parsePinPath(path)
		if err != nil {
			report.skipMalformedKey(ctx, "pins")
			id, _, _ = strings.Cut(path, "/")
			if !checkpointID.MatchString(id) {
				continue
			}
		}
		// Existence alone protects the checkpoint, even when its pin is malformed.
		counts[id]++
	}
	return counts, nil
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

func (s *Store) removeLifecycleObject(ctx context.Context, key string) (bool, error) {
	err := s.client.RemoveObject(ctx, s.config.Bucket, key, minio.RemoveObjectOptions{})
	if err == nil {
		return true, nil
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
		return errors.Join(cause, err)
	}
	return cause
}

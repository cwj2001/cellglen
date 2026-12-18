package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"regexp"
	"sort"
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
	return pin.Version == lifecycleVersion && checkpointID.MatchString(pin.CheckpointID) && pinSandboxID.MatchString(pin.SandboxID) && sha256Hex.MatchString(pin.ManifestSHA256) && pin.NodeID != "" && !pin.PinnedAt.IsZero()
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
		if current.ManifestSHA256 != pin.ManifestSHA256 {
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

func (s *Store) ListPins(ctx context.Context, id string) ([]Pin, error) {
	if !checkpointID.MatchString(id) {
		return nil, ErrInvalid
	}
	prefix := s.key("pins", id+"/")
	var pins []Pin
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		name, found := strings.CutSuffix(strings.TrimPrefix(obj.Key, prefix), ".json")
		if !found || !pinSandboxID.MatchString(name) {
			return nil, ErrCorrupt
		}
		pin, err := s.readPin(ctx, obj.Key, id, name)
		if err == ErrNotFound {
			continue // The pin was removed after listing.
		}
		if err != nil {
			return nil, err
		}
		pins = append(pins, pin)
	}
	return pins, nil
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
	manifests, err := s.listCheckpointObjects(ctx, "manifests", "")
	if err != nil {
		return ListPage{}, err
	}
	tombstones, err := s.listCheckpointObjects(ctx, "tombstones", ".json")
	if err != nil {
		return ListPage{}, err
	}
	pins, err := s.countPins(ctx)
	if err != nil {
		return ListPage{}, err
	}
	ids := make([]string, 0, len(manifests))
	for id := range manifests {
		if _, deleted := tombstones[id]; !deleted && id > opts.Cursor {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	page := ListPage{Items: make([]Summary, 0, min(opts.Limit, len(ids)))}
	for _, id := range ids {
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
			TotalBytes: m.Archive.Bytes + baseBytes, CreatedAt: manifests[id],
			ParentCheckpointID: m.ParentCheckpointID, PinnedCount: pins[id], Pinned: pins[id] > 0,
		})
	}
	return page, nil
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
	return func(yield func(minio.ObjectInfo, error) bool) {
		// Callers can stop at the first match or invalid entry. Cancel the SDK's
		// producer if there are unconsumed objects or pages.
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		for obj := range s.client.ListObjects(ctx, s.config.Bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
			if obj.Err != nil {
				yield(minio.ObjectInfo{}, safeError(ctx, obj.Err))
				return
			}
			if !strings.HasPrefix(obj.Key, prefix) {
				yield(minio.ObjectInfo{}, ErrCorrupt)
				return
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

// Keep only the identity and creation timestamp from each listing, not the
// complete SDK object metadata for every checkpoint in the bucket.
func (s *Store) listCheckpointObjects(ctx context.Context, kind, suffix string) (map[string]time.Time, error) {
	prefix := s.prefix(kind)
	objects := make(map[string]time.Time)
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		id, found := strings.CutSuffix(strings.TrimPrefix(obj.Key, prefix), suffix)
		if !found || !checkpointID.MatchString(id) {
			return nil, ErrCorrupt
		}
		objects[id] = obj.LastModified.UTC()
	}
	return objects, nil
}

func (s *Store) countPins(ctx context.Context) (map[string]int, error) {
	prefix := s.prefix("pins")
	counts := make(map[string]int)
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		id, name, split := strings.Cut(strings.TrimPrefix(obj.Key, prefix), "/")
		sandbox, found := strings.CutSuffix(name, ".json")
		if !split || !found || !checkpointID.MatchString(id) || !pinSandboxID.MatchString(sandbox) {
			return nil, ErrCorrupt
		}
		// Existence alone protects the checkpoint, even if the pin payload is corrupt.
		counts[id]++
	}
	return counts, nil
}

func (s *Store) putLifecycleJSON(ctx context.Context, key string, value any, matchETag string) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxLifecycleBytes {
		return ErrInvalid
	}
	opts := minio.PutObjectOptions{ContentType: "application/json", DisableMultipart: true}
	if matchETag == "" {
		opts.SetMatchETagExcept("*")
	} else {
		opts.SetMatchETag(matchETag)
	}
	_, err = s.client.PutObject(ctx, s.config.Bucket, key, bytes.NewReader(data), int64(len(data)), opts)
	if err == nil {
		return nil
	}
	response := minio.ToErrorResponse(err)
	if response.StatusCode == 412 || response.Code == "PreconditionFailed" {
		return ErrConflict
	}
	return safeError(ctx, err)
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

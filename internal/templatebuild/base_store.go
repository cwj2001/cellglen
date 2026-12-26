package templatebuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

// ErrBaseCorrupt indicates a missing, replaced or altered base image.
var ErrBaseCorrupt = errors.New("corrupt shared base image")

// BaseRecord identifies an immutable image. ID is its lowercase SHA-256 digest.
type BaseRecord struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Inode  uint64 `json:"inode"`
}

// BaseStore manages shared read-only images and their persistent named pins.
type BaseStore struct {
	dir string
	mu  sync.Mutex
}

type storedBase struct {
	BaseRecord
	Holders map[string]bool `json:"holders"`
}

type baseIndex map[string]*storedBase

const (
	templateBuildPinKind   = "template-build"
	templateBuildPinPrefix = templateBuildPinKind + ":"
)

func buildBaseHolder(templateID, buildID string) string { return templateID + ":" + buildID }

// OpenBaseStore opens or creates the shared image directory.
func OpenBaseStore(dir string) (*BaseStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	s := &BaseStore{dir: root}
	if _, err := s.readIndex(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *BaseStore) readIndex() (baseIndex, error) {
	f, err := os.Open(filepath.Join(s.dir, "bases.json"))
	if errors.Is(err, os.ErrNotExist) {
		return make(baseIndex), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var bases baseIndex
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bases); err != nil {
		return nil, err
	}
	if bases == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid base index")
	}
	for id, b := range bases {
		if !bundleDigestOK(id) || b == nil || b.ID != id || b.SHA256 != id || b.Size < 0 || b.Inode == 0 || b.Holders == nil {
			return nil, fmt.Errorf("invalid base record %q", id)
		}
	}
	return bases, nil
}

func (s *BaseStore) withIndex(fn func(baseIndex) (changed bool, err error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	bases, err := s.readIndex()
	if err != nil {
		return err
	}
	changed, err := fn(bases)
	if !changed {
		return err
	}
	saveErr := writeBaseFile(filepath.Join(s.dir, "bases.json"), 0600, func(f *os.File) error {
		return json.NewEncoder(f).Encode(bases)
	})
	return errors.Join(err, saveErr, dir.Sync())
}

func writeBaseFile(path string, mode os.FileMode, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".base-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = write(f); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *BaseStore) imagePath(id string) string {
	return filepath.Join(s.dir, "base-"+id+".ext4")
}

func (bases baseIndex) lookup(id string) (*storedBase, error) {
	if !bundleDigestOK(id) {
		return nil, errors.New("invalid base ID")
	}
	if bases[id] == nil {
		return nil, fmt.Errorf("base %s: %w", id, os.ErrNotExist)
	}
	return bases[id], nil
}

// Path returns the host path of a registered base, without verifying its contents.
func (s *BaseStore) Path(baseID string) (string, error) {
	err := s.withIndex(func(bases baseIndex) (bool, error) {
		_, err := bases.lookup(baseID)
		return false, err
	})
	if err != nil {
		return "", err
	}
	return s.imagePath(baseID), nil
}

func streamBase(ctx context.Context, src *os.File, dst io.Writer) (string, int64, error) {
	h := sha256.New()
	var w io.Writer = h
	if dst != nil {
		w = io.MultiWriter(dst, h)
	}
	n, err := io.Copy(w, bundleContextReader{ctx, src})
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func (rec *BaseRecord) importFrom(ctx context.Context, src *os.File, path string) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return writeBaseFile(path, 0444, func(f *os.File) error {
		digest, n, err := streamBase(ctx, src, f)
		if err != nil {
			return err
		}
		if digest != rec.SHA256 || n != rec.Size {
			return errors.New("base source changed during import")
		}
		info, err := f.Stat()
		if err != nil {
			return err
		}
		rec.Inode = info.Sys().(*syscall.Stat_t).Ino
		return ctx.Err()
	})
}

// AcquireBase imports srcPath or verifies an existing copy. Pin it before use;
// acquisition alone does not retain the image against garbage collection.
func (s *BaseStore) AcquireBase(ctx context.Context, srcPath string) (BaseRecord, error) {
	rec, err := s.acquireBase(ctx, srcPath, "")
	if err != nil {
		return BaseRecord{}, err
	}
	return rec, nil
}

// With a pin, register the base and retain it in the same transaction so GC
// cannot collect it between import and the first use.
func (s *BaseStore) acquireBase(ctx context.Context, srcPath, pin string) (BaseRecord, error) {
	if err := ctx.Err(); err != nil {
		return BaseRecord{}, err
	}
	src, err := os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return BaseRecord{}, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return BaseRecord{}, err
	}
	if !info.Mode().IsRegular() {
		return BaseRecord{}, errors.New("base source is not a regular file")
	}
	id, size, err := streamBase(ctx, src, nil)
	if err != nil {
		return BaseRecord{}, err
	}
	rec := BaseRecord{ID: id, SHA256: id, Size: size}
	err = s.withIndex(func(bases baseIndex) (bool, error) {
		path := s.imagePath(id)
		if b := bases[id]; b != nil {
			rec = b.BaseRecord
			if err := verifyBaseFile(ctx, path, rec); err != nil || pin == "" || b.Holders[pin] {
				return false, err
			}
			b.Holders[pin] = true
			return true, nil
		}
		info, err := os.Lstat(path)
		switch {
		case err == nil:
			rec.Inode = info.Sys().(*syscall.Stat_t).Ino
			err = verifyBaseFile(ctx, path, rec)
		case errors.Is(err, os.ErrNotExist):
			err = rec.importFrom(ctx, src, path)
		}
		if err != nil {
			return false, err
		}
		b := &storedBase{BaseRecord: rec, Holders: make(map[string]bool)}
		if pin != "" {
			b.Holders[pin] = true
		}
		bases[id] = b
		return true, nil
	})
	return rec, err
}

func verifyBaseFile(ctx context.Context, path string, rec BaseRecord) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBaseCorrupt, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode() != 0444 || info.Size() != rec.Size || info.Sys().(*syscall.Stat_t).Ino != rec.Inode {
		return fmt.Errorf("%w: %s metadata mismatch", ErrBaseCorrupt, rec.ID)
	}
	digest, n, err := streamBase(ctx, f, nil)
	if err != nil {
		return err
	}
	if digest != rec.SHA256 || n != rec.Size {
		return fmt.Errorf("%w: %s content mismatch", ErrBaseCorrupt, rec.ID)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, after) || after.Mode() != info.Mode() || after.Size() != n || after.ModTime() != info.ModTime() {
		return fmt.Errorf("%w: %s changed during verification", ErrBaseCorrupt, rec.ID)
	}
	return ctx.Err()
}

// VerifyBaseIntegrity checks the recorded inode, size, permissions and digest.
func (s *BaseStore) VerifyBaseIntegrity(ctx context.Context, baseID string) error {
	return s.withIndex(func(bases baseIndex) (bool, error) {
		b, err := bases.lookup(baseID)
		if err != nil {
			return false, err
		}
		return false, verifyBaseFile(ctx, s.imagePath(baseID), b.BaseRecord)
	})
}

func (s *BaseStore) setPin(id, kind, holder string, pin bool) error {
	if holder == "" || !utf8.ValidString(holder) {
		return errors.New("invalid base holder")
	}
	key := kind + ":" + holder
	return s.withIndex(func(bases baseIndex) (bool, error) {
		b, err := bases.lookup(id)
		if !pin && errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil || b.Holders[key] == pin {
			return false, err
		}
		if pin {
			b.Holders[key] = true
		} else {
			delete(b.Holders, key)
		}
		return true, nil
	})
}

// PinTemplate retains a base for the named template.
func (s *BaseStore) PinTemplate(baseID, templateID string) error {
	return s.setPin(baseID, "template", templateID, true)
}

// UnpinTemplate releases the named template's pin, if present.
func (s *BaseStore) UnpinTemplate(baseID, templateID string) error {
	return s.setPin(baseID, "template", templateID, false)
}

func (s *BaseStore) requireBuildPin(baseID, holder string) error {
	return s.withIndex(func(bases baseIndex) (bool, error) {
		b, err := bases.lookup(baseID)
		if err == nil && !b.Holders[templateBuildPinPrefix+holder] {
			err = errors.New("shared base is not pinned by this template build")
		}
		return false, err
	})
}

// Older builders used the canonical template ID alone. Move that pin while
// deletion holds the namespace lease, before the ID can be reused.
func (s *BaseStore) adoptLegacyTemplatePin(templateID, holder string) error {
	from, to := "template:"+templateID, templateBuildPinPrefix+holder
	return s.withIndex(func(bases baseIndex) (bool, error) {
		changed := false
		for _, b := range bases {
			if b.Holders[from] {
				delete(b.Holders, from)
				b.Holders[to] = true
				changed = true
			}
		}
		return changed, nil
	})
}

func (s *BaseStore) buildPins(templateID string) (map[string]struct{}, error) {
	var pins map[string]struct{}
	err := s.withIndex(func(bases baseIndex) (bool, error) {
		for _, b := range bases {
			for key := range b.Holders {
				holder, managed := strings.CutPrefix(key, templateBuildPinPrefix)
				if !managed {
					continue
				}
				id, build, ok := strings.Cut(holder, ":")
				if !ok || !ValidTemplateID(id) || !ValidBuildID(build) || templateID != "" && id != templateID {
					continue
				}
				if pins == nil {
					pins = make(map[string]struct{})
				}
				pins[key] = struct{}{}
			}
		}
		return false, nil
	})
	return pins, err
}

// The caller holds the exclusive builder workspace lease. Unscoped legacy
// pins require an exact workspace witness; a shared base can also have
// independent template, snapshot, and live builder owners.
func (s *BaseStore) clearBuilderPins(scope string, legacy map[string]struct{}) error {
	prefix := templateBuildPinPrefix + scope
	return s.withIndex(func(bases baseIndex) (bool, error) {
		changed := false
		for _, b := range bases {
			for key := range b.Holders {
				if _, matched := legacy[key]; matched || strings.HasPrefix(key, prefix) {
					delete(b.Holders, key)
					changed = true
				}
			}
		}
		return changed, nil
	})
}

func (s *BaseStore) clearPins(pins map[string]struct{}) error {
	if len(pins) == 0 {
		return nil
	}
	return s.withIndex(func(bases baseIndex) (bool, error) {
		changed := false
		for _, b := range bases {
			for key := range pins {
				if b.Holders[key] {
					delete(b.Holders, key)
					changed = true
				}
			}
		}
		return changed, nil
	})
}

// PinSnapshot retains a base independently of its originating template.
func (s *BaseStore) PinSnapshot(baseID, snapshotID string) error {
	return s.setPin(baseID, "snapshot", snapshotID, true)
}

// UnpinSnapshot releases the named snapshot's pin, if present.
func (s *BaseStore) UnpinSnapshot(baseID, snapshotID string) error {
	return s.setPin(baseID, "snapshot", snapshotID, false)
}

// GCUnreferencedBases removes only unpinned images and returns their sorted IDs.
func (s *BaseStore) GCUnreferencedBases(ctx context.Context) ([]string, error) {
	var removed []string
	err := s.withIndex(func(bases baseIndex) (bool, error) {
		for id, b := range bases {
			if err := ctx.Err(); err != nil {
				return len(removed) != 0, err
			}
			if len(b.Holders) != 0 {
				continue
			}
			if err := syscall.Unlink(s.imagePath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return len(removed) != 0, err
			}
			delete(bases, id)
			removed = append(removed, id)
		}
		return len(removed) != 0, nil
	})
	slices.Sort(removed)
	return removed, err
}

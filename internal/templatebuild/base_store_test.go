package templatebuild

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func newBaseFixture(t *testing.T) (*BaseStore, string, BaseRecord, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenBaseStore(filepath.Join(dir, "images"))
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "os.ext4")
	if err := os.WriteFile(src, []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	rec, err := s.AcquireBase(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	path, err := s.Path(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s, src, rec, path
}

func TestBaseStoreAcquireAndDedup(t *testing.T) {
	s, src, rec, path := newBaseFixture(t)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("base")))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "base-"+digest+".ext4" || info.Mode() != 0444 || rec.ID != digest || rec.SHA256 != digest || rec.Size != 4 || rec.Inode != info.Sys().(*syscall.Stat_t).Ino {
		t.Fatalf("unexpected image %s (%s): %+v", path, info.Mode(), rec)
	}
	if err := s.VerifyBaseIntegrity(t.Context(), rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new!"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "base" {
		t.Fatalf("source change affected base: %q, %v", data, err)
	}
	other := filepath.Join(filepath.Dir(src), "duplicate")
	if err := os.WriteFile(other, []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.AcquireBase(t.Context(), other); err != nil || got != rec {
		t.Fatalf("dedup = %+v, %v; want %+v", got, err, rec)
	}
}

func TestBaseStoreUnregisteredImage(t *testing.T) {
	s, src, rec, path := newBaseFixture(t)
	if removed, err := s.GCUnreferencedBases(t.Context()); err != nil || !slices.Equal(removed, []string{rec.ID}) {
		t.Fatalf("GC: %v, %v", removed, err)
	}
	if err := os.WriteFile(path, []byte("evil"), 0444); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcquireBase(t.Context(), src); !errors.Is(err, ErrBaseCorrupt) {
		t.Fatalf("accepted or replaced corrupt unregistered image: %v", err)
	}
	if _, err := s.Path(rec.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("registered corrupt image: %v", err)
	}
}

func TestBaseStorePersistentPinsAndGC(t *testing.T) {
	s, src, rec, path := newBaseFixture(t)
	ctx := t.Context()
	gc := func(store *BaseStore, want ...string) {
		t.Helper()
		got, err := store.GCUnreferencedBases(ctx)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("GC = %v, %v; want %v", got, err, want)
		}
	}
	for range 2 {
		if err := s.PinTemplate(rec.ID, "shared"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(src, []byte("unused"), 0600); err != nil {
		t.Fatal(err)
	}
	unused, err := s.AcquireBase(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenBaseStore(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	gc(reopened, unused.ID)
	if err := reopened.VerifyBaseIntegrity(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := reopened.PinSnapshot(rec.ID, "shared"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.UnpinTemplate(rec.ID, "shared"); err != nil {
			t.Fatal(err)
		}
	}
	gc(s)
	if err := s.VerifyBaseIntegrity(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := reopened.UnpinSnapshot(rec.ID, "shared"); err != nil {
		t.Fatal(err)
	}
	gc(s, rec.ID)
	gc(reopened)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("collected image still present: %v", err)
	}
	if got, err := reopened.Path(rec.ID); !errors.Is(err, os.ErrNotExist) || got != "" {
		t.Fatalf("collected record: %q, %v", got, err)
	}
	if err := s.PinTemplate(rec.ID, "unknown"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pin unknown base: %v", err)
	}
}

func TestBaseStoreCorrupt(t *testing.T) {
	for _, change := range []string{"content", "size", "inode", "missing", "symlink"} {
		t.Run(change, func(t *testing.T) {
			s, src, rec, path := newBaseFixture(t)
			switch change {
			case "content", "size":
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
				data := "evil"
				if change == "size" {
					data = "base!"
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0444); err != nil {
					t.Fatal(err)
				}
			case "inode":
				if err := os.WriteFile(path+".new", []byte("base"), 0444); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
			case "missing", "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if change == "symlink" {
					if err := os.Symlink(src, path); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := s.VerifyBaseIntegrity(t.Context(), rec.ID); !errors.Is(err, ErrBaseCorrupt) {
				t.Fatalf("verify: %v", err)
			}
			if _, err := s.AcquireBase(t.Context(), src); !errors.Is(err, ErrBaseCorrupt) {
				t.Fatalf("reacquire: %v", err)
			}
		})
	}
}

func TestBaseStoreInvalidIDsAndCancellation(t *testing.T) {
	s, src, rec, _ := newBaseFixture(t)
	for _, id := range []string{"", "../" + rec.ID, "base-" + rec.ID, strings.ToUpper(rec.ID), rec.ID[:63], "g" + rec.ID[1:]} {
		if path, err := s.Path(id); err == nil || path != "" || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid path lookup %q = %q, %v", id, path, err)
		}
		if err := s.UnpinSnapshot(id, "snap"); err == nil {
			t.Fatalf("accepted invalid ID %q", id)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.AcquireBase(ctx, src); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire: %v", err)
	}
	if err := s.VerifyBaseIntegrity(ctx, rec.ID); !errors.Is(err, context.Canceled) {
		t.Fatalf("verify: %v", err)
	}
	if removed, err := s.GCUnreferencedBases(ctx); !errors.Is(err, context.Canceled) || len(removed) != 0 {
		t.Fatalf("GC: %v, %v", removed, err)
	}
	if err := s.VerifyBaseIntegrity(t.Context(), rec.ID); err != nil {
		t.Fatal(err)
	}
}

func TestBaseStoreConcurrentPinsAndAcquire(t *testing.T) {
	s, src, rec, path := newBaseFixture(t)
	other, err := OpenBaseStore(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PinSnapshot(rec.ID, "active"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		store := []*BaseStore{s, other}[i%2]
		wg.Go(func() {
			name := fmt.Sprintf("template-%d", i)
			if err := store.PinTemplate(rec.ID, name); err != nil {
				t.Error(err)
			}
			if got, err := store.AcquireBase(t.Context(), src); err != nil || got != rec {
				t.Errorf("concurrent acquire: %+v, %v", got, err)
			}
			if err := store.UnpinTemplate(rec.ID, name); err != nil {
				t.Error(err)
			}
			if removed, err := store.GCUnreferencedBases(t.Context()); err != nil || len(removed) != 0 {
				t.Errorf("GC with active snapshot: %v, %v", removed, err)
			}
		})
	}
	wg.Wait()
	if err := other.UnpinSnapshot(rec.ID, "active"); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.GCUnreferencedBases(t.Context()); err != nil || !slices.Equal(removed, []string{rec.ID}) {
		t.Fatalf("GC after release: %v, %v", removed, err)
	}
}

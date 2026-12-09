package checkpointstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveReaderOwnsOpaqueHeldInode(t *testing.T) {
	path := privateArchive(t, []byte("verified inode"))
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewArchiveReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, ok := reader.(interface{ Fd() uintptr }); ok {
		t.Fatal("opaque reader exposes descriptor")
	}
	if _, ok := reader.(interface{ Name() string }); ok {
		t.Fatal("opaque reader exposes path")
	}
	if err := os.Rename(path, path+".held"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(reader, 0, reader.Size()))
	if err != nil || !bytes.Equal(got, []byte("verified inode")) {
		t.Fatalf("held reader lost verified content: %q %v", got, err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadAt(make([]byte, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed reader remains usable: %v", err)
	}
}

func TestArchiveReaderRejectsRawCustodyViolations(t *testing.T) {
	for _, fault := range []string{"empty", "shared", "mode"} {
		t.Run(fault, func(t *testing.T) {
			data := []byte("private")
			if fault == "empty" {
				data = nil
			}
			path := privateArchive(t, data)
			if fault == "shared" {
				if err := os.Link(path, filepath.Join(filepath.Dir(path), "alias")); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "mode" {
				if err := os.Chmod(path, 0640); err != nil {
					t.Fatal(err)
				}
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			reader, err := NewArchiveReader(file)
			if reader != nil {
				reader.Close()
				t.Fatal("invalid raw inode became managed reader")
			}
			if !errors.Is(err, ErrPrivatePath) {
				t.Fatalf("custody failure misclassified: %v", err)
			}
		})
	}
}

func TestBundleReaderSurvivesLegacyOwnerClose(t *testing.T) {
	fixture := newS3Fixture(t)
	store := fixture.open(t)
	data := []byte("opaque materialized archive")
	receipt, err := store.Publish(context.Background(), "opaque-reader", privateArchive(t, data), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Materialize(context.Background(), receipt, privateDestination(t))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := bundle.OpenReader(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.NewSectionReader(reader, 0, reader.Size()))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("borrow was closed with owner: %v", err)
	}
	if _, err := bundle.OpenReader(context.Background()); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed owner lent new reader: %v", err)
	}
}

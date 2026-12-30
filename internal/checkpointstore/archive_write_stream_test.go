package checkpointstore

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestWriteExtentFromReadsExactlyOneExtent(t *testing.T) {
	var archive bytes.Buffer
	w, err := NewArchiveWriterWithWorkers(&archive, []byte(`{}`), 1, ArchiveMagicFull, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.BeginMember("state", SparsePageSize+3, ArchiveMemberModeReplace); err != nil {
		t.Fatal(err)
	}
	input := strings.NewReader("end-next-extent")
	if err := w.WriteExtentFrom(SparsePageSize, 3, input); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(input)
	if err != nil || string(rest) != "-next-extent" {
		t.Fatalf("remaining input = %q, %v", rest, err)
	}
	if err := w.EndMember(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWriteExtentFromRejectsShortStream(t *testing.T) {
	var archive bytes.Buffer
	w, err := NewArchiveWriterWithWorkers(&archive, []byte(`{}`), 1, ArchiveMagicDiff, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.BeginMember("state", SparsePageSize, ArchiveMemberModeOverlay); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteExtentFrom(0, SparsePageSize, strings.NewReader("short")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short extent returned %v, want ErrUnexpectedEOF", err)
	}
	if err := w.Close(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("closing incomplete archive returned %v, want ErrUnexpectedEOF", err)
	}
}

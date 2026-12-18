package checkpointstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

type codecArchiveReader struct{ *bytes.Reader }

func (codecArchiveReader) Close() error { return nil }

func codecReader(data []byte) ArchiveReader { return codecArchiveReader{bytes.NewReader(data)} }

func TestArchiveCodecSparseRoundTrip(t *testing.T) {
	const page = SparsePageSize
	const size = 4*page + 17
	baseDir, targetDir := t.TempDir(), t.TempDir()
	writeSparse := func(dir, name string, size int64, runs map[int64][]byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		f, err := os.Create(path)
		codecMust(t, err)
		defer f.Close()
		codecMust(t, f.Truncate(size))
		for off, data := range runs {
			_, err := f.WriteAt(data, off)
			codecMust(t, err)
		}
		codecMust(t, f.Sync())
		return path
	}
	baseImage := writeSparse(baseDir, "disk", size, map[int64][]byte{
		0: []byte("clear me"), page: []byte("unchanged"), 4 * page: []byte("clear the tail"),
	})
	targetImage := writeSparse(targetDir, "disk", size, map[int64][]byte{
		page: []byte("unchanged"), 2 * page: []byte("new data"),
	})
	baseState := writeSparse(baseDir, "state", 3*page, map[int64][]byte{0: []byte("discarded")})
	targetState := writeSparse(targetDir, "state", page+3, map[int64][]byte{page: []byte("new")})

	var full, diff bytes.Buffer
	descriptor := []byte(`{"child":true}`)
	codecMust(t, WriteFullArchive(t.Context(), &full, []byte(`{"child":false}`), []ArchiveSourceMember{
		{Name: "disk", Path: baseImage}, {Name: "state", Path: baseState},
	}))
	codecMust(t, WriteDiffArchiveFromFiles(t.Context(), &diff, descriptor, []DiffSourceMember{
		{Name: "disk", TargetPath: targetImage, BasePath: baseImage, Mode: ArchiveMemberModeOverlay},
		{Name: "state", TargetPath: targetState, Mode: ArchiveMemberModeReplace},
	}))
	for _, fromDir := range []bool{false, true} {
		name := "archive"
		if fromDir {
			name = "directory"
		}
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			opts := CoalesceOptions{
				MaxMemberBytes: size, ExpectedMembers: []string{"disk", "state"},
				ExpectedSizes: map[string]int64{"disk": size, "state": page + 3}, FileMode: 0644, WriteDescriptor: true,
			}
			var got []byte
			var err error
			if fromDir {
				got, err = CoalesceFromBaseDir(t.Context(), baseDir, codecReader(diff.Bytes()), out, opts)
			} else {
				got, err = CoalesceArchivesToDir(t.Context(), codecReader(full.Bytes()), codecReader(diff.Bytes()), out, opts)
			}
			codecMust(t, err)
			if !bytes.Equal(got, descriptor) {
				t.Fatalf("descriptor = %q, want %q", got, descriptor)
			}
			for _, member := range opts.ExpectedMembers {
				path := filepath.Join(out, member)
				want, err := os.ReadFile(filepath.Join(targetDir, member))
				codecMust(t, err)
				codecCheckFile(t, path, want, 0644)
			}
			codecCheckFile(t, filepath.Join(out, "descriptor.json"), descriptor, 0600)
			base, err := os.ReadFile(baseImage)
			codecMust(t, err)
			if !bytes.HasPrefix(base, []byte("clear me")) || string(base[4*page:4*page+14]) != "clear the tail" {
				t.Fatal("coalescing changed the base")
			}
		})
	}

	// The state size cap applies to the base as well as to the replacement.
	out := t.TempDir()
	_, err := CoalesceArchivesToDir(t.Context(), codecReader(full.Bytes()), codecReader(diff.Bytes()), out, CoalesceOptions{
		MemberLimits: map[string]int64{"state": 2 * page},
	})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("oversized base member: %v", err)
	}
	codecCheckOnly(t, out, "")
}

func TestReadArchiveEnvelopeBounds(t *testing.T) {
	for _, magic := range []string{ArchiveMagicFull, ArchiveMagicDiff} {
		desc := append([]byte(`{}`), bytes.Repeat([]byte{' '}, archiveMaxDescriptor-2)...)
		archive := codecEnvelope(magic, desc, uint64(len(desc)))
		gotMagic, gotDesc, offset, err := ReadArchiveEnvelope(t.Context(), codecReader(archive))
		codecMust(t, err)
		if gotMagic != magic || offset != int64(len(archive)) || !bytes.Equal(desc, gotDesc) {
			t.Fatalf("unexpected envelope at offset %d for magic %q", offset, gotMagic)
		}
	}
	for name, data := range map[string][]byte{
		"short header":     []byte(ArchiveMagicDiff),
		"unknown magic":    codecEnvelope("BADMAGIC", []byte(`{}`), 2),
		"empty descriptor": codecEnvelope(ArchiveMagicDiff, nil, 0),
		"oversized":        codecEnvelope(ArchiveMagicDiff, []byte(`{}`), archiveMaxDescriptor+1),
		"truncated":        codecEnvelope(ArchiveMagicDiff, []byte(`{}`), 3),
		"not JSON":         codecEnvelope(ArchiveMagicDiff, []byte(`{`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := ReadArchiveEnvelope(t.Context(), codecReader(data)); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("malformed envelope: %v", err)
			}
		})
	}
}

func TestCoalesceRejectsMalformedDiff(t *testing.T) {
	const page = SparsePageSize
	const size = 2*page + 1
	const replace = ArchiveMemberModeReplace
	valid := codecRawMember("one", size, replace, nil)
	second := codecRawMember("two", size, replace, nil)
	prefix := codecRawMember("one", size, replace, nil)
	prefix = prefix[:len(prefix)-16]
	for _, tc := range []struct {
		name  string
		plain []byte
		opts  CoalesceOptions
	}{
		{name: "no members", plain: codecPlain(0)},
		{name: "too many members", plain: codecPlain(17)},
		{name: "missing member", plain: codecPlain(1, valid), opts: CoalesceOptions{ExpectedMembers: []string{"one", "two"}}},
		{name: "duplicate member", plain: codecPlain(2, valid, valid)},
		{name: "out of order", plain: codecPlain(2, second, valid), opts: CoalesceOptions{ExpectedMembers: []string{"one", "two"}}},
		{name: "path traversal", plain: codecPlain(1, codecRawMember("../escape", size, replace, nil))},
		{name: "dot name", plain: codecPlain(1, codecRawMember(".", size, replace, nil))},
		{name: "backslash name", plain: codecPlain(1, codecRawMember(`outside\file`, size, replace, nil))},
		{name: "NUL name", plain: codecPlain(1, codecRawMember("one\x00suffix", size, replace, nil))},
		{name: "oversized name", plain: codecPlain(1, codecRawMember(string(bytes.Repeat([]byte{'a'}, 65)), size, replace, nil))},
		{name: "zero member size", plain: codecPlain(1, codecRawMember("one", 0, replace, nil))},
		{name: "unrepresentable size", plain: codecPlain(1, codecRawMember("one", ^uint64(0), replace, nil))},
		{name: "exceeds configured bound", plain: codecPlain(1, valid), opts: CoalesceOptions{MaxMemberBytes: 2 * page}},
		{name: "unexpected diff size", plain: codecPlain(1, valid), opts: CoalesceOptions{ExpectedSizes: map[string]int64{"one": 2 * page}}},
		{name: "unknown mode", plain: codecPlain(1, codecRawMember("one", size, 2, nil))},
		{name: "unaligned offset", plain: codecPlain(1, codecRawMember("one", size, replace, codecExtent(1, page, nil)))},
		{name: "unaligned non-tail length", plain: codecPlain(1, codecRawMember("one", size, replace, codecExtent(0, 1, nil)))},
		{name: "overlapping extents", plain: codecPlain(1, codecRawMember("one", size, replace,
			append(codecExtent(0, page, make([]byte, page)), codecExtent(0, page, nil)...)))},
		{name: "length overflow", plain: codecPlain(1, codecRawMember("one", size, replace, codecExtent(page, ^uint64(0), nil)))},
		{name: "invalid terminator", plain: codecPlain(1, append(bytes.Clone(prefix), codecExtent(ExtentEnd, 1, nil)...))},
		{name: "truncated payload", plain: append(binary.LittleEndian.AppendUint64(nil, 1), append(bytes.Clone(prefix), codecExtent(0, page, []byte{5})...)...)},
		{name: "missing terminator", plain: codecPlain(1, prefix)},
		{name: "missing archive end", plain: append(binary.LittleEndian.AppendUint64(nil, 1), valid...)},
		{name: "trailing decoded bytes", plain: append(codecPlain(1, valid), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := t.TempDir()
			codecMust(t, os.WriteFile(filepath.Join(out, "caller"), []byte("keep"), 0600))
			_, err := CoalesceFromBaseDir(t.Context(), t.TempDir(), codecReader(codecDiff(t, tc.plain)), out, tc.opts)
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("malformed diff: %v", err)
			}
			codecCheckOnly(t, out, "caller")
			codecCheckFile(t, filepath.Join(out, "caller"), []byte("keep"), 0600)
		})
	}
}

func TestCoalesceRejectsExtraOrTruncatedZstdFrames(t *testing.T) {
	archive := codecDiff(t, codecPlain(1, codecRawMember("one", 4, ArchiveMemberModeReplace, nil)))
	frame := archive[archiveEnvelopeBytes+2:]
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}
	for name, data := range map[string][]byte{
		"concatenated":    append(bytes.Clone(archive), frame...),
		"skippable after": append(bytes.Clone(archive), skippable...),
		"skippable first": append(append(bytes.Clone(archive[:archiveEnvelopeBytes+2]), skippable...), frame...),
		"trailing byte":   append(bytes.Clone(archive), 0),
		"short checksum":  archive[:len(archive)-1],
	} {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			_, err := CoalesceFromBaseDir(t.Context(), t.TempDir(), codecReader(data), out, CoalesceOptions{})
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("malformed frame: %v", err)
			}
			codecCheckOnly(t, out, "")
		})
	}
}

func TestCoalescePreservesExistingDestination(t *testing.T) {
	diff := codecDiff(t, codecPlain(1, codecRawMember("one", 1, ArchiveMemberModeReplace, nil)))
	for _, name := range []string{"one", "descriptor.json"} {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			prior := filepath.Join(out, name)
			codecMust(t, os.WriteFile(prior, []byte("caller file"), 0600))
			_, err := CoalesceFromBaseDir(t.Context(), t.TempDir(), codecReader(diff), out, CoalesceOptions{WriteDescriptor: true})
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("destination collision: %v", err)
			}
			codecCheckOnly(t, out, name)
			codecCheckFile(t, prior, []byte("caller file"), 0600)
		})
	}
}

func TestCoalesceRejectsWrongOverlayBase(t *testing.T) {
	diff := codecDiff(t, codecPlain(1, codecRawMember("one", 2, ArchiveMemberModeOverlay, nil)))
	baseDir, destDir := t.TempDir(), t.TempDir()
	base := filepath.Join(baseDir, "one")
	if _, err := CoalesceFromBaseDir(t.Context(), baseDir, codecReader(diff), destDir, CoalesceOptions{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing base file: %v", err)
	}
	codecMust(t, os.WriteFile(base, []byte{1}, 0600))
	baseArchive := new(bytes.Buffer)
	codecMust(t, WriteFullArchive(t.Context(), baseArchive, []byte(`{}`), []ArchiveSourceMember{{Name: "one", Path: base}}))
	if _, err := CoalesceArchivesToDir(t.Context(), codecReader(baseArchive.Bytes()), codecReader(diff), destDir, CoalesceOptions{}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong archive base size: %v", err)
	}
	if _, err := CoalesceFromBaseDir(t.Context(), baseDir, codecReader(diff), destDir, CoalesceOptions{}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong directory base size: %v", err)
	}
	codecCheckOnly(t, destDir, "")
	codecMust(t, os.Symlink(base, filepath.Join(destDir, "one")))
	if _, err := CoalesceFromBaseDir(t.Context(), destDir, codecReader(diff), baseDir, CoalesceOptions{}); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlink base file: %v", err)
	}
	codecCheckFile(t, base, []byte{1}, 0600)
}

func TestDiffArchiveWriterRejectsInvalidSequence(t *testing.T) {
	for name, try := range map[string]func(*DiffArchiveWriter) error{
		"invalid name":   func(w *DiffArchiveWriter) error { return w.BeginMember("../outside", 1, 0) },
		"invalid mode":   func(w *DiffArchiveWriter) error { return w.BeginMember("one", 1, 2) },
		"invalid offset": func(w *DiffArchiveWriter) error { return w.WriteExtent(1, []byte{1}) },
		"not finished":   func(w *DiffArchiveWriter) error { return w.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			w, err := NewDiffArchiveWriter(io.Discard, []byte(`{}`), 1)
			codecMust(t, err)
			if name == "invalid offset" {
				codecMust(t, w.BeginMember("one", 2, ArchiveMemberModeReplace))
			}
			if err := try(w); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid archive write: %v", err)
			}
			if err := w.Close(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid archive write committed: %v", err)
			}
		})
	}
}

func TestCloneFallbackRejectsUnsafeRangeBeforeTruncating(t *testing.T) {
	src, err := os.CreateTemp(t.TempDir(), "source")
	codecMust(t, err)
	defer src.Close()
	_, err = src.WriteString("source")
	codecMust(t, err)
	dst, err := os.CreateTemp(t.TempDir(), "dest")
	codecMust(t, err)
	defer dst.Close()
	_, err = dst.WriteString("keep")
	codecMust(t, err)
	unsupported := func(int, *unix.FileCloneRange) error { return unix.EINVAL }
	if err := CloneFileCoWWith(t.Context(), src, src, 6, unsupported); !errors.Is(err, ErrInvalid) {
		t.Fatalf("self clone: %v", err)
	}
	if err := CloneFileCoWWith(t.Context(), src, dst, 7, unsupported); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short source: %v", err)
	}
	codecCheckFile(t, src.Name(), []byte("source"), 0600)
	codecCheckFile(t, dst.Name(), []byte("keep"), 0600)
}

func TestArchiveCopyCanceledBeforeWriting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out, err := os.CreateTemp(t.TempDir(), "output")
	codecMust(t, err)
	defer out.Close()
	_, err = out.WriteString("keep")
	codecMust(t, err)
	if err := CopySparseExtents(ctx, nil, out, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled copy: %v", err)
	}
	codecCheckFile(t, out.Name(), []byte("keep"), 0600)
}

func codecEnvelope(magic string, descriptor []byte, length uint64) []byte {
	return append(binary.LittleEndian.AppendUint64([]byte(magic), length), descriptor...)
}

func codecPlain(count uint64, members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint64(nil, count)
	for _, member := range members {
		b = append(b, member...)
	}
	return binary.LittleEndian.AppendUint64(b, ArchiveEnd)
}

func codecRawMember(name string, size uint64, mode uint8, extents []byte) []byte {
	b := append(binary.LittleEndian.AppendUint64(nil, uint64(len(name))), name...)
	b = append(binary.LittleEndian.AppendUint64(b, size), mode)
	b = append(b, extents...)
	return append(b, codecExtent(ExtentEnd, 0, nil)...)
}

func codecExtent(offset, size uint64, payload []byte) []byte {
	return append(binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, offset), size), payload...)
}

func codecDiff(t *testing.T, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	out.Write(codecEnvelope(ArchiveMagicDiff, []byte(`{}`), 2))
	encoder, err := zstd.NewWriter(&out, zstd.WithEncoderConcurrency(1))
	codecMust(t, err)
	_, err = encoder.Write(plain)
	codecMust(t, err)
	codecMust(t, encoder.Close())
	return out.Bytes()
}

func codecMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func codecCheckOnly(t *testing.T, path, name string) {
	t.Helper()
	entries, err := os.ReadDir(path)
	codecMust(t, err)
	if name == "" && len(entries) != 0 || name != "" && (len(entries) != 1 || entries[0].Name() != name) {
		t.Fatalf("unexpected directory contents: %v", entries)
	}
}

func codecCheckFile(t *testing.T, path string, want []byte, mode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	codecMust(t, err)
	info, err := os.Stat(path)
	codecMust(t, err)
	if !bytes.Equal(got, want) || info.Mode().Perm() != mode {
		t.Fatalf("%s: size %d, mode %o; want size %d, mode %o and matching bytes", path, len(got), info.Mode().Perm(), len(want), mode)
	}
}

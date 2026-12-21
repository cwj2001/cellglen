// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLimitedOutputBuffer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limit  int64
		chunks []string
	}{
		{"below", 5, []string{"abc"}},
		{"exact", 5, []string{"ab", "cde", ""}},
		{"overflow", 5, []string{"abcdef"}},
		{"multiple", 7, []string{"ab", "cde", "fghij", "kl"}},
		{"zero", 0, []string{"", "a", "bc"}},
		{"negative", -3, []string{"abc"}},
		{"lazy allocation", math.MaxInt64, []string{"a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewLimitedOutputBuffer(tc.limit)
			limit := max(tc.limit, 0)
			if b.MaxBytes() != limit || cap(b.buf) != 0 {
				t.Fatalf("initial limit=%d capacity=%d", b.MaxBytes(), cap(b.buf))
			}
			var written string
			for _, chunk := range tc.chunks {
				n, err := b.Write([]byte(chunk))
				if n != len(chunk) || err != nil {
					t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
				}
				written += chunk
				want := written[:min(int64(len(written)), limit)]
				lost := int64(len(written) - len(want))
				data, truncated, dropped := b.Snapshot()
				if string(data) != want || truncated != (lost > 0) || dropped != lost || b.Truncated != truncated || b.DroppedBytes != dropped {
					t.Fatalf("after %q: snapshot = %q, %t, %d; want %q, %t, %d", written, data, truncated, dropped, want, lost > 0, lost)
				}
				if int64(cap(b.buf)) > limit || int64(cap(data)) > limit || b.Len() != len(want) {
					t.Fatalf("length=%d capacity=%d snapshot capacity=%d limit=%d", b.Len(), cap(b.buf), cap(data), limit)
				}
				if len(data) > 0 {
					data[0] = '!'
				}
				if b.String() != want || string(b.Bytes()) != want {
					t.Fatal("snapshot exposed mutable buffer storage")
				}
			}
		})
	}

	t.Run("concurrent writers", func(t *testing.T) {
		const workers, writes, limit = 8, 100, 1031
		b := NewLimitedOutputBuffer(limit)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for range writes {
					if n, err := b.Write([]byte("abcd")); n != 4 || err != nil {
						t.Errorf("Write = %d, %v", n, err)
					}
					data, truncated, dropped := b.Snapshot()
					if truncated != (dropped > 0) || (int64(len(data))+dropped)%4 != 0 {
						t.Errorf("inconsistent snapshot: len=%d truncated=%t dropped=%d", len(data), truncated, dropped)
					}
				}
			})
		}
		wg.Wait()
		if b.String() != strings.Repeat("abcd", workers*writes)[:limit] || !b.Truncated || b.DroppedBytes != workers*writes*4-limit {
			t.Fatalf("retained=%d truncated=%t dropped=%d", b.Len(), b.Truncated, b.DroppedBytes)
		}
	})
}

func TestLimitedOutputRunCommandWithLimits(t *testing.T) {
	t.Run("noisy success", func(t *testing.T) {
		const size = 2 << 20
		cmd := exec.Command("sh", "-c", fmt.Sprintf("head -c %d /dev/zero && head -c %d /dev/zero >&2", size, size))
		got, err := RunCommandWithLimits(t.Context(), cmd, OutputLimits{MaxStdoutBytes: 1024, MaxStderrBytes: 512})
		if err != nil || got.ExitCode != 0 || got.TimedOut {
			t.Fatalf("command failed: exit=%d timedOut=%t err=%v", got.ExitCode, got.TimedOut, err)
		}
		if len(got.Stdout) != 1024 || !got.StdoutTruncated || got.StdoutDroppedBytes != size-1024 ||
			len(got.Stderr) != 512 || !got.StderrTruncated || got.StderrDroppedBytes != size-512 {
			t.Fatalf("stdout kept/dropped=%d/%d, stderr kept/dropped=%d/%d", len(got.Stdout), got.StdoutDroppedBytes, len(got.Stderr), got.StderrDroppedBytes)
		}
	})

	t.Run("defaults", func(t *testing.T) {
		cmd := exec.Command("sh", "-c", "head -c 4194305 /dev/zero && printf ok >&2")
		got, err := RunCommandWithLimits(context.Background(), cmd, OutputLimits{})
		if err != nil || len(got.Stdout) != 4<<20 || got.StdoutDroppedBytes != 1 || !got.StdoutTruncated || string(got.Stderr) != "ok" || got.StderrTruncated {
			t.Fatalf("default capture: stdout=%d dropped=%d stderr=%q err=%v", len(got.Stdout), got.StdoutDroppedBytes, got.Stderr, err)
		}
		if _, err := RunCommandWithLimits(t.Context(), cmd, OutputLimits{}); err == nil {
			t.Fatal("accepted a previously started command")
		}
	})

	t.Run("nonzero exit", func(t *testing.T) {
		cmd := exec.Command("sh", "-c", "printf abcdef; printf failure >&2; exit 7")
		attr := &syscall.SysProcAttr{}
		cmd.SysProcAttr = attr
		got, err := RunCommandWithLimits(t.Context(), cmd, OutputLimits{MaxStdoutBytes: 3, MaxStderrBytes: 4})
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || got.ExitCode != 7 || got.TimedOut || cmd.SysProcAttr != attr || attr.Setpgid ||
			string(got.Stdout) != "abc" || !got.StdoutTruncated || got.StdoutDroppedBytes != 3 ||
			string(got.Stderr) != "fail" || !got.StderrTruncated || got.StderrDroppedBytes != 3 {
			t.Fatalf("result = %+v, err = %v", got, err)
		}
	})

	for _, cause := range []error{context.DeadlineExceeded, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			// Unlike stdout, this inherited pipe is not closed by WaitDelay.
			// EOF proves the grandchild was killed, not merely disconnected.
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cmd := exec.Command("sh", "-c", "(printf child; printf warning >&2; printf x >&3; exec sleep 5) & wait")
			cmd.ExtraFiles = []*os.File{w}
			ready := make(chan error, 1)
			go func() {
				_, err := io.ReadFull(r, make([]byte, 1))
				if cause == context.Canceled {
					cancel()
				}
				ready <- err
			}()
			start := time.Now()
			got, err := RunCommandWithLimits(ctx, cmd, OutputLimits{MaxStdoutBytes: 3, Timeout: 350 * time.Millisecond})
			_ = w.Close()
			if readyErr := <-ready; readyErr != nil {
				t.Fatalf("grandchild did not start: %v (command: %v)", readyErr, err)
			}
			if !errors.Is(err, cause) || got.TimedOut != (cause == context.DeadlineExceeded) || got.ExitCode != -1 ||
				string(got.Stdout) != "chi" || !got.StdoutTruncated || got.StdoutDroppedBytes != 2 || string(got.Stderr) != "warning" {
				t.Fatalf("result = %+v, err = %v", got, err)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("waited for grandchild instead of terminating its process group")
			}
			if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("grandchild still holds inherited pipe: %v", err)
			}
		})
	}

	t.Run("inherited pipes without an isolated group", func(t *testing.T) {
		// The caller opted out of group isolation. The grandchild keeps
		// stdout open until this test closes its input.
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()
		release := time.AfterFunc(3*time.Second, func() { _ = w.Close() })
		defer release.Stop()
		cmd := exec.Command("sh", "-c", "(printf ready; read line <&3) & wait")
		cmd.SysProcAttr = &syscall.SysProcAttr{}
		cmd.ExtraFiles = []*os.File{r}
		start := time.Now()
		got, err := RunCommandWithLimits(t.Context(), cmd, OutputLimits{Timeout: 300 * time.Millisecond})
		if !errors.Is(err, context.DeadlineExceeded) || !got.TimedOut || string(got.Stdout) != "ready" || time.Since(start) > 2*time.Second {
			t.Fatalf("inherited pipe not bounded: result = %+v, err = %v", got, err)
		}
	})

	t.Run("validation and start errors", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		cmd := exec.Command("true")
		for _, tc := range []struct {
			ctx    context.Context
			cmd    *exec.Cmd
			limits OutputLimits
		}{
			{nil, cmd, OutputLimits{}},
			{t.Context(), nil, OutputLimits{}},
			{ctx, cmd, OutputLimits{}},
			{t.Context(), cmd, OutputLimits{MaxStdoutBytes: -1}},
			{t.Context(), cmd, OutputLimits{MaxStderrBytes: -1}},
			{t.Context(), cmd, OutputLimits{Timeout: -1}},
			{t.Context(), exec.Command(filepath.Join(t.TempDir(), "missing")), OutputLimits{}},
		} {
			got, err := RunCommandWithLimits(tc.ctx, tc.cmd, tc.limits)
			if err == nil || got == nil || got.ExitCode != -1 || cmd.Process != nil {
				t.Fatalf("unexpected start: result = %+v, err = %v", got, err)
			}
		}
	})
}

func limitsTar(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range headers {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write(bytes.Repeat([]byte{'x'}, int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func requireTarAbsent(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %q to be absent, lstat: %v", p, err)
		}
	}
}

func TestExtractTarValidArchive(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "missing", "dest")
	data := limitsTar(t,
		tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o700},
		tar.Header{Name: "app/", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "./app//./bin/run", Typeflag: tar.TypeReg, Mode: 0o6751, Size: 5},
		tar.Header{Name: "app/bin/", Typeflag: tar.TypeDir, Mode: 0o7750},
		tar.Header{Name: "app/alias", Typeflag: tar.TypeSymlink, Linkname: "config"},
		tar.Header{Name: "app/config", Typeflag: tar.TypeSymlink, Linkname: "../shared/config.json"},
		tar.Header{Name: "shared/config.json", Size: 3},
	)
	limits := TarExtractLimits{MaxFiles: 7, MaxTotalBytes: 8, MaxFileBytes: 5, MaxPathDepth: 3}
	if err := ExtractTarArchive(bytes.NewReader(data), dest, limits); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"app/bin": 0o750, "app/bin/run": 0o751, "shared/config.json": 0o644} {
		st, err := os.Stat(filepath.Join(dest, name))
		if err != nil {
			t.Fatal(err)
		}
		if mode := st.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky); mode != want {
			t.Errorf("%s mode = %v, want %v", name, mode, want)
		}
	}
	if link, err := os.Readlink(filepath.Join(dest, "app/config")); err != nil || link != "../shared/config.json" {
		t.Fatalf("link = %q, err = %v", link, err)
	}
	for name, want := range map[string]string{"app/bin/run": "xxxxx", "app/alias": "xxx"} {
		if got, err := os.ReadFile(filepath.Join(dest, name)); err != nil || string(got) != want {
			t.Errorf("read %s = %q, %v", name, got, err)
		}
	}
}

func TestExtractTarPublishesCompleteReplacement(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "file")
	if err := os.WriteFile(name, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	mod := time.Unix(1700000000, 123456789)
	data := limitsTar(t, tar.Header{Name: "file", Size: 3, Mode: 0o750, ModTime: mod, Format: tar.FormatPAX})
	if err := ExtractTarArchive(bytes.NewReader(data), dir, TarExtractLimits{}); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(old); err != nil || string(got) != "original" {
		t.Fatalf("open destination changed: %q, %v", got, err)
	}
	if got, err := os.ReadFile(name); err != nil || string(got) != "xxx" {
		t.Fatalf("replacement: %q, %v", got, err)
	}
	if st, err := os.Stat(name); err != nil || st.Mode().Perm() != 0o750 || !st.ModTime().Equal(mod) {
		t.Fatalf("replacement metadata: %v, %v", st, err)
	}
}

func TestExtractTarBombLimits(t *testing.T) {
	first := tar.Header{Name: "first", Size: 4}
	extra := tar.Header{Name: "extra", Size: 4}
	for _, tc := range []struct {
		name    string
		limits  TarExtractLimits
		entries []tar.Header
	}{
		{"per file", TarExtractLimits{MaxFileBytes: 3}, []tar.Header{extra}},
		{"total", TarExtractLimits{MaxTotalBytes: 7}, []tar.Header{first, extra}},
		{"files", TarExtractLimits{MaxFiles: 1}, []tar.Header{first, extra}},
		{"directories and symlinks count", TarExtractLimits{MaxFiles: 2}, []tar.Header{
			{Name: "dir", Typeflag: tar.TypeDir}, {Name: "alias", Typeflag: tar.TypeSymlink, Linkname: "dir"}, extra,
		}},
		{"depth", TarExtractLimits{MaxPathDepth: 2}, []tar.Header{{Name: "extra/sub/file"}}},
		{"default depth", TarExtractLimits{}, []tar.Header{{Name: "extra/" + strings.Repeat("sub/", 31) + "file"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			if err := ExtractTarArchive(bytes.NewReader(limitsTar(t, tc.entries...)), dest, tc.limits); err == nil {
				t.Fatal("archive exceeded limit without error")
			}
			requireTarAbsent(t, filepath.Join(dest, "extra"))
			if tc.entries[0].Name == "first" {
				if data, err := os.ReadFile(filepath.Join(dest, "first")); err != nil || string(data) != "xxxx" {
					t.Fatalf("first file = %q, %v", data, err)
				}
			}
		})
	}

	t.Run("truncated payload", func(t *testing.T) {
		dest := t.TempDir()
		data := limitsTar(t, extra)[:512+2]
		if err := ExtractTarArchive(bytes.NewReader(data), dest, TarExtractLimits{}); err == nil {
			t.Fatal("accepted a partial file")
		}
		requireTarAbsent(t, filepath.Join(dest, "extra"))
	})

	t.Run("raw PAX stream", func(t *testing.T) {
		// Repeat only the extended header and its padded payload. Next skips
		// these records without exposing a single countable entry.
		data := limitsTar(t, tar.Header{Name: "extra", Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": "metadata"}})
		pax := data[:len(data)-3*512]
		const budget = (2 << 20) + (64 << 10) + 1024
		bomb := bytes.NewReader(bytes.Repeat(pax, budget/len(pax)+1))
		dest := t.TempDir()
		if err := ExtractTarArchive(bomb, dest, TarExtractLimits{MaxFiles: 1, MaxTotalBytes: 1024}); err == nil {
			t.Fatal("accepted oversized metadata stream")
		}
		if n := bomb.Size() - int64(bomb.Len()); n > budget {
			t.Fatalf("read %d raw bytes, budget %d", n, budget)
		}
		requireTarAbsent(t, filepath.Join(dest, "extra"))
	})

	t.Run("invalid input", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "dest")
		for _, limits := range []TarExtractLimits{{MaxFiles: -1}, {MaxFileBytes: -1}, {MaxTotalBytes: -1}, {MaxPathDepth: -1}} {
			if err := ExtractTarArchive(bytes.NewReader(nil), dest, limits); err == nil {
				t.Errorf("accepted negative limits: %+v", limits)
			}
		}
		if ExtractTarArchive(nil, dest, TarExtractLimits{}) == nil || ExtractTarArchive(bytes.NewReader(nil), "", TarExtractLimits{}) == nil {
			t.Fatal("accepted missing reader or destination")
		}
		requireTarAbsent(t, dest)
	})
}

func TestExtractTarPathTraversalAndAbsolute(t *testing.T) {
	base := t.TempDir()
	dest := filepath.Join(base, "parent", "dest")
	for _, name := range []string{"../../etc/passwd", "sub/../../etc/passwd", "a/../b", "/etc/passwd", `..\etc\passwd`, filepath.Join(base, "outside"), "", ".", "a\x00b"} {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			var data []byte
			if strings.ContainsRune(name, 0) {
				// The writer refuses NULs. Corrupt a valid, length-prefixed PAX path.
				data = limitsTar(t, tar.Header{Name: "aXb", Format: tar.FormatPAX, PAXRecords: map[string]string{"path": "aXb"}})
				i := bytes.Index(data, []byte("path=aXb"))
				if i < 0 {
					t.Fatal("missing PAX path")
				}
				data[i+len("path=a")] = 0
			} else {
				data = limitsTar(t, tar.Header{Name: name, Size: 1})
			}
			if err := ExtractTarArchive(bytes.NewReader(data), dest, TarExtractLimits{}); err == nil {
				t.Fatalf("accepted path %q", name)
			}
			if entries, err := os.ReadDir(dest); err != nil || len(entries) != 0 {
				t.Fatalf("unexpected destination contents: %v, %v", entries, err)
			}
			requireTarAbsent(t, filepath.Join(base, "etc"), filepath.Join(base, "parent/etc"), filepath.Join(base, "outside"))
		})
	}
}

func TestExtractTarSymlinkEscapeAndO_NOFOLLOW(t *testing.T) {
	link := func(name, target string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
	}
	for _, tc := range []struct {
		name    string
		entries []tar.Header
	}{
		{"escape", []tar.Header{link("bad", "../../etc/passwd")}},
		{"absolute", []tar.Header{link("bad", "/etc/passwd")}},
		{"outside", []tar.Header{link("bad", "../outside/file")}},
		{"bounce back", []tar.Header{link("bad", "../dest/file")}},
		{"empty", []tar.Header{link("bad", "")}},
		{"backslash", []tar.Header{link("bad", `..\outside`)}},
		{"archive parent", []tar.Header{link("dir_link", "."), {Name: "dir_link/written", Size: 1}}},
		{"existing parent", []tar.Header{{Name: "external/written", Size: 1}}},
		{"existing directory leaf", []tar.Header{{Name: "external", Typeflag: tar.TypeDir}}},
		{"existing file leaf", []tar.Header{{Name: "leaf", Size: 1}}},
		{"existing hardlink", []tar.Header{{Name: "hard", Size: 1}}},
		{"existing symlink leaf", []tar.Header{link("leaf", "safe")}},
		{"existing chain", []tar.Header{link("bad", "external/file")}},
		{"forward chain", []tar.Header{link("bad", "dir/up/../outside/file"), link("dir/up", "..")}},
		{"reverse chain", []tar.Header{link("dir/up", ".."), link("bad", "dir/up/../outside/file")}},
		{"cycle", []tar.Header{link("bad", "other"), link("other", "bad")}},
		{"non-directory parent", []tar.Header{{Name: "file", Size: 1}, {Name: "file/written", Size: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dest, outside := filepath.Join(base, "dest"), filepath.Join(base, "outside")
			for _, dir := range []string{dest, outside} {
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(outside, "file")
			if err := os.WriteFile(file, []byte("untouched"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../outside", filepath.Join(dest, "external")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(file, filepath.Join(dest, "leaf")); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(file, filepath.Join(dest, "hard")); err != nil {
				t.Fatal(err)
			}
			if err := ExtractTarArchive(bytes.NewReader(limitsTar(t, tc.entries...)), dest, TarExtractLimits{}); err == nil {
				t.Fatal("accepted unsafe archive")
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != "untouched" {
				t.Fatalf("outside file changed: %q, %v", data, err)
			}
			if target, err := os.Readlink(filepath.Join(dest, "leaf")); err != nil || target != file {
				t.Fatalf("existing leaf changed: %q, %v", target, err)
			}
			requireTarAbsent(t, filepath.Join(dest, "bad"), filepath.Join(dest, "written"), filepath.Join(outside, "written"))
		})
	}

	t.Run("destination symlink", func(t *testing.T) {
		outside := t.TempDir()
		dest := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(outside, dest); err != nil {
			t.Fatal(err)
		}
		data := limitsTar(t, tar.Header{Name: "written", Size: 1})
		if err := ExtractTarArchive(bytes.NewReader(data), dest+"/", TarExtractLimits{}); err == nil {
			t.Fatal("accepted destination symlink")
		}
		requireTarAbsent(t, filepath.Join(outside, "written"))
	})
}

func TestExtractTarRejectSpecialEntries(t *testing.T) {
	for _, kind := range []byte{tar.TypeLink, tar.TypeFifo, tar.TypeChar, tar.TypeBlock, tar.TypeGNUSparse, '?'} {
		t.Run(fmt.Sprintf("type %c", kind), func(t *testing.T) {
			h := tar.Header{Name: "special", Typeflag: kind, Format: tar.FormatGNU}
			if kind == tar.TypeLink {
				h.Linkname = "regular"
			}
			dest := t.TempDir()
			data := limitsTar(t, tar.Header{Name: "regular", Size: 1}, h)
			if err := ExtractTarArchive(bytes.NewReader(data), dest, TarExtractLimits{}); err == nil {
				t.Fatalf("accepted type %q", kind)
			}
			requireTarAbsent(t, filepath.Join(dest, "special"))
		})
	}
}

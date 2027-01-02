package templatebuild

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func encodeTestBuildLogs(t *testing.T, templateID, buildID string, lines ...string) []byte {
	t.Helper()
	times := make([]time.Time, len(lines))
	for i := range times {
		times[i] = time.Unix(int64(i), 123).UTC()
	}
	data, err := encodeStoredBuildLogs(storedBuildLogs{
		Schema: buildLogsSchema, TemplateID: templateID, BuildID: buildID,
		Logs: lines, LogTimes: times,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestStoredBuildLogsUTF8AndJSONEscaping(t *testing.T) {
	ascii := strings.Repeat("a", maxBuildLogBytes-1)
	splitRune := truncateUTF8Bytes(ascii+"é世", maxBuildLogBytes)
	if splitRune != ascii {
		t.Fatalf("split UTF-8 rune was retained: %d bytes", len(splitRune))
	}
	invalid := truncateUTF8Bytes(strings.Repeat("b", maxBuildLogBytes-3)+"\xff世", maxBuildLogBytes)
	if len(invalid) != maxBuildLogBytes || !utf8.ValidString(invalid) || !strings.HasSuffix(invalid, "\ufffd") {
		t.Fatalf("invalid UTF-8 was not safely replaced: %d bytes", len(invalid))
	}
	escaped := "é中文<>&\x00\t\n\b\r\f\"\\\u2028\u2029"
	want := []string{splitRune, invalid, escaped}
	data := encodeTestBuildLogs(t, artifactTestTemplate, artifactTestBuild, want...)
	if !bytes.Contains(data, []byte(`é中文<>&\u0000\t\n\b\r\f\"\\\u2028\u2029`)) {
		t.Fatal("build-log wire format did not preserve UTF-8 and escape JSON controls")
	}
	snap, err := decodeStoredBuildLogs(t.Context(), bytes.NewReader(data), artifactTestTemplate, artifactTestBuild)
	if err != nil {
		t.Fatal(err)
	}
	if snap.LogOffset != 0 || !slices.Equal(snap.Logs, want) || len(snap.LogTimes) != len(want) {
		t.Fatal("build logs changed during JSON round trip")
	}
	for i, at := range snap.LogTimes {
		if !at.Equal(time.Unix(int64(i), 123)) {
			t.Fatalf("timestamp %d changed: %v", i, at)
		}
	}
}

func TestStoredBuildLogsBudgetKeepsNewestSuffix(t *testing.T) {
	snap := storedBuildLogs{
		Schema: buildLogsSchema, TemplateID: artifactTestTemplate, BuildID: artifactTestBuild,
		LogOffset: 129, Logs: make([]string, maxBuildLogLines), LogTimes: make([]time.Time, maxBuildLogLines),
	}
	line := strings.Repeat("\x00", maxBuildLogBytes)
	for i := range snap.Logs {
		snap.Logs[i] = line
		snap.LogTimes[i] = time.Unix(int64(i), 0).UTC()
	}
	snap.Logs[len(snap.Logs)-1] = "\x01" + line[1:]
	data, err := encodeStoredBuildLogs(snap)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > maxStoredBuildLogsBytes {
		t.Fatalf("encoded control-heavy ring used %d bytes", len(data))
	}
	got, err := decodeStoredBuildLogs(t.Context(), bytes.NewReader(data), snap.TemplateID, snap.BuildID)
	if err != nil {
		t.Fatal(err)
	}
	// Every byte in a line escapes as six, plus the timestamp, two pairs of
	// quotes, and two separators in the estimate for an entry.
	entryBytes := 6*maxBuildLogBytes + len("1970-01-01T00:00:00Z") + 6
	cut := maxBuildLogLines - (maxStoredBuildLogsBytes-512)/entryBytes
	if got.LogOffset != snap.LogOffset+cut || !slices.Equal(got.Logs, snap.Logs[cut:]) ||
		!slices.Equal(got.LogTimes, snap.LogTimes[cut:]) {
		t.Fatalf("encoded ring did not keep the newest aligned suffix: offset=%d, logs=%d", got.LogOffset, len(got.Logs))
	}
}

func TestDecodeStoredBuildLogsRejectsExcessCardinalityEarly(t *testing.T) {
	header := fmt.Sprintf(`{"schema":%q,"templateID":%q,"buildID":%q,"logOffset":1,`,
		buildLogsSchema, artifactTestTemplate, artifactTestBuild)
	const empty, stamp = `""`, `"2026-01-01T00:00:00Z"`
	for _, tc := range []struct {
		key, item, otherKey, otherItem string
	}{
		{"logs", empty, "logTimes", stamp},
		{"logTimes", stamp, "logs", empty},
	} {
		t.Run(tc.key, func(t *testing.T) {
			padding := strings.Repeat(" ", 1<<20)
			r := strings.NewReader(header + fmt.Sprintf(`%q:[`, tc.key) + strings.Repeat(tc.item+",", maxBuildLogLines) +
				tc.item + padding + fmt.Sprintf(`],%q:[`, tc.otherKey) + strings.Repeat(tc.otherItem+",", maxBuildLogLines) + tc.otherItem + `]}`)
			if _, err := decodeStoredBuildLogs(t.Context(), r, artifactTestTemplate, artifactTestBuild); err == nil {
				t.Fatalf("accepted %d elements in %s", maxBuildLogLines+1, tc.key)
			}
			if r.Len() < len(padding)/2 {
				t.Fatalf("decoder read past the array cardinality limit: %d unread bytes", r.Len())
			}
		})
	}
}

func TestDecodeStoredBuildLogsRejectsInvalidWire(t *testing.T) {
	header := fmt.Sprintf(`{"schema":%q,"templateID":%q,"buildID":%q`,
		buildLogsSchema, artifactTestTemplate, artifactTestBuild)
	const arrays = `,"logs":["one"],"logTimes":["2026-01-01T00:00:00Z"]}`
	valid := header + `,"logOffset":0` + arrays
	for _, tc := range []struct {
		name, wire string
	}{
		{"unknown", header + `,"extra":0,"logOffset":0` + arrays},
		{"duplicate", header + `,"logOffset":0,"log\u004fffset":1` + arrays},
		{"missing offset", header + arrays},
		{"marker without offset", header + `,"buildArgsRedacted":true` + arrays},
		{"duplicate marker", header + `,"logOffset":0,"buildArgsRedacted":false,"buildArgsRedacted":true` + arrays},
		{"null marker", header + `,"logOffset":0,"buildArgsRedacted":null` + arrays},
		{"string marker", header + `,"logOffset":0,"buildArgsRedacted":"true"` + arrays},
		{"schema", strings.Replace(valid, buildLogsSchema, "old-schema", 1)},
		{"template address", strings.Replace(valid, artifactTestTemplate, "other-template", 1)},
		{"build address", strings.Replace(valid, artifactTestBuild, "other-build", 1)},
		{"negative offset", header + `,"logOffset":-1` + arrays},
		{"overflowing end", fmt.Sprintf(`%s,"logOffset":%d%s`, header, math.MaxInt, arrays)},
		{"mismatched times", strings.Replace(valid, `["2026-01-01T00:00:00Z"]`, `[]`, 1)},
		{"invalid time", strings.Replace(valid, `2026-01-01T00:00:00Z`, `not-a-time`, 1)},
		{"non-string line", strings.Replace(valid, `["one"]`, `[null]`, 1)},
		{"oversized line", strings.Replace(valid, `one`, strings.Repeat(`\u0061`, maxBuildLogBytes+1), 1)},
		{"trailing value", valid + ` null`},
		{"oversized whitespace", valid + strings.Repeat(" ", maxStoredBuildLogsBytes-len(valid)+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeStoredBuildLogs(t.Context(), strings.NewReader(tc.wire), artifactTestTemplate, artifactTestBuild); err == nil {
				t.Fatal("invalid build-log wire format was accepted")
			}
		})
	}
	maxOffset := fmt.Sprintf(`%s,"logOffset":%d%s`, header, math.MaxInt-1, arrays)
	if snap, err := decodeStoredBuildLogs(t.Context(), strings.NewReader(maxOffset), artifactTestTemplate, artifactTestBuild); err != nil || snap.LogOffset != math.MaxInt-1 {
		t.Fatalf("largest safe log range was rejected: offset %d, error %v", snap.LogOffset, err)
	}
}

func assertBuildLogsBytes(t *testing.T, store artifactLogStore, templateID, buildID string, live, final []byte) {
	t.Helper()
	for _, tc := range []struct {
		name string
		get  func(context.Context, string, string) ([]byte, error)
		want []byte
	}{
		{"live", store.getLiveBuildLogs, live},
		{"final", store.getFinalBuildLogs, final},
	} {
		data, err := tc.get(t.Context(), templateID, buildID)
		if tc.want == nil {
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s build logs: want ErrNotFound, got %v", tc.name, err)
			}
		} else if err != nil || !bytes.Equal(data, tc.want) {
			t.Fatalf("%s build logs: got %d bytes, error %v; want %d bytes", tc.name, len(data), err, len(tc.want))
		}
	}
}

func putTestBuildLogs(t *testing.T, store artifactLogStore, templateID, buildID string, live, final []byte) {
	t.Helper()
	if err := store.putLiveBuildLogs(t.Context(), templateID, buildID, live); err != nil {
		t.Fatal(err)
	}
	if err := store.putFinalBuildLogs(t.Context(), templateID, buildID, final); err != nil {
		t.Fatal(err)
	}
}

func assertBuildLogOverwrite(t *testing.T, store artifactLogStore, templateID, buildID string, final []byte) []byte {
	t.Helper()
	ctx := t.Context()
	first := encodeTestBuildLogs(t, templateID, buildID, "build started")
	latest := encodeTestBuildLogs(t, templateID, buildID, "more output")
	assertBuildLogsBytes(t, store, templateID, buildID, nil, nil)
	putTestBuildLogs(t, store, templateID, buildID, first, final)
	if err := store.putFinalBuildLogs(ctx, templateID, buildID, latest); !errors.Is(err, ErrConflict) {
		t.Fatalf("replacing a final snapshot did not conflict: %v", err)
	}
	if err := store.putLiveBuildLogs(ctx, templateID, buildID, latest); err != nil {
		t.Fatal(err)
	}
	assertBuildLogsBytes(t, store, templateID, buildID, latest, final)
	return latest
}

func TestLocalArtifactStoreBuildLogs(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(StoreConfig{LocalDir: root})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	logs := store.(artifactLogStore)
	m, source, archive := fixtureBundleUpload(t)
	parent := filepath.Join(root, m.TemplateID)
	final := encodeTestBuildLogs(t, m.TemplateID, m.BuildID, "build finished")
	live := assertBuildLogOverwrite(t, logs, m.TemplateID, m.BuildID, final)
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 2 || entries[0].Name() != m.BuildID+buildLogsFinalSuffix ||
		entries[1].Name() != m.BuildID+buildLogsLiveSuffix {
		t.Fatalf("log publication left staging files or used unexpected names: %v, %v", entries, err)
	}
	// A failed live rename must also discard its staged write.
	blocked := filepath.Join(parent, "blocked"+buildLogsLiveSuffix)
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := logs.putLiveBuildLogs(ctx, m.TemplateID, "blocked", live); err == nil {
		t.Fatal("live snapshot replaced a directory")
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 3 {
		t.Fatalf("failed live rename retained staging files: %v, %v", entries, err)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(ctx, m.TemplateID, m.BuildID, m, source); err != nil {
		t.Fatalf("log siblings blocked bundle publication: %v", err)
	}
	assertBuildLogsBytes(t, logs, m.TemplateID, m.BuildID, live, final)
	if err := logs.deleteBuildLogs(ctx, m.TemplateID, m.BuildID); err != nil {
		t.Fatal(err)
	}
	assertBuildLogsBytes(t, logs, m.TemplateID, m.BuildID, nil, nil)
	assertStoredBundle(t, store, m, archive)
	putTestBuildLogs(t, logs, m.TemplateID, m.BuildID, live, final)
	if err := store.Delete(ctx, m.TemplateID, m.BuildID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bundle Delete retained the template directory or logs: %v", err)
	}

	putTestBuildLogs(t, logs, m.TemplateID, m.BuildID, live, final)
	if err := logs.deleteBuildLogs(ctx, m.TemplateID, m.BuildID); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatalf("build-log cleanup failed to leave the template parent empty: %v, %v", entries, err)
	}
	putTestBuildLogs(t, logs, m.TemplateID, m.BuildID, live, final)
	if err := store.Delete(ctx, m.TemplateID, m.BuildID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Delete without a bundle retained the template directory or logs: %v", err)
	}
}

func TestLocalBuildLogCleanupScopesOrphanTempsToBuild(t *testing.T) {
	store := &LocalArtifactStore{root: t.TempDir()}
	parent := filepath.Join(store.root, "runtime")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	const other = ".build-10.logs-tmp-abc"
	for _, name := range []string{".build-1.logs-tmp-abc", ".build-1.logs-tmp-def", other} {
		if err := os.WriteFile(filepath.Join(parent, name), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.deleteBuildLogs(t.Context(), "runtime", "build-1"); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 || entries[0].Name() != other {
		t.Fatalf("cleanup should leave only the other build's temp file: %v, %v", entries, err)
	}
}

func TestLocalArtifactStoreRejectsUnsafeBuildLogFiles(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(StoreConfig{LocalDir: root})
	if err != nil {
		t.Fatal(err)
	}
	logs := store.(artifactLogStore)
	parent := filepath.Join(root, artifactTestTemplate)
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	donor := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(donor, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		create func(string) error
	}{
		{"symlink", func(path string) error { return os.Symlink(donor, path) }},
		{"hardlink", func(path string) error { return os.Link(donor, path) }},
		{"fifo", func(path string) error { return unix.Mkfifo(path, 0600) }},
		{"empty", func(path string) error { return os.WriteFile(path, nil, 0600) }},
		{"too large", func(path string) error {
			if err := os.WriteFile(path, nil, 0600); err != nil {
				return err
			}
			return os.Truncate(path, maxStoredBuildLogsBytes+1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, file := range []struct {
				suffix string
				get    func(context.Context, string, string) ([]byte, error)
			}{
				{buildLogsLiveSuffix, logs.getLiveBuildLogs}, {buildLogsFinalSuffix, logs.getFinalBuildLogs},
			} {
				path := filepath.Join(parent, artifactTestBuild+file.suffix)
				if err := tc.create(path); err != nil {
					t.Fatal(err)
				}
				if _, err := file.get(t.Context(), artifactTestTemplate, artifactTestBuild); err == nil || errors.Is(err, ErrNotFound) {
					t.Fatalf("%s accepted an unsafe %s file: %v", file.suffix, tc.name, err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestS3ArtifactStoreBuildLogs(t *testing.T) {
	wire, cfg := newArtifactS3Fixture(t)
	store, err := OpenStore(StoreConfig{S3: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	logs := store.(artifactLogStore)
	templateID, buildID := artifactTestTemplate, artifactTestBuild
	lines := make([]string, (1<<20)/maxBuildLogBytes+1)
	line := strings.Repeat("x", maxBuildLogBytes)
	for i := range lines {
		lines[i] = line
	}
	final := encodeTestBuildLogs(t, templateID, buildID, lines...)
	assertBuildLogOverwrite(t, logs, templateID, buildID, final)
	for range 2 {
		if err := logs.deleteBuildLogs(ctx, templateID, buildID); err != nil {
			t.Fatal(err)
		}
	}
	assertBuildLogsBytes(t, logs, templateID, buildID, nil, nil)
	key := "templates/" + templateID + "/" + buildID + "/"
	wire.mu.Lock()
	deletes := slices.Clone(wire.deletes)
	putRequests := wire.logPutRequests
	wire.mu.Unlock()
	if !slices.Equal(deletes, []string{key + buildLogsFinalObject, key + buildLogsLiveObject, key + buildLogsFinalObject, key + buildLogsLiveObject}) {
		t.Fatalf("S3 log cleanup touched unexpected keys: %v", deletes)
	}

	oversized := make([]byte, maxStoredBuildLogsBytes+1)
	for _, object := range []struct {
		name string
		put  func(context.Context, string, string, []byte) error
		get  func(context.Context, string, string) ([]byte, error)
	}{
		{buildLogsLiveObject, logs.putLiveBuildLogs, logs.getLiveBuildLogs},
		{buildLogsFinalObject, logs.putFinalBuildLogs, logs.getFinalBuildLogs},
	} {
		for _, data := range [][]byte{nil, oversized} {
			if err := object.put(ctx, templateID, buildID, data); err == nil {
				t.Fatalf("%s upload accepted %d bytes", object.name, len(data))
			}
			wire.mu.Lock()
			wire.objects[key+object.name] = data
			wire.mu.Unlock()
			if _, err := object.get(ctx, templateID, buildID); err == nil || errors.Is(err, ErrNotFound) {
				t.Fatalf("%s download accepted %d bytes: %v", object.name, len(data), err)
			}
		}
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if wire.logPutRequests != putRequests {
		t.Fatal("invalid uploads reached S3")
	}
}

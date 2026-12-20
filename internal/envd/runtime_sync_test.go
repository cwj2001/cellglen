// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const runtimeSyncEndpoint = "/bootstrap/runtime-sync-v1"

type runtimeSyncGuest struct {
	*Server
	calls      []string
	clock      int64
	seed       []byte
	seedBuffer []byte
}

func newRuntimeSyncGuest(t *testing.T) *runtimeSyncGuest {
	t.Helper()
	s, _, _ := newTestServer(t)
	g := &runtimeSyncGuest{Server: s}
	dir := t.TempDir()
	s.machineIDPath = filepath.Join(dir, "machine-id")
	s.bootIDPath = filepath.Join(dir, "boot_id")
	s.bootIDStagingPath = filepath.Join(dir, ".cellglen-boot-id")
	s.setWallClock = func(ns int64) error {
		g.calls = append(g.calls, "clock")
		g.clock = ns
		return nil
	}
	s.injectEntropy = func(seed []byte) error {
		g.calls = append(g.calls, "entropy")
		g.seed = bytes.Clone(seed)
		g.seedBuffer = seed
		return nil
	}
	s.bindBootID = func(source, target string) error {
		g.calls = append(g.calls, "bind")
		if source != s.bootIDStagingPath || target != s.bootIDPath {
			t.Fatalf("unexpected boot ID bind: %q -> %q", source, target)
		}
		// A hard link preserves the old inode across rename, just like a bind mount.
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.Link(source, target)
	}
	return g
}

func (g *runtimeSyncGuest) post(t *testing.T, path, token, body string, want int) {
	t.Helper()
	w := doReq(t, g.Handler(), http.MethodPost, path, token, strings.NewReader(body), nil)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST %s: got %d %v %s, want %d with no-store", path, w.Code, w.Header(), w.Body.String(), want)
	}
	if want == http.StatusNoContent && w.Body.Len() != 0 {
		t.Fatalf("POST %s: unexpected response body %q", path, w.Body.String())
	}
	if want >= 400 && !json.Valid(w.Body.Bytes()) {
		t.Fatalf("POST %s: expected JSON error, got %q", path, w.Body.String())
	}
}

func (g *runtimeSyncGuest) init(t *testing.T) {
	t.Helper()
	g.post(t, "/init", "", `{"accessToken":"`+testTokenA+`"}`, http.StatusNoContent)
}

func (g *runtimeSyncGuest) checkSeed(t *testing.T, want []byte) {
	t.Helper()
	if !bytes.Equal(g.seed, want) {
		t.Fatal("injected entropy differs from decoded seed")
	}
	if !bytes.Equal(g.seedBuffer, make([]byte, len(want))) {
		t.Fatal("decoded entropy was not wiped after injection")
	}
}

func TestRuntimeSyncAuthorization(t *testing.T) {
	g := newRuntimeSyncGuest(t)
	g.post(t, runtimeSyncEndpoint, testTokenA, `{}`, http.StatusUnauthorized)
	g.init(t)
	for _, token := range []string{"", testTokenB} {
		g.post(t, runtimeSyncEndpoint, token, `{}`, http.StatusUnauthorized)
	}
	w := doReq(t, g.Handler(), http.MethodGet, runtimeSyncEndpoint, testTokenA, nil, nil)
	if w.Code != http.StatusMethodNotAllowed || !json.Valid(w.Body.Bytes()) {
		t.Fatalf("GET: got %d %s, want JSON 405", w.Code, w.Body.String())
	}
	basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("root:"))}
	for token, want := range map[string]int{"": http.StatusUnauthorized, testTokenA: http.StatusNoContent} {
		w := doReq(t, g.Handler(), http.MethodPost, runtimeSyncEndpoint, token, strings.NewReader(`{}`), basic)
		if w.Code != want {
			t.Errorf("POST with Basic auth: got %d, want %d", w.Code, want)
		}
	}

	tokenless := newRuntimeSyncGuest(t)
	tokenless.post(t, "/init", "", `{}`, http.StatusNoContent)
	tokenless.post(t, runtimeSyncEndpoint, "", `{}`, http.StatusUnauthorized)
	tokenless.post(t, runtimeSyncEndpoint, testTokenA, `{}`, http.StatusUnauthorized)
}

func TestRuntimeSyncAndInitValidation(t *testing.T) {
	fresh := newRuntimeSyncGuest(t)
	g := newRuntimeSyncGuest(t)
	g.init(t)
	tooLong := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 65))
	for _, tc := range []struct{ name, body string }{
		{"malformed", `{"entropySeedBase64":`},
		{"trailing JSON", `{"entropySeedBase64":"AQ=="} {}`},
		{"invalid base64", `{"entropySeedBase64":"QUJD!"}`},
		{"oversized seed", `{"entropySeedBase64":"` + tooLong + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh.post(t, "/init", "", tc.body, http.StatusBadRequest)
			g.post(t, runtimeSyncEndpoint, testTokenA, tc.body, http.StatusBadRequest)
		})
	}
	const extraField = `{"entropySeedBase64":"AQ==","extra":true}`
	for _, body := range []string{"", `null`, extraField, `{"timestampUnixNano":-1,"entropySeedBase64":"AQ=="}`, `{"timestampUnixNano":1,"entropySeedBase64":"!","rotateIdentity":true}`} {
		g.post(t, runtimeSyncEndpoint, testTokenA, body, http.StatusBadRequest)
	}
	full := `{}` + strings.Repeat(" ", 4094)
	g.post(t, runtimeSyncEndpoint, testTokenA, full+" ", http.StatusRequestEntityTooLarge)
	g.post(t, runtimeSyncEndpoint, testTokenA, full, http.StatusNoContent)
	if fresh.initialized.Load() || len(fresh.calls) != 0 || len(g.calls) != 0 {
		t.Fatalf("unexpected side effects: init=%v sync=%v", fresh.calls, g.calls)
	}
	fresh.post(t, "/init", "", extraField, http.StatusNoContent)
	fresh.checkSeed(t, []byte{1})
}

func TestInitInjectsEntropy(t *testing.T) {
	g := newRuntimeSyncGuest(t)
	seed := bytes.Repeat([]byte{0, 0xff, 0x80, 1}, 16)
	body := `{"accessToken":"` + testTokenA + `","entropySeedBase64":"` + base64.StdEncoding.EncodeToString(seed) + `"}`
	g.post(t, "/init", "", body, http.StatusNoContent)
	g.post(t, runtimeSyncEndpoint, testTokenA, `{}`, http.StatusNoContent)
	if !slices.Equal(g.calls, []string{"entropy"}) {
		t.Fatalf("unexpected operations: %v", g.calls)
	}
	g.checkSeed(t, seed)
}

func readRuntimeID(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRuntimeSyncWithoutRotation(t *testing.T) {
	g := newRuntimeSyncGuest(t)
	g.init(t)
	paths := []string{g.machineIDPath, g.bootIDPath, g.bootIDStagingPath}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("original\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	seed := bytes.Repeat([]byte{0x4c}, 64)
	body := `{"timestampUnixNano":1735678901234567890,"entropySeedBase64":"` + base64.StdEncoding.EncodeToString(seed) + `","rotateIdentity":false}`
	g.post(t, runtimeSyncEndpoint, testTokenA, body, http.StatusNoContent)
	if g.clock != 1735678901234567890 || !slices.Equal(g.calls, []string{"clock", "entropy"}) {
		t.Fatalf("clock=%d operations=%v", g.clock, g.calls)
	}
	g.checkSeed(t, seed)
	for _, path := range paths {
		if got := readRuntimeID(t, path); got != "original\n" {
			t.Errorf("%s changed to %q without rotation", path, got)
		}
	}
}

func TestRuntimeSyncRotatesIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("guest identity rotation is Linux-only")
	}
	g := newRuntimeSyncGuest(t)
	g.init(t)
	if err := os.WriteFile(g.machineIDPath, []byte(strings.Repeat("x", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	machineFile, err := os.Stat(g.machineIDPath)
	if err != nil {
		t.Fatal(err)
	}
	machinePattern := regexp.MustCompile(`^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}\n$`)
	bootPattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n$`)
	var previousMachine, previousBoot string
	var previousStage os.FileInfo
	for range 2 {
		g.post(t, runtimeSyncEndpoint, testTokenA, `{"entropySeedBase64":"AQ==","rotateIdentity":true}`, http.StatusNoContent)
		machine := readRuntimeID(t, g.machineIDPath)
		boot := readRuntimeID(t, g.bootIDPath)
		if !machinePattern.MatchString(machine) || !bootPattern.MatchString(boot) || machine == strings.ReplaceAll(boot, "-", "") {
			t.Fatalf("invalid or shared UUIDs: machine-id=%q boot_id=%q", machine, boot)
		}
		if machine == previousMachine || boot == previousBoot || readRuntimeID(t, g.bootIDStagingPath) != boot {
			t.Fatalf("identity not refreshed: machine-id=%q boot_id=%q", machine, boot)
		}
		if info, err := os.Stat(g.machineIDPath); err != nil || !os.SameFile(machineFile, info) {
			t.Fatalf("machine-id was not updated in place: %v", err)
		}
		stage, err := os.Lstat(g.bootIDStagingPath)
		if err != nil || stage.Mode() != 0o444 || (previousStage != nil && os.SameFile(previousStage, stage)) {
			t.Fatalf("boot ID staging file not replaced atomically with mode 0444: %v %v", stage, err)
		}
		previousMachine, previousBoot, previousStage = machine, boot, stage
	}
	if !slices.Equal(g.calls, []string{"entropy", "bind", "entropy", "bind"}) {
		t.Fatalf("unexpected operations: %v", g.calls)
	}
}

func TestRuntimeSyncRefusesSymlinkedMachineID(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("guest identity rotation is Linux-only")
	}
	g := newRuntimeSyncGuest(t)
	g.init(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, g.machineIDPath); err != nil {
		t.Fatal(err)
	}
	g.post(t, runtimeSyncEndpoint, testTokenA, `{"rotateIdentity":true}`, http.StatusInternalServerError)
	if readRuntimeID(t, target) != "untouched" || len(g.calls) != 0 {
		t.Fatal("rotation followed machine-id symlink or proceeded to bind boot_id")
	}
}

func TestRuntimeSyncBestEffortIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("guest identity rotation is Linux-only")
	}
	g := newRuntimeSyncGuest(t)
	g.init(t)
	// A missing machine-id must not prevent staging the boot ID.
	for _, err := range []error{unix.EPERM, unix.EACCES, unix.ENOENT} {
		g.bindBootID = func(string, string) error { return err }
		g.post(t, runtimeSyncEndpoint, testTokenA, `{"rotateIdentity":true}`, http.StatusNoContent)
	}
	if _, err := os.Lstat(g.machineIDPath); !os.IsNotExist(err) {
		t.Fatalf("missing machine-id should not be created: %v", err)
	}
	if got := readRuntimeID(t, g.bootIDStagingPath); len(got) != 37 {
		t.Fatalf("boot ID not staged: %q", got)
	}
}

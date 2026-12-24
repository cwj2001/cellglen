package nodeagent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOutcomeConcurrentReplayAndDurableConflict(t *testing.T) {
	a := &Agent{cfg: Config{StateDir: t.TempDir()}}
	const name = "completion.json"
	data := []byte("immutable evidence")
	dir := filepath.Join(a.cfg.StateDir, "outcomes")
	failed := errors.New("directory fsync failed")
	if err := writePrivateAtomic(dir, name, data, func() error { return failed }); !errors.Is(err, failed) {
		t.Fatalf("uncommitted rename reported success: %v", err)
	}
	results := make(chan error, 32)
	for range cap(results) {
		go func() { results <- a.writeOutcome(name, data) }()
	}
	for range cap(results) {
		mustOK(t, <-results)
	}
	if err := a.writeOutcome(name, []byte("other")); err == nil {
		t.Fatal("replaced immutable evidence")
	}
	got, err := os.ReadFile(filepath.Join(dir, name))
	mustOK(t, err)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || string(got) != string(data) {
		t.Fatalf("evidence changed or temp leaked: %s %v %v", got, entries, err)
	}
}

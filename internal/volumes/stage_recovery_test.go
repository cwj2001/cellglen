package volumes

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscardOrphanStagesSkipsOnlyFencedSandbox(t *testing.T) {
	root := t.TempDir()
	requireOK(t, os.Chmod(root, 0700))
	stage := func(id string) string { return filepath.Join(root, id, stagedImageName("data", 1)) }
	for _, id := range []string{"fenced", "stopped"} {
		requireOK(t, os.Mkdir(filepath.Join(root, id), 0700))
		requireOK(t, os.WriteFile(stage(id), []byte("working copy"), 0600))
	}
	requireOK(t, DiscardOrphanStages(t.Context(), root, nil, func(_ context.Context, id string) error {
		if id == "fenced" {
			return fs.SkipDir
		}
		return nil
	}))
	if _, err := os.Stat(stage("stopped")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unrelated sandbox not reconciled: %v", err)
	}
	data, err := os.ReadFile(stage("fenced"))
	if err != nil || string(data) != "working copy" {
		t.Fatalf("lost fenced working copy: %q, %v", data, err)
	}

	// Once this one VM is proved dead, protect its remaining exact lease
	// and do not inspect another sandbox that may already be staging again.
	owned := filepath.Join(root, "fenced", stagedImageName("data", 2))
	requireOK(t, os.WriteFile(owned, nil, 0600))
	requireOK(t, os.WriteFile(stage("stopped"), nil, 0600))
	leases := []Attachment{{SandboxID: "fenced", VolumeID: "data", FenceToken: 2, State: AttachmentStateSuspendedBound}}
	requireOK(t, DiscardSandboxOrphanStages(t.Context(), root, "fenced", leases))
	if _, err := os.Stat(stage("fenced")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proven-dead orphan not retired: %v", err)
	}
	for _, path := range []string{owned, stage("stopped")} {
		_, err := os.Stat(path)
		requireOK(t, err)
	}
}

package checkpointstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

func TestWorkspaceEvidenceBindsReceiptWithoutRewritingFork(t *testing.T) {
	ctx := t.Context()
	store := newS3Fixture(t).open(t)
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	spec := forkSpec()
	spec.Version, spec.GuestPorts, spec.Egress = 4, []int{core.EnvdPort}, &policy
	original, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	archive := privateArchive(t, []byte("private archive"))
	for _, leases := range []WorkspaceLeases{WorkspaceFree, WorkspaceLeased} {
		spec.WorkspaceLeases = leases
		r, err := store.Publish(ctx, "workspace-"+string(leases), archive, spec)
		if err != nil {
			t.Fatal(err)
		}
		d, got, err := store.InspectFork(ctx, r)
		if err != nil || got.WorkspaceLeases != leases || got.Version != 4 || got.SourceID != spec.SourceID {
			t.Fatalf("retained lease evidence = %q, want %q: %v", got.WorkspaceLeases, leases, err)
		}
		predicted, err := store.ExpectedReceipt(r.ID, d.ArchiveSHA256, d.ArchiveBytes, got)
		if err != nil || predicted != r {
			t.Fatalf("could not reconstruct the attested receipt: %v", err)
		}
		got.WorkspaceLeases = ""
		plain, err := json.Marshal(got)
		if err != nil || !bytes.Equal(plain, original) {
			t.Fatal("lease evidence altered the original fork codec")
		}
		if _, err := store.Publish(ctx, r.ID, archive, got); !errors.Is(err, ErrConflict) {
			t.Fatalf("stripped evidence reused the original receipt: %v", err)
		}
	}
}

func TestPlacementBindsReceiptWithoutChangingLegacyFork(t *testing.T) {
	ctx := t.Context()
	store := newS3Fixture(t).open(t)
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	spec := forkSpec()
	spec.Version, spec.GuestPorts, spec.Egress = 4, []int{core.EnvdPort}, &policy
	spec.RequiredLabels = map[string]string{"gpu": "a100"}
	archive := privateArchive(t, []byte("archive"))
	for _, leases := range []WorkspaceLeases{"", WorkspaceFree, WorkspaceLeased} {
		spec.WorkspaceLeases = leases
		receipt, err := store.Publish(ctx, "placed-"+string(leases), archive, spec)
		if err != nil {
			t.Fatal(err)
		}
		_, got, err := store.InspectFork(ctx, receipt)
		if err != nil || got.WorkspaceLeases != leases || !got.Placement().Equal(spec.Placement()) {
			t.Fatalf("placement or lease evidence lost: %v", err)
		}
		got.RequiredLabels = nil
		if _, err := store.Publish(ctx, receipt.ID, archive, got); !errors.Is(err, ErrConflict) {
			t.Fatalf("stripped labels reused an immutable receipt: %v", err)
		}
	}
	spec.RequiredLabels = nil
	legacy, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	injected := bytes.Replace(legacy, []byte(`"captureVersion":1`), []byte(`"captureVersion":1,"placement":{"requiredLabels":{"gpu":"other"}}`), 1)
	if !errors.Is(json.Unmarshal(injected, &spec), ErrCorrupt) {
		t.Fatal("historical capture accepted a placement override")
	}
}

func TestWorkspaceEvidenceRejectsMixedOrAmbiguousCodecs(t *testing.T) {
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	spec := forkSpec()
	for _, version := range []int{0, 2, 3, 4} {
		spec.Version = version
		if version >= 2 {
			spec.GuestPorts = []int{core.EnvdPort}
		}
		if version == 4 {
			spec.Egress = &policy
		}
		fork, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		var decoded ForkSpec
		injected := bytes.Replace(fork, []byte(`{`), []byte(`{"workspaceLeases":"absent",`), 1)
		if !errors.Is(json.Unmarshal(injected, &decoded), ErrCorrupt) {
			t.Fatalf("accepted unversioned lease assertion on fork v%d", version)
		}
		wrap := func(fields string) []byte { return []byte(`{` + fields + `,"fork":` + string(fork) + `}`) }
		if version != 4 {
			if !errors.Is(json.Unmarshal(wrap(`"captureVersion":1,"workspaceLeases":"absent"`), &decoded), ErrCorrupt) {
				t.Fatalf("historical fork v%d acquired an absence proof", version)
			}
			continue
		}
		for _, fields := range []string{
			`"captureVersion":1`, `"captureVersion":1,"workspaceLeases":null`, `"captureVersion":1,"workspaceLeases":""`,
			`"captureVersion":1,"workspaceLeases":"unknown"`, `"captureVersion":2,"workspaceLeases":"absent"`,
			`"captureVersion":1,"workspaceLeases":"present","workspaceLeases":"absent"`,
			`"captureVersion":1,"workspaceLeases":"absent","extra":true`,
		} {
			if !errors.Is(json.Unmarshal(wrap(fields), &decoded), ErrCorrupt) {
				t.Fatalf("accepted invalid workspace evidence: %s", fields)
			}
		}
	}
}

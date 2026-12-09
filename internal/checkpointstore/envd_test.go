package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

func TestPortableSpecRetainsOriginalCodecAndObservedAuditFact(t *testing.T) {
	for _, version := range []int{0, 2, 3, 4} {
		t.Run(map[int]string{0: "original-absent", 2: "ports2-absent", 3: "version3-observed", 4: "version4-egress"}[version], func(t *testing.T) {
			fixture := newS3Fixture(t)
			store := fixture.open(t)
			spec := forkSpec()
			spec.Version = version
			if version != 0 {
				spec.GuestPorts = []int{8080, core.EnvdPort}
			}
			if version >= 3 {
				spec.EnvdObservation = core.EnvdObservation{Version: "v01.2.3-source+Raw", Origin: core.EnvdObservationOrigin{Owner: spec.Origin, SandboxID: spec.SourceID, OperationKey: "create:captured-source"}}
				// A verified stopped transfer may alter routing/audit owner copies;
				// the observation's original owner is never inferred from that copy.
				spec.Origin.Incarnation = "stopped-transfer-routing-owner"
			}
			if version == 4 {
				policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
				if err != nil {
					t.Fatal(err)
				}
				spec.Egress = &policy
			}
			original, err := json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			archive := privateArchive(t, []byte("complete-private-checkpoint"))
			receipt, err := store.Publish(context.Background(), "version-spec", archive, spec)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := store.Materialize(context.Background(), receipt, privateDestination(t))
			if err != nil {
				t.Fatal(err)
			}
			defer bundle.Close()
			if bundle.Spec.EnvdObservation != spec.EnvdObservation || bundle.Spec.Version != spec.Version || !slices.Equal(bundle.Spec.GuestPorts, spec.GuestPorts) {
				t.Fatal("authenticated materialization dropped absence, changed origin or normalized version")
			}
			reencoded, err := json.Marshal(bundle.Spec)
			if err != nil || !bytes.Equal(original, reencoded) {
				t.Fatal("original canonical specification changed after authentication")
			}
			duplicate, err := store.Publish(context.Background(), receipt.ID, archive, bundle.Spec)
			if err != nil || duplicate != receipt {
				t.Fatal("same original bytes did not recover the original publication receipt")
			}
			fixture.mu.Lock()
			retained := fixture.objects[store.key("specs", digest(original))]
			fixture.mu.Unlock()
			if !bytes.Equal(original, retained) || version == 0 && (bytes.Contains(retained, []byte(`"version"`)) || bytes.Contains(retained, []byte(`"guestPorts"`)) || bytes.Contains(retained, []byte(`"envdObservation"`))) {
				t.Fatal("portable publication relabeled original absence or rewrote content-addressed bytes")
			}
		})
	}
}

func TestAuthenticatedPortableSpecRejectsUnsupportedCombinations(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(map[string]json.RawMessage)
	}{
		{"historical-format2-with-fact", func(v map[string]json.RawMessage) { v["version"] = json.RawMessage(`2`) }},
		{"explicit-zero-version", func(v map[string]json.RawMessage) { v["version"] = json.RawMessage(`0`) }},
		{"null-version", func(v map[string]json.RawMessage) { v["version"] = json.RawMessage(`null`) }},
		{"no-version-with-fact", func(v map[string]json.RawMessage) { delete(v, "version") }},
		{"null-fact", func(v map[string]json.RawMessage) { v["envdObservation"] = json.RawMessage(`null`) }},
		{"empty-fact", func(v map[string]json.RawMessage) { v["envdObservation"] = json.RawMessage(`{}`) }},
		{"missing-guest-ports", func(v map[string]json.RawMessage) { delete(v, "guestPorts") }},
		{"null-guest-ports", func(v map[string]json.RawMessage) { v["guestPorts"] = json.RawMessage(`null`) }},
		{"unsupported-guest-port", func(v map[string]json.RawMessage) { v["guestPorts"] = json.RawMessage(`[49984]`) }},
		{"duplicate-guest-port", func(v map[string]json.RawMessage) { v["guestPorts"] = json.RawMessage(`[49983,49983]`) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newS3Fixture(t)
			store := fixture.open(t)
			spec := forkSpec()
			spec.Version = 3
			spec.GuestPorts = []int{8080, core.EnvdPort}
			spec.EnvdObservation = core.EnvdObservation{Version: "0.10.0", Origin: core.EnvdObservationOrigin{Owner: spec.Origin, SandboxID: spec.SourceID, OperationKey: "create:source"}}
			receipt, err := store.Publish(context.Background(), "foreign-spec", privateArchive(t, []byte("complete-checkpoint")), spec)
			if err != nil {
				t.Fatal(err)
			}
			fixture.mu.Lock()
			var retained manifest
			err = json.Unmarshal(fixture.objects[store.key("manifests", receipt.ID)], &retained)
			original := fixture.objects[store.key("specs", retained.Spec.SHA256)]
			fixture.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err = json.Unmarshal(original, &fields); err != nil {
				t.Fatal(err)
			}
			test.change(fields)
			foreign, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			retained.Spec = objectRef{SHA256: digest(foreign), Bytes: int64(len(foreign))}
			manifestBytes, err := json.Marshal(retained)
			if err != nil {
				t.Fatal(err)
			}
			receipt.ManifestSHA256 = digest(manifestBytes)
			fixture.mu.Lock()
			fixture.objects[store.key("specs", retained.Spec.SHA256)] = foreign
			fixture.objects[store.key("manifests", receipt.ID)] = manifestBytes
			fixture.mu.Unlock()
			if bundle, err := store.Materialize(context.Background(), receipt, privateDestination(t)); !errors.Is(err, ErrCorrupt) {
				if bundle != nil {
					bundle.Close()
				}
				t.Fatalf("authenticated unsupported spec was not refused: %v", err)
			}
		})
	}
}

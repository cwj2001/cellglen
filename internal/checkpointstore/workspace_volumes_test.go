package checkpointstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

const testVolumeManifestName = "00000000000000000013-00000000000000000042.json"

func workspaceVolumeTestSpec(t *testing.T) ForkSpec {
	t.Helper()
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	spec := forkSpec()
	spec.Version, spec.GuestPorts, spec.Egress = 4, []int{core.EnvdPort}, &policy
	spec.WorkspaceLeases = WorkspaceLeased
	spec.WorkspaceVolumes = []WorkspaceVolumeRef{
		{Slot: 0, VolumeID: "Vol.1", MountPath: "/workspace/data", ManifestKey: "volumes/Vol.1/manifests/" + testVolumeManifestName,
			ManifestSHA256: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64), SizeBytes: 1 << 20},
		{Slot: 7, VolumeID: "vol-2", MountPath: "/workspace/database", ManifestKey: "tenant/storage/volumes/vol-2/manifests/" + testVolumeManifestName,
			ManifestSHA256: strings.Repeat("c", 64), ImageSHA256: strings.Repeat("d", 64), SizeBytes: 1 << 40, ReadOnly: true},
	}
	return spec
}

func workspaceTestJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWorkspaceVolumesCaptureV3Canonical(t *testing.T) {
	spec := workspaceVolumeTestSpec(t)
	plain := spec
	plain.WorkspaceLeases, plain.WorkspaceVolumes = "", nil
	inner := workspaceTestJSON(t, plain)
	refs := `[{"slot":0,"volumeID":"Vol.1","mountPath":"/workspace/data","manifestKey":"volumes/Vol.1/manifests/` + testVolumeManifestName +
		`","manifestSHA256":"` + strings.Repeat("a", 64) + `","imageSHA256":"` + strings.Repeat("b", 64) + `","sizeBytes":1048576},` +
		`{"slot":7,"volumeID":"vol-2","mountPath":"/workspace/database","readOnly":true,"manifestKey":"tenant/storage/volumes/vol-2/manifests/` + testVolumeManifestName +
		`","manifestSHA256":"` + strings.Repeat("c", 64) + `","imageSHA256":"` + strings.Repeat("d", 64) + `","sizeBytes":1099511627776}]`
	for _, placed := range []bool{false, true} {
		placement := ""
		if placed {
			spec.RequiredLabels = map[string]string{"rack": "b", "gpu": "a100"}
			spec.RequiredExpressions = []core.LabelRequirement{{Key: "zone", Operator: "In", Values: []string{"b", "a"}}}
			placement = `,"placement":{"requiredLabels":{"gpu":"a100","rack":"b"},"requiredExpressions":[{"key":"zone","operator":"In","values":["b","a"]}]}`
		}
		want := `{"captureVersion":3,"workspaceLeases":"present"` + placement + `,"workspaceVolumes":` + refs + `,"fork":` + inner + `}`
		got := workspaceTestJSON(t, spec)
		if got != want {
			t.Fatalf("placed=%v: wire bytes differ\ngot  %s\nwant %s", placed, got, want)
		}
		var decoded ForkSpec
		if err := json.Unmarshal([]byte(got), &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Version != 4 || decoded.WorkspaceLeases != WorkspaceLeased || !decoded.Placement().Equal(spec.Placement()) ||
			!slices.Equal(decoded.WorkspaceVolumes, spec.WorkspaceVolumes) || workspaceTestJSON(t, decoded) != want {
			t.Fatal("workspace capture did not round trip without changing the wire bytes")
		}
	}
}

func TestWorkspaceVolumesEmptyInventoryRetainsHistoricalCodecs(t *testing.T) {
	base := workspaceVolumeTestSpec(t)
	base.WorkspaceLeases, base.WorkspaceVolumes = "", nil
	for _, version := range []int{0, 2, 3, 4} {
		spec := base
		spec.Version = version
		if version == 0 {
			spec.GuestPorts = nil
		}
		if version < 4 {
			spec.Egress = nil
		}
		plain := workspaceTestJSON(t, spec)
		type historicalWire struct {
			leases WorkspaceLeases
			placed bool
			wire   string
		}
		cases := []historicalWire{{wire: plain}}
		if version == 4 {
			for _, lease := range []WorkspaceLeases{"", WorkspaceFree, WorkspaceLeased} {
				if lease != "" {
					cases = append(cases, historicalWire{lease, false, fmt.Sprintf(`{"captureVersion":1,"workspaceLeases":%q,"fork":%s}`, lease, plain)})
				}
				cases = append(cases, historicalWire{lease, true, fmt.Sprintf(`{"captureVersion":2,"workspaceLeases":%q,"placement":{"requiredLabels":{"gpu":"a100"}},"fork":%s}`, lease, plain)})
			}
		}
		for _, tc := range cases {
			wantSpec := spec
			wantSpec.WorkspaceLeases = tc.leases
			if tc.placed {
				wantSpec.RequiredLabels = map[string]string{"gpu": "a100"}
			}
			for _, empty := range [][]WorkspaceVolumeRef{nil, {}} {
				wantSpec.WorkspaceVolumes = empty
				if got := workspaceTestJSON(t, wantSpec); got != tc.wire || strings.Contains(got, `"workspaceVolumes"`) {
					t.Fatalf("fork v%d: empty inventory rewrote historical bytes: %s", version, got)
				}
			}
			decoded := workspaceVolumeTestSpec(t) // Reusing a destination must not retain its prior inventory.
			if err := json.Unmarshal([]byte(tc.wire), &decoded); err != nil || decoded.WorkspaceVolumes != nil || workspaceTestJSON(t, decoded) != tc.wire {
				t.Fatalf("fork v%d: failed historical round trip: %v", version, err)
			}
		}
	}
}

func TestWorkspaceVolumesRejectInvalidInventoryOnWriteAndRead(t *testing.T) {
	type inventoryCase struct {
		name   string
		change func(*ForkSpec)
	}
	cases := []inventoryCase{
		{"no-lease-observation", func(s *ForkSpec) { s.WorkspaceLeases = "" }},
		{"unleased", func(s *ForkSpec) { s.WorkspaceLeases = WorkspaceFree }},
		{"invalid-lease-observation", func(s *ForkSpec) { s.WorkspaceLeases = "other" }},
		{"too-many-volumes", func(s *ForkSpec) { s.WorkspaceVolumes = make([]WorkspaceVolumeRef, 9) }},
		{"descending-slots", func(s *ForkSpec) { slices.Reverse(s.WorkspaceVolumes) }},
		{"duplicate-slot", func(s *ForkSpec) { s.WorkspaceVolumes[1].Slot = 0 }},
		{"duplicate-volume", func(s *ForkSpec) {
			s.WorkspaceVolumes[1].VolumeID = s.WorkspaceVolumes[0].VolumeID
			s.WorkspaceVolumes[1].ManifestKey = s.WorkspaceVolumes[0].ManifestKey
		}},
		{"duplicate-mount", func(s *ForkSpec) { s.WorkspaceVolumes[1].MountPath = s.WorkspaceVolumes[0].MountPath }},
		{"child-mount", func(s *ForkSpec) { s.WorkspaceVolumes[1].MountPath = "/workspace/data/sub" }},
		{"parent-mount", func(s *ForkSpec) { s.WorkspaceVolumes[1].MountPath = "/workspace" }},
	}
	for _, version := range []int{0, 2, 3, 5} {
		cases = append(cases, inventoryCase{fmt.Sprintf("fork-version-%d", version), func(s *ForkSpec) {
			s.Version, s.Egress = version, nil
			if version == 0 {
				s.GuestPorts = nil
			}
		}})
	}
	refCases := []struct {
		name   string
		change func(*WorkspaceVolumeRef)
	}{
		{"negative-slot", func(r *WorkspaceVolumeRef) { r.Slot = -1 }},
		{"slot-outside-range", func(r *WorkspaceVolumeRef) { r.Slot = 8 }},
		{"invalid-volume-id", func(r *WorkspaceVolumeRef) {
			r.VolumeID = "Vol$1"
			r.ManifestKey = "volumes/Vol$1/manifests/" + testVolumeManifestName
		}},
		{"empty-mount", func(r *WorkspaceVolumeRef) { r.MountPath = "" }},
		{"relative-mount", func(r *WorkspaceVolumeRef) { r.MountPath = "workspace/data" }},
		{"reserved-mount", func(r *WorkspaceVolumeRef) { r.MountPath = "/etc/data" }},
		{"unclean-mount", func(r *WorkspaceVolumeRef) { r.MountPath = "/workspace/../mnt/data" }},
		{"trailing-mount-slash", func(r *WorkspaceVolumeRef) { r.MountPath += "/" }},
		{"long-mount", func(r *WorkspaceVolumeRef) { r.MountPath = "/workspace/" + strings.Repeat("a", 246) }},
		{"missing-manifest-digest", func(r *WorkspaceVolumeRef) { r.ManifestSHA256 = "" }},
		{"uppercase-manifest-digest", func(r *WorkspaceVolumeRef) { r.ManifestSHA256 = strings.ToUpper(r.ManifestSHA256) }},
		{"nonhex-manifest-digest", func(r *WorkspaceVolumeRef) { r.ManifestSHA256 = strings.Repeat("z", 64) }},
		{"short-image-digest", func(r *WorkspaceVolumeRef) { r.ImageSHA256 = r.ImageSHA256[:63] }},
		{"uppercase-image-digest", func(r *WorkspaceVolumeRef) { r.ImageSHA256 = strings.ToUpper(r.ImageSHA256) }},
		{"nonhex-image-digest", func(r *WorkspaceVolumeRef) { r.ImageSHA256 = strings.Repeat("z", 64) }},
		{"zero-size", func(r *WorkspaceVolumeRef) { r.SizeBytes = 0 }},
		{"negative-size", func(r *WorkspaceVolumeRef) { r.SizeBytes = -1 << 20 }},
		{"unaligned-size", func(r *WorkspaceVolumeRef) { r.SizeBytes++ }},
		{"size-above-catalog-limit", func(r *WorkspaceVolumeRef) { r.SizeBytes = 1<<40 + 1<<20 }},
		{"wrong-volume-in-key", func(r *WorkspaceVolumeRef) { r.ManifestKey = strings.Replace(r.ManifestKey, "Vol.1", "vol-3", 1) }},
		{"wrong-key-root", func(r *WorkspaceVolumeRef) { r.ManifestKey = "x" + r.ManifestKey }},
		{"absolute-key", func(r *WorkspaceVolumeRef) { r.ManifestKey = "/" + r.ManifestKey }},
		{"key-with-double-slash", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a//" + r.ManifestKey }},
		{"key-with-dot-segment", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a/./" + r.ManifestKey }},
		{"key-with-parent-segment", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a/../" + r.ManifestKey }},
		{"key-with-dot-dot", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a..b/" + r.ManifestKey }},
		{"key-with-backslash", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a\\b/" + r.ManifestKey }},
		{"key-with-ascii-control", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a\x7fb/" + r.ManifestKey }},
		{"key-with-unicode-control", func(r *WorkspaceVolumeRef) { r.ManifestKey = "a\u0085b/" + r.ManifestKey }},
		{"overlong-key-by-bytes", func(r *WorkspaceVolumeRef) {
			r.ManifestKey = strings.Repeat("é", 220) + "/ab/" + r.ManifestKey
		}},
		{"short-key-fence", func(r *WorkspaceVolumeRef) {
			r.ManifestKey = strings.Replace(r.ManifestKey, testVolumeManifestName, testVolumeManifestName[1:], 1)
		}},
		{"nondigit-key-generation", func(r *WorkspaceVolumeRef) { r.ManifestKey = strings.Replace(r.ManifestKey, "-0000", "-z000", 1) }},
		{"wrong-key-extension", func(r *WorkspaceVolumeRef) { r.ManifestKey = strings.TrimSuffix(r.ManifestKey, ".json") + ".JSON" }},
		{"trailing-key-junk", func(r *WorkspaceVolumeRef) { r.ManifestKey += "/suffix" }},
	}
	for _, tc := range refCases {
		cases = append(cases, inventoryCase{tc.name, func(s *ForkSpec) { tc.change(&s.WorkspaceVolumes[0]) }})
	}
	store := &Store{config: Config{MaxArchiveBytes: 1024}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := workspaceVolumeTestSpec(t)
			tc.change(&spec)
			if _, err := json.Marshal(spec); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("marshal error = %v, want ErrCorrupt", err)
			}
			if _, err := store.ExpectedReceipt("workspace", digest([]byte("x")), 1, spec); !errors.Is(err, ErrInvalid) {
				t.Fatalf("receipt error = %v, want ErrInvalid", err)
			}
			// Build the wire envelope without invoking validated ForkSpec.MarshalJSON.
			bad := fmt.Sprintf(`{"captureVersion":3,"workspaceLeases":%q,"workspaceVolumes":%s,"fork":%s}`,
				spec.WorkspaceLeases, workspaceTestJSON(t, spec.WorkspaceVolumes), workspaceTestJSON(t, forkFields(spec)))
			var decoded ForkSpec
			if err := json.Unmarshal([]byte(bad), &decoded); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("unmarshal error = %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestWorkspaceVolumesCaptureV3RejectsNonCanonicalSubfields(t *testing.T) {
	spec := workspaceVolumeTestSpec(t)
	refs := workspaceTestJSON(t, spec.WorkspaceVolumes)
	inner := workspaceTestJSON(t, forkFields(spec))
	validFields := `"captureVersion":3,"workspaceLeases":"present","workspaceVolumes":` + refs
	for _, tc := range []struct{ name, fields string }{
		{"null-inventory", `"captureVersion":3,"workspaceLeases":"present","workspaceVolumes":null`},
		{"empty-inventory", `"captureVersion":3,"workspaceLeases":"present","workspaceVolumes":[]`},
		{"missing-inventory", `"captureVersion":3,"workspaceLeases":"present"`},
		{"null-leases", `"captureVersion":3,"workspaceLeases":null,"workspaceVolumes":` + refs},
		{"missing-leases", `"captureVersion":3,"workspaceVolumes":` + refs},
		{"duplicate-inventory", validFields + `,"workspaceVolumes":` + refs},
		{"extra-envelope-field", validFields + `,"other":true`},
		{"extra-envelope-field-with-placement", validFields + `,"placement":{"requiredLabels":{"gpu":"a100"}},"other":true`},
		{"wrong-envelope-case", strings.Replace(validFields, `"workspaceVolumes"`, `"WorkspaceVolumes"`, 1)},
		{"v1-mixed-envelope", strings.Replace(validFields, `"captureVersion":3`, `"captureVersion":1`, 1)},
		{"v2-mixed-envelope", strings.Replace(validFields, `"captureVersion":3`, `"captureVersion":2,"placement":{"requiredLabels":{"gpu":"a100"}}`, 1)},
		{"explicit-null-placement", validFields + `,"placement":null`},
		{"explicit-empty-placement", validFields + `,"placement":{}`},
		{"wrong-placement-case", validFields + `,"placement":{"RequiredLabels":{"gpu":"a100"}}`},
		{"duplicate-placement-labels", validFields + `,"placement":{"requiredLabels":{"gpu":"a100","gpu":"a100"}}`},
		{"unordered-placement-labels", validFields + `,"placement":{"requiredLabels":{"z":"1","a":"0"}}`},
		{"empty-optional-placement-expressions", validFields + `,"placement":{"requiredLabels":{"gpu":"a100"},"requiredExpressions":[]}`},
		{"unknown-placement-field", validFields + `,"placement":{"requiredLabels":{"gpu":"a100"},"extra":"field"}`},
		{"wrong-reference-case", strings.Replace(validFields, `"volumeID"`, `"VolumeID"`, 1)},
		{"duplicate-reference-field", strings.Replace(validFields, `"slot":0`, `"slot":0,"slot":0`, 1)},
		{"missing-zero-slot", strings.Replace(validFields, `"slot":0,`, "", 1)},
		{"explicit-null-slot", strings.Replace(validFields, `"slot":0`, `"slot":null`, 1)},
		{"explicit-false-read-only", strings.Replace(validFields, `"slot":0`, `"slot":0,"readOnly":false`, 1)},
		{"explicit-null-read-only", strings.Replace(validFields, `"slot":0`, `"slot":0,"readOnly":null`, 1)},
		{"unknown-reference-field", strings.Replace(validFields, `"slot":0`, `"slot":0,"fenceToken":13`, 1)},
		{"noncanonical-reference-order", strings.Replace(validFields, `"slot":0,"volumeID":"Vol.1"`, `"volumeID":"Vol.1","slot":0`, 1)},
		{"noncanonical-reference-whitespace", strings.Replace(validFields, `"slot":0`, `"slot": 0`, 1)},
		{"noncanonical-reference-escape", strings.Replace(validFields, `"Vol.1"`, `"\u0056ol.1"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var decoded ForkSpec
			bad := "{" + tc.fields + `,"fork":` + inner + "}"
			if err := json.Unmarshal([]byte(bad), &decoded); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("unmarshal error = %v, want ErrCorrupt", err)
			}
		})
	}
	for _, bad := range []string{
		"{" + validFields + `,"fork":null}`,
		"{" + validFields + `,"FORK":` + inner + "}",
		"{" + validFields + "," + strings.TrimPrefix(inner, "{"), // An unwrapped fork claiming v3 metadata.
		`{"workspaceVolumes":` + refs + "," + strings.TrimPrefix(inner, "{"),
		"{" + validFields + `,"fork":{"workspaceVolumes":` + refs + "," + strings.TrimPrefix(inner, "{") + "}",
	} {
		var decoded ForkSpec
		if err := json.Unmarshal([]byte(bad), &decoded); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("accepted unscoped or missing fork fields: %v", err)
		}
	}
}

func TestWorkspaceVolumesBoundaries(t *testing.T) {
	spec := workspaceVolumeTestSpec(t)
	original := spec.WorkspaceVolumes[0]
	spec.WorkspaceVolumes = make([]WorkspaceVolumeRef, 8)
	for i := range spec.WorkspaceVolumes {
		ref := original
		ref.Slot = i
		ref.VolumeID = fmt.Sprintf("vol-%d", i)
		ref.MountPath = "/workspace/" + ref.VolumeID
		ref.ManifestKey = "volumes/" + ref.VolumeID + "/manifests/" + testVolumeManifestName
		ref.ManifestKey = strings.Repeat("x", 511-len(ref.ManifestKey)) + "/" + ref.ManifestKey
		spec.WorkspaceVolumes[i] = ref
	}
	wire := workspaceTestJSON(t, spec)
	var decoded ForkSpec
	if err := json.Unmarshal([]byte(wire), &decoded); err != nil || !slices.Equal(decoded.WorkspaceVolumes, spec.WorkspaceVolumes) {
		t.Fatalf("all eight slots with 512-byte keys must round trip: %v", err)
	}
}

func TestBoundedSpecAccountsForEveryWorkspaceVolumeString(t *testing.T) {
	spec := ForkSpec{AccessToken: strings.Repeat("x", int(maxSpecBytes/6-4096)-1)}
	if !boundedSpec(spec) {
		t.Fatal("fixture should be one byte below budget")
	}
	for _, ref := range []WorkspaceVolumeRef{
		{VolumeID: "é"}, {MountPath: "é"}, {ManifestKey: "é"}, {ManifestSHA256: "é"}, {ImageSHA256: "é"},
	} {
		spec.WorkspaceVolumes = []WorkspaceVolumeRef{ref}
		if boundedSpec(spec) {
			t.Errorf("byte budget did not include workspace field: %+v", ref)
		}
	}
}

func TestWorkspaceVolumesBindPublishedCheckpoint(t *testing.T) {
	ctx := t.Context()
	store := newS3Fixture(t).open(t)
	archive := []byte("captured memory and drive state")
	file := privateArchive(t, archive)
	spec := workspaceVolumeTestSpec(t)
	spec.RequiredLabels = map[string]string{"gpu": "a100"}
	predicted, err := store.ExpectedReceipt("workspace-v3", digest(archive), int64(len(archive)), spec)
	if err != nil {
		t.Fatal(err)
	}
	published, err := store.Publish(ctx, predicted.ID, file, spec)
	if err != nil || published != predicted {
		t.Fatalf("publication diverged from prediction: %+v, %v", published, err)
	}
	_, got, err := store.InspectFork(ctx, published)
	if err != nil || !slices.Equal(got.WorkspaceVolumes, spec.WorkspaceVolumes) || !got.Placement().Equal(spec.Placement()) {
		t.Fatalf("inspect lost pinned inventory or placement: %v", err)
	}
	if workspaceTestJSON(t, got) != workspaceTestJSON(t, spec) {
		t.Fatal("store rewrote canonical capture bytes")
	}
	got.WorkspaceVolumes[0].ManifestSHA256 = strings.Repeat("e", 64)
	if _, err := store.Publish(ctx, predicted.ID, file, got); !errors.Is(err, ErrConflict) {
		t.Fatalf("different manifest pin reused the immutable receipt: %v", err)
	}
	got.WorkspaceVolumes = nil
	if _, err := store.Publish(ctx, predicted.ID, file, got); !errors.Is(err, ErrConflict) {
		t.Fatalf("stripping inventory reused the immutable receipt: %v", err)
	}
}

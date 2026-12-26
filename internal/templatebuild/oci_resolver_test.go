package templatebuild

import (
	"errors"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/ocitest"
)

func TestClientOCIResolver(t *testing.T) {
	reg := ocitest.New(t, []byte("not downloaded by resolution"))
	client, err := oci.NewClient(oci.Options{CAFile: reg.CAFile, AllowPrivateNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	r := NewClientOCIResolver(client)
	for _, suffix := range []string{":latest", "@" + reg.IndexDigest, "@" + reg.ManifestDigest} {
		ref, digest, err := r.ResolveManifestDigest(t.Context(), reg.Image+suffix, "amd64")
		if err != nil || digest != reg.ManifestDigest || ref != reg.Image+"@"+digest {
			t.Errorf("resolved %q to %q, %q: %v", suffix, ref, digest, err)
		}
	}
	if reg.Requests.Load() != 8 {
		t.Fatalf("unexpected registry traffic: %d", reg.Requests.Load())
	}
	for _, tc := range []struct {
		image, arch string
		want        error
	}{
		{reg.Image, "arm64", ErrInvalidSpec},
		{"not a reference", "amd64", ErrInvalidSpec},
		{"169.254.169.254/team/app", "amd64", ErrInvalidSpec},
		{reg.Image + ":missing", "amd64", ErrImageNotFound},
	} {
		_, _, err := r.ResolveManifestDigest(t.Context(), tc.image, tc.arch)
		if !errors.Is(err, tc.want) || errors.Is(err, ErrNotFound) {
			t.Fatalf("%s/%s: %v", tc.image, tc.arch, err)
		}
	}
	if reg.Requests.Load() != 9 {
		t.Fatal("unsupported platform contacted the registry")
	}
}

func TestOCIRecipeSeparatesKeysAndMappings(t *testing.T) {
	spec := BuildSpec{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024}
	digest := "sha256:" + strings.Repeat("1", 64)
	p := BuilderProfile{Arch: "amd64", VolumeSlots: 2, Balloon: true, Vsock: true}
	legacy := p.ImageKey(spec, digest)
	p.OCINative = true
	native := p.ImageKey(spec, digest)
	a, err := ComputeOCITemplateID(legacy)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ComputeOCITemplateID(native)
	if err != nil || a == b || legacy.GeometryKey() != "1:512:1024:2:true:true" || legacy.GeometryKey() == native.GeometryKey() || native.Recipe != "oci-v1" {
		t.Fatalf("legacy and OCI cache namespaces: %+v, %+v, %v", legacy, native, err)
	}
	native.Recipe = "unversioned"
	if _, err := ComputeOCITemplateID(native); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("unknown recipe: %v", err)
	}
}

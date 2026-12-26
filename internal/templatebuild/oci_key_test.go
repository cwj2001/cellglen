package templatebuild

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestOCIContentIdentity(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	key := OCITemplateKey{Version: 1, ManifestDigest: digest, Arch: "amd64", CPUCount: 2, MemoryMB: 128, DiskSizeMB: 256}
	id, err := ComputeOCITemplateID(key)
	canonical := `{"v":1,"manifestDigest":"` + digest + `","arch":"amd64","cpuCount":2,"memoryMB":128,"diskSizeMB":256}`
	if err != nil || id != fmt.Sprintf("tpl-%x", sha256.Sum256([]byte(canonical))) || !ValidTemplateID(id) || ValidBuildID(id) {
		t.Fatalf("canonical ID %q: %v", id, err)
	}
	for _, change := range []func(*OCITemplateKey){
		func(k *OCITemplateKey) { k.VolumeSlots++ }, func(k *OCITemplateKey) { k.Balloon = true },
		func(k *OCITemplateKey) { k.Vsock = true }, func(k *OCITemplateKey) { k.Arch = "arm64" },
		func(k *OCITemplateKey) { k.MemoryMB++ }, func(k *OCITemplateKey) { k.CPUCount++ }, func(k *OCITemplateKey) { k.DiskSizeMB++ },
	} {
		other := key
		change(&other)
		if got, err := ComputeOCITemplateID(other); err != nil || got == id {
			t.Fatalf("identity did not distinguish %+v: %v", other, err)
		}
	}
	if got, _, err := (DigestImageResolver{}).ResolveManifestDigest(t.Context(), "python:stable@"+digest, key.Arch); err != nil || got != "docker.io/library/python@"+digest {
		t.Fatalf("digest passthrough: %q, %v", got, err)
	}
	for _, bad := range []string{"", "repo:", "a//b", "image@sha256:abc", "image@" + strings.ToUpper(digest), "image@" + digest + "@" + digest, "user@registry.example/repo:tag"} {
		if _, err := NormalizeOCIImage(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNormalizeOCIRegistryPort(t *testing.T) {
	for _, tc := range []struct {
		port  string
		valid bool
	}{
		{"0", false},
		{"1", true},
		{"65535", true},
		{"65536", false},
		{"99999", false},
	} {
		for _, ref := range []string{":tag", "@sha256:" + strings.Repeat("a", 64)} {
			image := "registry.example:" + tc.port + "/repo" + ref
			got, err := NormalizeOCIImage(image)
			if tc.valid && (err != nil || got != image) {
				t.Errorf("NormalizeOCIImage(%q) = %q, %v", image, got, err)
			}
			if !tc.valid && !errors.Is(err, ErrInvalidSpec) {
				t.Errorf("NormalizeOCIImage(%q) = %q, %v; want ErrInvalidSpec", image, got, err)
			}
		}
	}
}

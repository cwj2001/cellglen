package templatebuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/fctemplate"
)

// OCIImageResolver resolves a tag to the platform-specific manifest, not the
// digest of a multi-platform index. The returned image must be digest-pinned.
type OCIImageResolver interface {
	ResolveManifestDigest(ctx context.Context, image, arch string) (resolvedImage, manifestDigest string, err error)
}

// DigestImageResolver explicitly selects registry-free digest passthrough.
type DigestImageResolver struct{}

func (DigestImageResolver) ResolveManifestDigest(ctx context.Context, image, arch string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	normalized, err := NormalizeOCIImage(image)
	if err != nil {
		return "", "", err
	}
	_, digest, pinned := strings.Cut(normalized, "@")
	if !pinned {
		return "", "", fmt.Errorf("%w: tag resolution is not configured; supply a digest-pinned image", ErrInvalidSpec)
	}
	return normalized, digest, nil
}

var (
	ociDigest     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ociRegistry   = regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9-]+)*(?::[0-9]{1,5})?$`)
	ociRepository = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*$`)
)

// ValidOCIDigest reports whether digest is a canonical SHA-256 image digest.
func ValidOCIDigest(digest string) bool {
	return ociDigest.MatchString(digest)
}

// NormalizeOCIImage expands the Docker short forms. A tag accompanying a
// digest is only a human-readable annotation and cannot change the pin.
func NormalizeOCIImage(image string) (string, error) {
	bad := fmt.Errorf("%w: invalid OCI image reference", ErrInvalidSpec)
	if image == "" || !fctemplate.ValidBaseImageRef(image) {
		return "", bad
	}
	name, digest, pinned := strings.Cut(image, "@")
	if pinned && !ValidOCIDigest(digest) {
		return "", bad
	}
	tag := "latest"
	if colon := strings.LastIndexByte(name, ':'); colon > strings.LastIndexByte(name, '/') {
		name, tag = name[:colon], name[colon+1:]
		if !tagPattern.MatchString(tag) {
			return "", bad
		}
	}
	registry, repo, qualified := strings.Cut(name, "/")
	if !qualified || !strings.ContainsAny(registry, ".:") && registry != "localhost" {
		registry, repo = "docker.io", name
	}
	registry = strings.ToLower(registry)
	if registry == "index.docker.io" {
		registry = "docker.io"
	}
	if !ociRegistry.MatchString(registry) || !ociRepository.MatchString(repo) {
		return "", bad
	}
	if _, port, hasPort := strings.Cut(registry, ":"); hasPort {
		if value, err := strconv.ParseUint(port, 10, 16); err != nil || value == 0 {
			return "", bad
		}
	}
	if registry == "docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	ref := registry + "/" + repo
	if pinned {
		ref += "@" + digest
	} else {
		ref += ":" + tag
	}
	if !fctemplate.ValidBaseImageRef(ref) {
		return "", bad
	}
	return ref, nil
}

const ociRecipeV1 = "oci-v1"

// ImageKey uses the producer's platform and devices, not the controller's.
func (p BuilderProfile) ImageKey(spec BuildSpec, digest string) OCITemplateKey {
	k := OCITemplateKey{
		Version: 1, Arch: p.Arch, ManifestDigest: digest,
		CPUCount: spec.CPUCount, MemoryMB: spec.MemoryMB, DiskSizeMB: spec.DiskSizeMB,
		VolumeSlots: p.VolumeSlots, Balloon: p.Balloon, Vsock: p.Vsock,
	}
	if p.OCINative {
		k.Recipe = ociRecipeV1
	}
	return k
}

type OCITemplateKey struct {
	Version        int    `json:"v"`
	ManifestDigest string `json:"manifestDigest"`
	Arch           string `json:"arch"`
	CPUCount       int    `json:"cpuCount"`
	MemoryMB       int    `json:"memoryMB"`
	DiskSizeMB     int    `json:"diskSizeMB"`
	VolumeSlots    int    `json:"volumeSlots,omitempty"`
	Balloon        bool   `json:"balloon,omitempty"`
	Vsock          bool   `json:"vsock,omitempty"`
	Recipe         string `json:"recipe,omitempty"`
}

func (k OCITemplateKey) GeometryKey() string {
	geometry := fmt.Sprintf("%d:%d:%d:%d:%t:%t", k.CPUCount, k.MemoryMB, k.DiskSizeMB, k.VolumeSlots, k.Balloon, k.Vsock)
	if k.Recipe != "" {
		geometry += ":" + k.Recipe
	}
	return geometry
}

func ComputeOCITemplateID(key OCITemplateKey) (string, error) {
	if key.Version != 1 || key.Recipe != "" && key.Recipe != ociRecipeV1 ||
		!ValidOCIDigest(key.ManifestDigest) || key.Arch != "amd64" && key.Arch != "arm64" ||
		key.CPUCount < 1 || key.CPUCount > 32 || key.MemoryMB < 128 || key.MemoryMB > 1<<20 ||
		key.DiskSizeMB < 1 || key.DiskSizeMB > 1<<20 || key.VolumeSlots < 0 || key.VolumeSlots > 8 {
		return "", fmt.Errorf("%w: invalid OCI template key", ErrInvalidSpec)
	}
	// Preserve the exact v1 encoding when no native recipe is selected.
	canonical, err := json.Marshal(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "tpl-" + hex.EncodeToString(sum[:]), nil
}

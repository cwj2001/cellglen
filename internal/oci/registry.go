// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Client can be shared by concurrent pulls. Challenge state is local
// to each resolution, and all connections bypass environment proxies.
type Client struct {
	http, privateHTTP *http.Client
	caHosts           map[string]bool
	limits            Limits

	credentialsFile string
	credentialsMu   sync.Mutex
	credentialsStat os.FileInfo
	credentials     map[string]credentials
}

func (l Limits) withDefaults(base Limits) (Limits, error) {
	if l.MaxLayerBytes == 0 {
		l.MaxLayerBytes = base.MaxLayerBytes
	}
	if l.MaxTotalBytes == 0 {
		l.MaxTotalBytes = base.MaxTotalBytes
	}
	if l.MaxFiles == 0 {
		l.MaxFiles = base.MaxFiles
	}
	if l.MaxLayerBytes < 0 || l.MaxLayerBytes == math.MaxInt64 ||
		l.MaxTotalBytes < 0 || l.MaxTotalBytes == math.MaxInt64 ||
		l.MaxFiles < 0 || int64(l.MaxFiles) == math.MaxInt64 {
		return Limits{}, errors.New("invalid OCI extraction limits")
	}
	return l, nil
}

func NewClient(opts Options) (*Client, error) {
	limits, err := opts.Limits.withDefaults(Limits{MaxLayerBytes: 4 << 30, MaxTotalBytes: 16 << 30, MaxFiles: 1_000_000})
	if err != nil {
		return nil, err
	}
	c := &Client{limits: limits, credentialsFile: opts.CredentialsFile}
	if c.credentialsFile != "" {
		c.credentials, c.credentialsStat, err = loadCredentials(c.credentialsFile)
		if err != nil {
			return nil, err
		}
	}
	if err := c.configureHTTP(opts); err != nil {
		return nil, err
	}
	return c, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("unreadable or oversized OCI data")
	}
	return b, nil
}

type manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	ArtifactType  string       `json:"artifactType,omitempty"`
	Manifests     []descriptor `json:"manifests"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

var errDigest = errors.New("OCI digest mismatch")

func (d descriptor) valid(maxSize int64) bool {
	return digestPattern.MatchString(d.Digest) && d.Size > 0 && d.Size <= maxSize
}

func (s *session) metadata(ctx context.Context, kind, key string, expected descriptor) ([]byte, string, string, error) {
	resp, err := s.fetch(ctx, kind, key)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	limit := int64(maxMetadataBytes)
	if expected.Size != 0 {
		limit = expected.Size
	}
	data, err := readBounded(resp.Body, limit)
	if err != nil || expected.Size != 0 && int64(len(data)) != expected.Size {
		return nil, "", "", errors.New("invalid OCI metadata size or response")
	}
	hash := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(hash[:])
	header := resp.Header.Get("Docker-Content-Digest")
	if expected.Digest != "" && digest != expected.Digest || header != "" && digest != header {
		return nil, "", "", errDigest
	}
	media, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return data, digest, strings.TrimSpace(media), nil
}

var errNoPlatform = fmt.Errorf("%w: index lacks a valid linux/amd64 descriptor", ErrUnsupportedPlatform)

// Never treat an attestation as a candidate just because it describes
// linux/amd64. Only a nested index can omit platform information.
func (d descriptor) priority() int {
	if !d.valid(maxMetadataBytes) || d.ArtifactType != "" || d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
		return -1
	}
	if d.Platform != nil && !d.Platform.supported() {
		return -1
	}
	switch strings.ToLower(d.MediaType) {
	case manifestType, dockerManifest:
		if d.Platform != nil {
			return 0
		}
	case indexType, dockerList:
		if d.Platform != nil {
			return 1
		}
		return 2
	}
	return -1
}

// Bound both nesting and fan-out. Only a missing platform permits trying
// another branch: integrity, transport and format errors are terminal.
func (s *session) imageManifest(ctx context.Context, key string, expected descriptor, depth int, remaining *int) (manifest, string, error) {
	if depth >= 4 || *remaining == 0 {
		return manifest{}, "", errors.New("OCI index traversal limit exceeded")
	}
	*remaining--
	data, digest, media, err := s.metadata(ctx, "manifests", key, expected)
	if err != nil {
		return manifest{}, "", err
	}
	var m manifest
	if json.Unmarshal(data, &m) != nil || m.SchemaVersion != 2 || m.ArtifactType != "" {
		return manifest{}, "", errors.New("invalid OCI image manifest")
	}
	if m.MediaType == "" {
		m.MediaType = media
	}
	if expected.MediaType != "" && !strings.EqualFold(expected.MediaType, m.MediaType) ||
		media != "" && !strings.EqualFold(media, m.MediaType) {
		return manifest{}, "", errors.New("inconsistent OCI manifest media type")
	}
	switch strings.ToLower(m.MediaType) {
	case manifestType, dockerManifest:
		return m, digest, nil
	case indexType, dockerList:
		for rank := range 3 {
			for _, child := range m.Manifests {
				if child.priority() != rank {
					continue
				}
				selected, pin, err := s.imageManifest(ctx, child.Digest, child, depth+1, remaining)
				if !errors.Is(err, errNoPlatform) {
					return selected, pin, err
				}
			}
		}
		return manifest{}, "", errNoPlatform
	default:
		return manifest{}, "", errors.New("unsupported OCI manifest media type")
	}
}

func (s *session) resolve(ctx context.Context, limits Limits) error {
	key := s.ref.Tag
	if s.ref.Digest != "" {
		key = s.ref.Digest
	}
	remaining := 16
	m, digest, err := s.imageManifest(ctx, key, descriptor{Digest: s.ref.Digest}, 0, &remaining)
	if err != nil {
		return err
	}
	if !m.Config.valid(maxMetadataBytes) || m.Config.MediaType != configType && m.Config.MediaType != dockerConfig {
		return errors.New("invalid OCI config descriptor")
	}
	if err := validateLayers(m.Layers, limits); err != nil {
		return err
	}
	config, _, _, err := s.metadata(ctx, "blobs", m.Config.Digest, m.Config)
	if err != nil {
		return err
	}
	s.runtime, err = ParseImageConfig(config)
	if err != nil {
		return err
	}
	s.ref.Tag, s.ref.Digest = "", digest
	s.layers = m.Layers
	return nil
}

func validateLayers(layers []descriptor, limits Limits) error {
	if layers == nil || len(layers) > maxLayers {
		return errors.New("invalid OCI layer count")
	}
	remaining := limits.MaxTotalBytes
	for _, layer := range layers {
		if !layer.valid(min(remaining, limits.MaxLayerBytes)) {
			return errors.New("invalid or oversized OCI layer descriptor")
		}
		switch layer.MediaType {
		case layerTar, layerGzip, layerZstd, dockerLayerTar, dockerLayerGzip:
		default:
			return errors.New("unsupported OCI layer media type")
		}
		remaining -= layer.Size
	}
	return nil
}

// Resolve verifies metadata without downloading layers. The result can be
// passed to PullResolved on this client without repeating negotiation or GETs.
func (c *Client) Resolve(ctx context.Context, image string) (Image, error) {
	s, err := c.session(image)
	if err != nil {
		return Image{}, err
	}
	if err := s.resolve(ctx, c.limits); err != nil {
		return Image{}, err
	}
	return Image{Reference: s.ref, Runtime: s.runtime.clone(), plan: s}, nil
}

// A caller can modify the visible defaults without changing the verified
// plan used for extraction, including concurrent pulls from the same plan.
func (spec ImageRuntimeSpec) clone() ImageRuntimeSpec {
	spec.Env = maps.Clone(spec.Env)
	spec.Entrypoint = slices.Clone(spec.Entrypoint)
	spec.Cmd = slices.Clone(spec.Cmd)
	spec.ExposedPorts = maps.Clone(spec.ExposedPorts)
	return spec
}

func (s *session) layer(ctx context.Context, e *extractor, d descriptor) error {
	resp, err := s.fetch(ctx, "blobs", d.Digest)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if header := resp.Header.Get("Docker-Content-Digest"); header != "" && header != d.Digest {
		return errDigest
	}
	if resp.ContentLength >= 0 && resp.ContentLength != d.Size {
		return errors.New("OCI layer size mismatch")
	}
	h := sha256.New()
	wire := &io.LimitedReader{R: resp.Body, N: d.Size + 1}
	if err := e.apply(ctx, io.TeeReader(wire, h), d.MediaType); err != nil {
		return err
	}
	if wire.N != 1 || "sha256:"+hex.EncodeToString(h.Sum(nil)) != d.Digest {
		return errDigest
	}
	return nil
}

// Pull downloads and verifies each blob once. The destination must be absent
// or an empty directory on the same filesystem as its parent. Publication is
// atomic: no unverified layer or incomplete runtime handoff becomes visible.
func (c *Client) Pull(ctx context.Context, image, rootfs string, opts ...PullOptions) (Image, error) {
	s, err := c.session(image)
	if err != nil {
		return Image{}, err
	}
	return s.pull(ctx, rootfs, opts)
}

// PullResolved uses the original verified manifest and auth scope, not
// mutable fields or a new lookup of the tag. An expired token may refresh.
func (c *Client) PullResolved(ctx context.Context, resolved Image, rootfs string, opts ...PullOptions) (Image, error) {
	s := resolved.plan
	if s == nil || s.client != c || s.ref != resolved.Reference {
		return Image{}, errors.New("invalid OCI resolution for this client")
	}
	return s.pull(ctx, rootfs, opts)
}

// Copy the session by value so that authorization refresh is local to a pull.
func (s session) pull(ctx context.Context, rootfs string, opts []PullOptions) (Image, error) {
	limits := s.client.limits
	var stagingReadable bool
	if len(opts) > 1 {
		return Image{}, errors.New("expected at most one set of OCI pull options")
	}
	if len(opts) == 1 {
		requested, err := opts[0].Limits.withDefaults(limits)
		if err != nil {
			return Image{}, err
		}
		limits = Limits{
			MaxLayerBytes: min(limits.MaxLayerBytes, requested.MaxLayerBytes),
			MaxTotalBytes: min(limits.MaxTotalBytes, requested.MaxTotalBytes),
			MaxFiles:      min(limits.MaxFiles, requested.MaxFiles),
		}
		stagingReadable = opts[0].StagingReadable
	}
	rootfs = filepath.Clean(rootfs)
	if rootfs == "." || rootfs == "/" || filepath.Base(rootfs) == ".." {
		return Image{}, errors.New("invalid OCI rootfs destination")
	}
	if st, err := os.Lstat(rootfs); err == nil {
		if !st.IsDir() {
			return Image{}, errors.New("OCI rootfs destination must be a directory")
		}
		f, err := os.Open(rootfs)
		if err != nil {
			return Image{}, err
		}
		_, err = f.Readdirnames(1)
		f.Close()
		if err != io.EOF {
			return Image{}, errors.New("OCI rootfs destination must be empty")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Image{}, err
	}
	if s.layers == nil {
		if err := s.resolve(ctx, limits); err != nil {
			return Image{}, err
		}
	} else {
		if err := validateLayers(s.layers, limits); err != nil {
			return Image{}, err
		}
		s.runtime = s.runtime.clone()
	}
	stage, err := os.MkdirTemp(filepath.Dir(rootfs), ".cellglen-oci-*")
	if err != nil {
		return Image{}, err
	}
	root, err := os.OpenRoot(stage)
	if err != nil {
		os.Remove(stage)
		return Image{}, err
	}
	defer root.Close()
	e := extractor{root: root, limits: limits, stagingReadable: stagingReadable}
	published := false
	defer func() {
		if !published {
			// Restrictive directory permissions from a lower layer may block
			// RemoveAll. Use the same no-follow deletion as opaque whiteouts.
			cleanup := layerChanges{extractor: &e, ctx: context.Background(), dirs: make(map[string]os.FileMode)}
			_ = cleanup.removeChildren(".")
			_ = os.Remove(stage)
		}
	}()
	for i, d := range s.layers {
		if err := s.layer(ctx, &e, d); err != nil {
			return Image{}, fmt.Errorf("layer %d: %w", i, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return Image{}, err
	}
	if err := writeRuntimeSpec(root, s.runtime, stagingReadable); err != nil {
		return Image{}, err
	}
	if err := e.restoreRootModTime(); err != nil {
		return Image{}, err
	}
	ownership := e.ownershipManifest()
	if err := ctx.Err(); err != nil {
		return Image{}, err
	}
	if err := root.Chmod(".", e.rootMode()); err != nil {
		return Image{}, err
	}
	// Unlike os.Rename, rename(2) permits replacing an empty directory.
	if err := unix.Rename(stage, rootfs); err != nil {
		return Image{}, err
	}
	published = true
	return Image{Reference: s.ref, Runtime: s.runtime, Ownership: ownership}, nil
}

// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Client can be shared by concurrent pulls. Authentication state is local
// to each resolution, and all connections bypass environment proxies.
type Client struct {
	http        *http.Client
	credentials credentials
	limits      Limits
}

func NewClient(opts Options) (*Client, error) {
	limits := opts.Limits
	if limits.MaxLayerBytes == 0 {
		limits.MaxLayerBytes = 4 << 30
	}
	if limits.MaxTotalBytes == 0 {
		limits.MaxTotalBytes = 16 << 30
	}
	if limits.MaxFiles == 0 {
		limits.MaxFiles = 1_000_000
	}
	if limits.MaxLayerBytes < 0 || limits.MaxLayerBytes == math.MaxInt64 || limits.MaxTotalBytes < 0 || limits.MaxFiles < 0 {
		return nil, errors.New("invalid OCI extraction limits")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		f, err := os.Open(opts.CAFile)
		if err != nil {
			return nil, errors.New("cannot open registry CA file")
		}
		pem, err := readBounded(f, maxMetadataBytes)
		f.Close()
		if err != nil {
			return nil, errors.New("cannot read registry CA file")
		}
		cfg.RootCAs, err = x509.SystemCertPool()
		if err != nil || !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid registry CA file")
		}
	}
	c := &Client{limits: limits}
	if opts.CredentialsFile != "" {
		var err error
		c.credentials, err = loadCredentials(opts.CredentialsFile)
		if err != nil {
			return nil, err
		}
	}
	c.http = &http.Client{
		Transport: &http.Transport{
			Proxy: nil, TLSClientConfig: cfg, DisableCompression: true,
			DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
			MaxResponseHeaderBytes: 128 << 10, IdleConnTimeout: 90 * time.Second,
		},
		Timeout:       15 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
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

func (s *session) resolve(ctx context.Context) (Image, []descriptor, error) {
	key := s.ref.Tag
	if s.ref.Digest != "" {
		key = s.ref.Digest
	}
	expected := descriptor{Digest: s.ref.Digest}
	for range 4 {
		data, digest, media, err := s.metadata(ctx, "manifests", key, expected)
		if err != nil {
			return Image{}, nil, err
		}
		var m manifest
		if json.Unmarshal(data, &m) != nil || m.SchemaVersion != 2 {
			return Image{}, nil, errors.New("invalid OCI manifest")
		}
		if m.MediaType == "" {
			m.MediaType = media
		}
		if expected.MediaType != "" && expected.MediaType != m.MediaType || media != "" && media != m.MediaType {
			return Image{}, nil, errors.New("inconsistent OCI manifest media type")
		}
		switch m.MediaType {
		case indexType, dockerList:
			var selected descriptor
			for _, entry := range m.Manifests {
				if entry.Platform != nil && entry.Platform.supported() {
					selected = entry
					break
				}
			}
			if !selected.valid(maxMetadataBytes) || selected.MediaType == "" {
				return Image{}, nil, errors.New("index lacks a valid linux/amd64 descriptor")
			}
			key, expected = selected.Digest, selected
		case manifestType, dockerManifest:
			if err := m.validate(s.client.limits); err != nil {
				return Image{}, nil, err
			}
			config, _, _, err := s.metadata(ctx, "blobs", m.Config.Digest, m.Config)
			if err != nil {
				return Image{}, nil, err
			}
			spec, err := ParseImageConfig(config)
			if err != nil {
				return Image{}, nil, err
			}
			ref := s.ref
			ref.Tag, ref.Digest = "", digest
			return Image{Reference: ref, Runtime: spec}, m.Layers, nil
		default:
			return Image{}, nil, errors.New("unsupported OCI manifest media type")
		}
	}
	return Image{}, nil, errors.New("too many nested OCI indexes")
}

func (m *manifest) validate(limits Limits) error {
	if !m.Config.valid(maxMetadataBytes) || m.Config.MediaType != configType && m.Config.MediaType != dockerConfig {
		return errors.New("invalid OCI config descriptor")
	}
	if m.Layers == nil || len(m.Layers) > maxLayers {
		return errors.New("invalid OCI layer count")
	}
	remaining := limits.MaxTotalBytes
	for _, layer := range m.Layers {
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

// Resolve verifies metadata without downloading layers. Pass Reference.String()
// to Pull to keep a later download pinned even if a registry tag moves.
func (c *Client) Resolve(ctx context.Context, image string) (Image, error) {
	s, err := c.session(image)
	if err != nil {
		return Image{}, err
	}
	resolved, _, err := s.resolve(ctx)
	return resolved, err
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
func (c *Client) Pull(ctx context.Context, image, rootfs string) (Image, error) {
	s, err := c.session(image)
	if err != nil {
		return Image{}, err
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
	resolved, layers, err := s.resolve(ctx)
	if err != nil {
		return Image{}, err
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
	e := extractor{root: root, limits: c.limits}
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
	for i, d := range layers {
		if err := s.layer(ctx, &e, d); err != nil {
			return Image{}, fmt.Errorf("layer %d: %w", i, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return Image{}, err
	}
	if err := writeRuntimeSpec(root, resolved.Runtime); err != nil {
		return Image{}, err
	}
	if err := os.Chmod(stage, 0o755); err != nil {
		return Image{}, err
	}
	// Unlike os.Rename, rename(2) permits replacing an empty directory.
	if err := unix.Rename(stage, rootfs); err != nil {
		return Image{}, err
	}
	published = true
	return resolved, nil
}

// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

// Package oci pulls linux/amd64 images from HTTPS Distribution registries
// without a container daemon or an external credential helper.
package oci

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	indexType        = "application/vnd.oci.image.index.v1+json"
	dockerList       = "application/vnd.docker.distribution.manifest.list.v2+json"
	manifestType     = "application/vnd.oci.image.manifest.v1+json"
	dockerManifest   = "application/vnd.docker.distribution.manifest.v2+json"
	configType       = "application/vnd.oci.image.config.v1+json"
	dockerConfig     = "application/vnd.docker.container.image.v1+json"
	layerTar         = "application/vnd.oci.image.layer.v1.tar"
	layerGzip        = layerTar + "+gzip"
	layerZstd        = layerTar + "+zstd"
	dockerLayerTar   = "application/vnd.docker.image.rootfs.diff.tar"
	dockerLayerGzip  = dockerLayerTar + ".gzip"
	maxMetadataBytes = 4 << 20
	maxLayers        = 512
)

// Limits bound both wire and expanded layers, cumulatively across one pull.
// Zero fields select defaults. MaxFiles counts archive entries, not just the
// visible files left after whiteouts.
type Limits struct {
	MaxLayerBytes int64
	MaxTotalBytes int64
	MaxFiles      int
}

type Options struct {
	CAFile string
	// CredentialsFile is a mode-0600 JSON file with registry, username and
	// password strings. tokenHost optionally authorizes a separate HTTPS
	// issuer to receive Basic credentials in a Bearer exchange.
	CredentialsFile string
	Limits          Limits
}

type Reference struct {
	Registry   string
	Repository string
	Tag        string
	Digest     string
}

func (r Reference) String() string {
	name := r.Registry + "/" + r.Repository
	if r.Digest != "" {
		return name + "@" + r.Digest
	}
	return name + ":" + r.Tag
}

// Image identifies the selected platform manifest, never a mutable tag or
// the digest of a parent index.
type Image struct {
	Reference Reference
	Runtime   ImageRuntimeSpec
}

type descriptor struct {
	MediaType string    `json:"mediaType"`
	Size      int64     `json:"size"`
	Digest    string    `json:"digest"`
	Platform  *platform `json:"platform,omitempty"`
}

type platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

func (p platform) supported() bool {
	return p.OS == "linux" && p.Architecture == "amd64" && (p.Variant == "" || p.Variant == "v1")
}

var (
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	tagPattern    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	repoPattern   = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+|/)[a-z0-9]+)*$`)
	hostLabel     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	errReference  = errors.New("invalid OCI image reference")
)

func registryName(raw string) (string, error) {
	host := strings.ToLower(raw)
	switch host {
	case "index.docker.io", "registry-1.docker.io":
		return "docker.io", nil
	}
	name := host
	if strings.Contains(host, ":") && !strings.HasSuffix(host, "]") {
		var port string
		var err error
		name, port, err = net.SplitHostPort(host)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || n == 0 {
			return "", errReference
		}
	}
	if strings.HasPrefix(host, "[") {
		ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]"))
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", errReference
		}
		return host, nil
	}
	if len(name) > 253 {
		return "", errReference
	}
	for label := range strings.SplitSeq(name, ".") {
		if !hostLabel.MatchString(label) {
			return "", errReference
		}
	}
	return host, nil
}

// ParseReference applies Docker Hub shorthand and prefers a digest over a
// tag when both are present. URLs and inline credentials are not references.
func ParseReference(raw string) (Reference, error) {
	if len(raw) > 512 {
		return Reference{}, errReference
	}
	name, digest, pinned := strings.Cut(raw, "@")
	if pinned && !digestPattern.MatchString(digest) {
		return Reference{}, errReference
	}
	tag := "latest"
	if colon := strings.LastIndexByte(name, ':'); colon > strings.LastIndexByte(name, '/') {
		name, tag = name[:colon], name[colon+1:]
		if !tagPattern.MatchString(tag) {
			return Reference{}, errReference
		}
	}
	if pinned {
		tag = ""
	}
	registry := "docker.io"
	if first, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		var err error
		registry, err = registryName(first)
		if err != nil {
			return Reference{}, err
		}
		name = rest
	}
	if registry == "docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	if len(registry)+1+len(name) > 255 || !repoPattern.MatchString(name) {
		return Reference{}, errReference
	}
	return Reference{Registry: registry, Repository: name, Tag: tag, Digest: digest}, nil
}

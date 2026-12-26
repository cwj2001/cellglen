// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

// Package oci pulls linux/amd64 images from HTTPS Distribution registries
// without a container daemon or an external credential helper.
package oci

import (
	"errors"
	"net"
	"net/netip"
	"os"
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
	// CAHosts lists exact HTTPS authorities (including non-default ports)
	// that use CAFile instead of the system roots. A cross-origin request
	// can use private roots only if both endpoints are listed. With no list,
	// CAFile is used only for the original registry, never a foreign host.
	CAFile  string
	CAHosts []string

	// A nonempty list grants only the listed private networks, even when
	// AllowPrivateNetworks is true. Neither can grant slot or metadata IPs.
	AllowPrivateNetworks bool
	AllowedCIDRs         []netip.Prefix

	// CredentialsFile is mode-0600 JSON: {registry,username,password,tokenHost?}
	// or {"registries":{"host[:port]":{username,password,tokenHost?}}}.
	// tokenHost authorizes a separate HTTPS issuer to receive Basic credentials.
	CredentialsFile string
	Limits          Limits
}

// PullOptions controls a single pull without changing the client.
type PullOptions struct {
	// Nonzero limits can narrow, but never raise, the client limits.
	Limits Limits

	// StagingReadable gives the host owner read access to regular files
	// and full access to directories without changing Image.Ownership.
	StagingReadable bool
}

// OwnershipFile is reserved for builders serializing Image.Ownership.
const OwnershipFile = ".cellglen-ownership.json"

// EnvdInitFile is reserved for the builder's guest init binary.
const EnvdInitFile = ".cellglen-envd"

var (
	ErrInvalidReference        = errors.New("invalid OCI image reference")
	ErrUnsupportedPlatform     = errors.New("unsupported OCI image platform")
	ErrNotFound                = errors.New("OCI manifest or blob not found")
	ErrDestinationNotPermitted = errors.New("registry destination not permitted")
	ErrUnauthorized            = errors.New("registry authorization failed")
)

// FileOwnership describes the guest inode, not the unprivileged host staging
// account. Path is root-relative ("." denotes the root); Mode contains
// permissions and the directory sticky bit, never set-id or file type bits.
type FileOwnership struct {
	Path string      `json:"path"`
	UID  uint32      `json:"uid"`
	GID  uint32      `json:"gid"`
	Mode os.FileMode `json:"mode"`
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
	// Ownership is populated only after extraction and sorted by Path.
	Ownership []FileOwnership
	// Only Resolve returns a reusable plan. Its verified descriptors,
	// runtime and credentials are never caller-controlled or serialized.
	plan *session
}

type descriptor struct {
	MediaType    string            `json:"mediaType"`
	Size         int64             `json:"size"`
	Digest       string            `json:"digest"`
	Platform     *platform         `json:"platform,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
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
)

// ValidateAuthority reports whether raw is a valid HTTPS registry authority
// accepted by Client options such as CAHosts.
func ValidateAuthority(raw string) error {
	_, err := canonicalAuthority(raw)
	return err
}

// canonicalAuthority preserves actual origin boundaries. Docker's registry
// aliases apply to image names, not to credential issuers or TLS redirects.
func canonicalAuthority(raw string) (string, error) {
	host := strings.ToLower(raw)
	if host == "" {
		return "", ErrInvalidReference
	}
	name, suffix := host, ""
	if strings.Contains(host, ":") && !strings.HasSuffix(host, "]") {
		var port string
		var err error
		name, port, err = net.SplitHostPort(host)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || n == 0 {
			return "", ErrInvalidReference
		}
		if n != 443 {
			suffix = ":" + strconv.FormatUint(n, 10)
		}
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	if strings.HasPrefix(host, "[") {
		ip, err := netip.ParseAddr(name)
		if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
			return "", ErrInvalidReference
		}
		return "[" + ip.String() + "]" + suffix, nil
	}
	if len(name) > 253 {
		return "", ErrInvalidReference
	}
	for label := range strings.SplitSeq(name, ".") {
		if !hostLabel.MatchString(label) {
			return "", ErrInvalidReference
		}
	}
	return name + suffix, nil
}

func registryName(raw string) (string, error) {
	host, err := canonicalAuthority(raw)
	if host == "index.docker.io" || host == "registry-1.docker.io" {
		return "docker.io", nil
	}
	return host, err
}

// ParseReference applies Docker Hub shorthand and prefers a digest over a
// tag when both are present. URLs and inline credentials are not references.
func ParseReference(raw string) (Reference, error) {
	if len(raw) > 512 {
		return Reference{}, ErrInvalidReference
	}
	name, digest, pinned := strings.Cut(raw, "@")
	if pinned && !digestPattern.MatchString(digest) {
		return Reference{}, ErrInvalidReference
	}
	tag := "latest"
	if colon := strings.LastIndexByte(name, ':'); colon > strings.LastIndexByte(name, '/') {
		name, tag = name[:colon], name[colon+1:]
		if !tagPattern.MatchString(tag) {
			return Reference{}, ErrInvalidReference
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
		return Reference{}, ErrInvalidReference
	}
	return Reference{Registry: registry, Repository: name, Tag: tag, Digest: digest}, nil
}

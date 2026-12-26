// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"
)

// RuntimeSpecFile is the guest runtime handoff. Never serialize the raw
// config (which can include build history) or registry credentials into a VM.
const RuntimeSpecFile = ".cellglen-image.json"

const runtimeSpecMode = 0o600

type ImageRuntimeSpec struct {
	Env          map[string]string   `json:"env,omitempty"`
	WorkingDir   string              `json:"workingDir,omitempty"`
	User         string              `json:"user,omitempty"`
	Entrypoint   []string            `json:"entrypoint,omitzero"`
	Cmd          []string            `json:"cmd,omitzero"`
	ExposedPorts map[string]struct{} `json:"exposedPorts,omitempty"`
}

// EffectiveArgs returns Entrypoint followed by Cmd in an independent slice.
func (s ImageRuntimeSpec) EffectiveArgs() []string {
	n := len(s.Entrypoint) + len(s.Cmd)
	if n == 0 && s.Entrypoint == nil {
		return nil
	}
	args := make([]string, 0, n)
	args = append(args, s.Entrypoint...)
	return append(args, s.Cmd...)
}

// IsProtectedEnv applies even if the platform has not set the variable yet.
// Clients disagree about case, notably for http_proxy and NO_PROXY.
func IsProtectedEnv(key string) bool {
	switch strings.ToUpper(key) {
	case "E2B_SANDBOX", "BASH_ENV", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
		"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "PIP_CERT",
		"GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED", "HTTP_PROXY", "HTTPS_PROXY",
		"ALL_PROXY", "NO_PROXY", "FTP_PROXY":
		return true
	}
	return false
}

var errConfig = errors.New("invalid OCI image config")

const maxExposedPorts = 1024

// configString disallows JSON null where a string value is required. The
// enclosing slices and maps may still be null.
type configString string

func (s *configString) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return errConfig
	}
	return json.Unmarshal(data, (*string)(s))
}

type configStrings []configString

func (s configStrings) strings() []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s))
	for i, value := range s {
		out[i] = string(value)
	}
	return out
}

func validUserPart(part string) bool {
	if part == "" || strings.ContainsFunc(part, func(r rune) bool {
		return r == ':' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return false
	}
	// Keep account names, but never let malformed decimal IDs fall back to
	// names. The all-ones ID is reserved by the Linux credential syscalls.
	digits := part
	if part[0] == '+' || part[0] == '-' {
		digits = part[1:]
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return true
		}
	}
	id, err := strconv.ParseUint(part, 10, 32)
	return err == nil && id != math.MaxUint32
}

func (s *ImageRuntimeSpec) validate() error {
	if s.WorkingDir != "" {
		if strings.ContainsFunc(s.WorkingDir, unicode.IsControl) {
			return errConfig
		}
		if !path.IsAbs(s.WorkingDir) {
			s.WorkingDir = "/" + s.WorkingDir
		}
		s.WorkingDir = path.Clean(s.WorkingDir)
	}
	if s.User != "" {
		user, group, hasGroup := strings.Cut(s.User, ":")
		if !validUserPart(user) || hasGroup && !validUserPart(group) {
			return errConfig
		}
	}
	if len(s.ExposedPorts) > maxExposedPorts {
		return errConfig
	}
	for key := range s.ExposedPorts {
		port, protocol, hasProtocol := strings.Cut(key, "/")
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || hasProtocol && protocol != "tcp" && protocol != "udp" {
			return errConfig
		}
	}
	for k, v := range s.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return errConfig
		}
		if IsProtectedEnv(k) {
			delete(s.Env, k)
		}
	}
	for _, args := range [][]string{s.Entrypoint, s.Cmd} {
		for _, arg := range args {
			if strings.ContainsRune(arg, 0) {
				return errConfig
			}
		}
	}
	return nil
}

// ParseImageConfig checks the image itself, including single-platform pulls
// with no platform descriptor and indexes with incorrect platform labels.
func ParseImageConfig(data []byte) (ImageRuntimeSpec, error) {
	var image struct {
		platform
		Config struct {
			Env          configStrings
			WorkingDir   string
			User         string
			Entrypoint   configStrings
			Cmd          configStrings
			ExposedPorts map[string]struct{}
		} `json:"config"`
	}
	if len(data) > maxMetadataBytes || json.Unmarshal(data, &image) != nil {
		return ImageRuntimeSpec{}, errConfig
	}
	if !image.supported() {
		return ImageRuntimeSpec{}, fmt.Errorf("%w: image must target linux/amd64", ErrUnsupportedPlatform)
	}
	c := image.Config
	spec := ImageRuntimeSpec{
		Env: make(map[string]string, len(c.Env)), WorkingDir: c.WorkingDir, User: c.User,
		Entrypoint: c.Entrypoint.strings(), Cmd: c.Cmd.strings(), ExposedPorts: c.ExposedPorts,
	}
	for _, entry := range c.Env {
		key, value, ok := strings.Cut(string(entry), "=")
		if !ok {
			return ImageRuntimeSpec{}, errConfig
		}
		spec.Env[key] = value
	}
	if err := spec.validate(); err != nil {
		return ImageRuntimeSpec{}, err
	}
	return spec, nil
}

func writeRuntimeSpec(root *os.Root, spec ImageRuntimeSpec, stagingReadable bool) error {
	data, err := json.Marshal(spec)
	if err != nil || len(data) > maxMetadataBytes {
		return errConfig
	}
	f, err := root.OpenFile(RuntimeSpecFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, runtimeSpecMode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if stagingReadable {
		// Ensure the builder can read the handoff even with a restrictive umask.
		if err := f.Chmod(runtimeSpecMode); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// ReadRuntimeSpec loads the guest handoff without following an image-provided
// symlink, blocking on a FIFO, or trusting a pre-filtered environment.
func ReadRuntimeSpec(root *os.Root) (ImageRuntimeSpec, error) {
	// os.Root.OpenFile resolves in-root links itself. Open the single leaf
	// relative to a pinned descriptor so O_NOFOLLOW applies at the kernel.
	dir, err := root.Open(".")
	if err != nil {
		return ImageRuntimeSpec{}, err
	}
	fd, err := unix.Openat(int(dir.Fd()), RuntimeSpecFile, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	dir.Close()
	if err != nil {
		return ImageRuntimeSpec{}, err
	}
	f := os.NewFile(uintptr(fd), RuntimeSpecFile)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ImageRuntimeSpec{}, errConfig
	}
	data, err := readBounded(f, maxMetadataBytes)
	var spec ImageRuntimeSpec
	wire := struct {
		*ImageRuntimeSpec
		Env        map[string]configString `json:"env"`
		Entrypoint configStrings           `json:"entrypoint"`
		Cmd        configStrings           `json:"cmd"`
	}{ImageRuntimeSpec: &spec}
	if err != nil || json.Unmarshal(data, &wire) != nil {
		return ImageRuntimeSpec{}, errConfig
	}
	if wire.Env != nil {
		spec.Env = make(map[string]string, len(wire.Env))
		for key, value := range wire.Env {
			spec.Env[key] = string(value)
		}
	}
	spec.Entrypoint = wire.Entrypoint.strings()
	spec.Cmd = wire.Cmd.strings()
	if err := spec.validate(); err != nil {
		return ImageRuntimeSpec{}, err
	}
	return spec, nil
}

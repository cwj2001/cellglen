// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

// Package guestvolume defines the host-to-guest volume management contract.
package guestvolume

import (
	"errors"
	"path"
	"strings"
)

const (
	MountPath       = "/internal/volumes/mount"
	UnmountPath     = "/internal/volumes/unmount"
	SyncPath        = "/internal/volumes/sync"
	MaxMountPathLen = 256
)

// Request describes a guest block device and its expected mount.
// A zero size requests any capacity larger than the template placeholder.
type Request struct {
	Device         string `json:"device"`
	MountPath      string `json:"mountPath"`
	SizeBytes      int64  `json:"sizeBytes"`
	ReadOnly       bool   `json:"readOnly"`
	ResumeExisting bool   `json:"resumeExisting,omitempty"`
	// RequireExisting verifies a restored mount without modifying the guest.
	RequireExisting bool `json:"requireExisting,omitempty"`
}

// ValidateMountPath restricts guest targets to canonical paths in volume roots.
func ValidateMountPath(p string) error {
	if len(p) < 2 || len(p) > MaxMountPathLen || p[0] != '/' || strings.HasSuffix(p, "/") {
		return errors.New("mount path")
	}
	for i := range len(p) {
		if p[i] < '!' || p[i] > '~' || p[i] == '\\' {
			return errors.New("mount path character")
		}
	}
	for part := range strings.SplitSeq(p[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return errors.New("mount path segment")
		}
	}
	if path.Clean(p) != p {
		return errors.New("noncanonical mount path")
	}
	root, _, _ := strings.Cut(p[1:], "/")
	switch root {
	case "proc", "sys", "dev", "etc", "run", "usr", "bin", "sbin", "lib", "lib64", "boot", "root", "tmp", "var", "dataset":
		return errors.New("reserved mount path")
	case "workspace", "mnt", "data", "volumes":
		return nil
	case "opt":
		if p == "/opt/volumes" || strings.HasPrefix(p, "/opt/volumes/") {
			return nil
		}
	}
	return errors.New("mount root")
}

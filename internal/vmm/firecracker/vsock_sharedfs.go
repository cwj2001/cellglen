package firecracker

import (
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	SharedFSVsockPort  uint32 = 49984
	SharedFSSocketName        = "sharedfs.sock"
	JailSharedFSSock          = JailVsockSock + "_49984"
	MaxSharedDirMounts        = 8
	MaxSharedDirDepth         = 128
)

// HostSharedFSUDSPath is the worker-owned listener mounted at JailSharedFSSock
// in the monitor's private jail. The parent is the same directory as its disk.
func HostSharedFSUDSPath(home, vmID string) (string, error) {
	if !canonicalSharedPath(home) || !validID.MatchString(vmID) {
		return "", errors.New("invalid sharedfs home directory or VM ID")
	}
	socket := path.Join(home, "vms", vmID, SharedFSSocketName)
	if len(socket) >= 4096 {
		return "", errors.New("sharedfs socket path too long")
	}
	return socket, nil
}

// SharedDirMountSpec grants one mount of a named export. SubPath selects
// the host-side pin and is never sent to the guest.
type SharedDirMountSpec struct {
	Name      string `json:"name"`
	MountID   string `json:"mountID,omitempty"`
	GuestPath string `json:"guestPath"`
	ReadOnly  bool   `json:"readOnly"`
	SubPath   string `json:"subPath,omitempty"` // Empty selects the export root.
}

// GrantKey identifies this mount in Hello, including legacy name-only grants.
func (s SharedDirMountSpec) GrantKey() string {
	if s.MountID != "" {
		return s.MountID
	}
	return s.Name
}

func (s *SharedDirMountSpec) UnmarshalJSON(data []byte) error {
	if _, err := objectFields(data, "name", "mountID", "guestPath", "readOnly", "subPath"); err != nil {
		return err
	}
	type mountSpec SharedDirMountSpec
	var decoded mountSpec
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	spec := SharedDirMountSpec(decoded)
	if err := spec.validateScope(); err != nil {
		return err
	}
	*s = spec
	return nil
}

func (s SharedDirMountSpec) validateScope() error {
	if s.MountID != "" && !validID.MatchString(s.MountID) {
		return errors.New("invalid shared directory mount ID")
	}
	if !validSharedDirSubPath(s.SubPath) {
		return errors.New("invalid shared directory subpath")
	}
	return nil
}

var sharedDirName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func ValidSharedDirName(name string) bool { return sharedDirName.MatchString(name) }

func canonicalSharedPath(p string) bool {
	if !path.IsAbs(p) || p == "/" || len(p) >= 4096 || path.Clean(p) != p || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	for component := range strings.SplitSeq(p, "/") {
		if len(component) > 255 {
			return false
		}
	}
	return true
}

func validSharedDirSubPath(p string) bool {
	if p == "" {
		return true
	}
	if len(p) >= 4096 || !utf8.ValidString(p) {
		return false
	}
	depth := 0
	for component := range strings.SplitSeq(p, "/") {
		depth++
		if depth > MaxSharedDirDepth || len(component) > 255 || component == "" || component == "." || component == ".." {
			return false
		}
	}
	for _, r := range p {
		if r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// NormalizeSharedDirMounts assigns missing IDs for repeated exports at
// admission, then validates the host grants. It never mutates the input.
func NormalizeSharedDirMounts(specs []SharedDirMountSpec) ([]SharedDirMountSpec, error) {
	if len(specs) > 1 && len(specs) <= MaxSharedDirMounts {
		counts := make(map[string]int, len(specs))
		reserved := make(map[string]bool, len(specs))
		for _, s := range specs {
			counts[s.Name]++
			reserved[s.GrantKey()] = true
		}
		// Reserve even later keys before assigning IDs in request order.
		next := 1
		var normalized []SharedDirMountSpec
		for i, s := range specs {
			if s.MountID != "" || counts[s.Name] == 1 {
				continue
			}
			if normalized == nil {
				normalized = slices.Clone(specs)
			}
			for {
				id := "m" + strconv.Itoa(next)
				next++
				if !reserved[id] {
					normalized[i].MountID = id
					break
				}
			}
		}
		if normalized != nil {
			specs = normalized
		}
	}
	if err := ValidateSharedDirMounts(specs); err != nil {
		return nil, err
	}
	return specs, nil
}

// ValidateSharedDirMounts checks host grants without changing their identity.
func ValidateSharedDirMounts(specs []SharedDirMountSpec) error {
	return validateSharedDirMounts(specs, false)
}

// ValidateGuestSharedDirMounts checks the redacted bootstrap projection.
// Only the host has the subpaths needed to check export scope overlap.
func ValidateGuestSharedDirMounts(specs []SharedDirMountSpec) error {
	return validateSharedDirMounts(specs, true)
}

func sharedDirAncestor(parent, child string) bool {
	if parent == "" { // The export root contains every nonempty subpath.
		return child != ""
	}
	rest, ok := strings.CutPrefix(child, parent)
	return ok && strings.HasPrefix(rest, "/")
}

func validateSharedDirMounts(specs []SharedDirMountSpec, guest bool) error {
	if len(specs) > MaxSharedDirMounts {
		return errors.New("too many shared directories")
	}
	for i, s := range specs {
		if !ValidSharedDirName(s.Name) || !canonicalSharedPath(s.GuestPath) {
			return errors.New("invalid shared directory name or mount path")
		}
		if err := s.validateScope(); err != nil {
			return err
		}
		if guest && s.SubPath != "" {
			return errors.New("unexpected shared directory subpath in guest mount")
		}
		first, _, _ := strings.Cut(s.GuestPath[1:], "/")
		switch first {
		case "proc", "sys", "dev", "run", "etc", "bin", "sbin", "usr", "lib", "lib64":
			return errors.New("reserved shared directory mount path")
		}
		for _, prev := range specs[:i] {
			if prev.GrantKey() == s.GrantKey() {
				return errors.New("duplicate shared directory grant key")
			}
			if prev.GuestPath == s.GuestPath || sharedDirAncestor(prev.GuestPath, s.GuestPath) || sharedDirAncestor(s.GuestPath, prev.GuestPath) {
				return errors.New("overlapping shared directory mount paths")
			}
			if guest || prev.Name != s.Name {
				continue
			}
			if prev.SubPath == s.SubPath {
				return errors.New("duplicate shared directory subpath")
			}
			if !prev.ReadOnly && sharedDirAncestor(prev.SubPath, s.SubPath) ||
				!s.ReadOnly && sharedDirAncestor(s.SubPath, prev.SubPath) {
				return errors.New("nested shared directory subpaths require a read-only parent")
			}
		}
	}
	return nil
}

package firecracker

import (
	"encoding/json"
	"errors"
	"path"
	"regexp"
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

// SharedDirMountSpec is a host-admitted grant. Only Name, GuestPath and
// ReadOnly are sent to the guest; SubPath selects the host-side directory.
type SharedDirMountSpec struct {
	Name      string `json:"name"`
	GuestPath string `json:"guestPath"`
	ReadOnly  bool   `json:"readOnly"`
	SubPath   string `json:"subPath,omitempty"` // Empty selects the export root.
}

func (s *SharedDirMountSpec) UnmarshalJSON(data []byte) error {
	if _, err := objectFields(data, "name", "guestPath", "readOnly", "subPath"); err != nil {
		return err
	}
	type mountSpec SharedDirMountSpec
	var decoded mountSpec
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if !validSharedDirSubPath(decoded.SubPath) {
		return errors.New("invalid shared directory subpath")
	}
	*s = SharedDirMountSpec(decoded)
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

func ValidateSharedDirMounts(specs []SharedDirMountSpec) error {
	if len(specs) > MaxSharedDirMounts {
		return errors.New("too many shared directories")
	}
	for i, s := range specs {
		if !ValidSharedDirName(s.Name) || !canonicalSharedPath(s.GuestPath) {
			return errors.New("invalid shared directory name or mount path")
		}
		if !validSharedDirSubPath(s.SubPath) {
			return errors.New("invalid shared directory subpath")
		}
		first, _, _ := strings.Cut(s.GuestPath[1:], "/")
		switch first {
		case "proc", "sys", "dev", "run", "etc", "bin", "sbin", "usr", "lib", "lib64":
			return errors.New("reserved shared directory mount path")
		}
		for _, prev := range specs[:i] {
			// Hello selects a single grant by name; two policies for the same
			// name would make read-only enforcement ambiguous.
			if prev.Name == s.Name || prev.GuestPath == s.GuestPath || strings.HasPrefix(s.GuestPath, prev.GuestPath+"/") || strings.HasPrefix(prev.GuestPath, s.GuestPath+"/") {
				return errors.New("duplicate export or overlapping shared directories")
			}
		}
	}
	return nil
}

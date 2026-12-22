package firecracker

import (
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
)

// HostSharedFSUDSPath is the port-suffixed listener Firecracker dials, not
// the control socket used for host-initiated CONNECT requests.
func HostSharedFSUDSPath(stateDir, vmID string) (string, error) {
	if !canonicalSharedPath(stateDir) {
		return "", errors.New("invalid sharedfs state directory")
	}
	base, err := HostVsockUDSPath(stateDir, vmID)
	if err != nil {
		return "", err
	}
	return GuestHostListenerPath(base, SharedFSVsockPort)
}

// SharedDirMountSpec is the complete guest-visible grant. Host paths are
// resolved only by the host's export manager, never supplied by a guest.
type SharedDirMountSpec struct {
	Name      string `json:"name"`
	GuestPath string `json:"guestPath"`
	ReadOnly  bool   `json:"readOnly"`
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

func ValidateSharedDirMounts(specs []SharedDirMountSpec) error {
	if len(specs) > MaxSharedDirMounts {
		return errors.New("too many shared directories")
	}
	for i, s := range specs {
		if !ValidSharedDirName(s.Name) || !canonicalSharedPath(s.GuestPath) {
			return errors.New("invalid shared directory name or mount path")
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

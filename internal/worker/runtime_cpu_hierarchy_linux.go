//go:build linux

package worker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const runtimeCPUMountReadLimit = 1 << 20

func runtimeCPUCheckManagement(root string) error {
	read := func(path string, bound int64) (string, error) {
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer file.Close()
		return runtimeCPUReadBounded(file, bound)
	}
	membership, err := read("/proc/self/cgroup", runtimeCPUReadLimit)
	if err != nil {
		return err
	}
	mounts, err := read("/proc/self/mountinfo", runtimeCPUMountReadLimit)
	if err != nil {
		return err
	}
	return runtimeCPUManagementOutside(root, membership, mounts)
}

// Accounting walks lexical parents, so only the canonical, full cgroup2 mount
// without intervening mounts on either chain can prove physical ancestry.
// Check the same invariant at root enrollment and every subsequent validation;
// filesystem type and inode identity alone do not authenticate parent links.
func runtimeCPUManagementOutside(root, membership, mounts string) error {
	const canonical = "/sys/fs/cgroup"
	if len(membership) > runtimeCPUReadLimit || len(mounts) > runtimeCPUMountReadLimit {
		return errors.New("management hierarchy evidence exceeds read bound")
	}
	if !runtimeCPUCanonicalHierarchy(root) || !runtimeCPUWithin(root, canonical) {
		return fmt.Errorf("%w: workload root is outside canonical cgroup-v2 hierarchy", ErrRuntimeCPUUnsupported)
	}
	self := ""
	for _, line := range strings.Split(strings.TrimSpace(membership), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			return errors.New("malformed management cgroup membership")
		}
		if fields[0] == "0" && fields[1] == "" {
			if self != "" || !runtimeCPUCanonicalHierarchy(fields[2]) {
				return errors.New("ambiguous management cgroup membership")
			}
			self = fields[2]
		}
	}
	if self == "" {
		return fmt.Errorf("%w: management cgroup-v2 membership unavailable", ErrRuntimeCPUUnsupported)
	}
	selfPath := filepath.Join(canonical, self)
	foundCanonical := false
	for _, line := range strings.Split(strings.TrimSuffix(mounts, "\n"), "\n") {
		sections := strings.Split(line, " - ")
		if len(sections) != 2 {
			return errors.New("malformed management mountinfo")
		}
		left, right := strings.Fields(sections[0]), strings.Fields(sections[1])
		if len(left) < 6 || len(right) != 3 {
			return errors.New("incomplete management mountinfo")
		}
		point, err := runtimeCPUUnescapeMount(left[4])
		if err != nil {
			return err
		}
		base, err := runtimeCPUUnescapeMount(left[3])
		if err != nil || !runtimeCPUCanonicalHierarchy(point) {
			return errors.New("unsafe management mount hierarchy")
		}
		// Root fields are filesystem-specific opaque values except for the
		// canonical cgroup2 mount, whose physical root must be exactly "/".
		if point == canonical {
			if foundCanonical || right[0] != "cgroup2" || base != "/" {
				return fmt.Errorf("%w: ambiguous or partial canonical cgroup-v2 mount", ErrRuntimeCPUUnsupported)
			}
			foundCanonical = true
			continue
		}
		// A bind mount may retain the same superblock and inode identities while
		// making lexical parents unrelated to physical cgroup parents. Include
		// mounts of every filesystem type, and either chain's endpoint itself.
		if runtimeCPUWithin(point, canonical) &&
			(runtimeCPUWithin(root, point) || runtimeCPUWithin(selfPath, point)) {
			return fmt.Errorf("%w: nested mount on runtime CPU accounting ancestry", ErrRuntimeCPUUnsupported)
		}
	}
	if !foundCanonical {
		return fmt.Errorf("%w: canonical management hierarchy cannot be resolved", ErrRuntimeCPUUnsupported)
	}
	if runtimeCPUWithin(selfPath, root) {
		return errors.New("management process is inside delegated workload hierarchy")
	}
	return nil
}

func runtimeCPUWithin(path, parent string) bool {
	return path == parent || parent == "/" && strings.HasPrefix(path, "/") || strings.HasPrefix(path, parent+"/")
}

func runtimeCPUCanonicalHierarchy(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// mountinfo escapes these four bytes using fixed octal sequences; do not apply
// general URL/string unescaping, which could reinterpret a path separator.
func runtimeCPUUnescapeMount(value string) (string, error) {
	if !strings.ContainsRune(value, '\\') {
		return value, nil
	}
	var result strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			result.WriteByte(value[i])
			continue
		}
		if i+3 >= len(value) {
			return "", errors.New("truncated mountinfo escape")
		}
		switch value[i+1 : i+4] {
		case "040":
			result.WriteByte(' ')
		case "011":
			result.WriteByte('\t')
		case "012":
			result.WriteByte('\n')
		case "134":
			result.WriteByte('\\')
		default:
			return "", errors.New("unknown mountinfo escape")
		}
		i += 3
	}
	return result.String(), nil
}

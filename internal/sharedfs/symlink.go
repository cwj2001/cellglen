package sharedfs

import (
	"strings"
	"syscall"
)

// Preserve relative spelling, but allow parent steps only before descending.
// A missing or ordinary child can later become a link to a shallower directory,
// changing the meaning of any subsequent ".." without changing this link.
func safeLinkTarget(linkPath, target string) error {
	if target == "" || strings.ContainsAny(target, "\x00\\") {
		return syscall.EINVAL
	}
	if len(target) >= MaxPathSize {
		return syscall.ENAMETOOLONG
	}
	if target[0] == '/' {
		return syscall.EXDEV
	}
	depth := strings.Count(linkPath, "/")
	descended := false
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "", ".":
		case "..":
			if descended || depth == 0 {
				return syscall.EXDEV
			}
			depth--
		default:
			if len(part) > 255 {
				return syscall.ENAMETOOLONG
			}
			descended = true
		}
	}
	return nil
}

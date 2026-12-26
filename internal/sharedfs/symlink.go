package sharedfs

import (
	"strings"
	"syscall"
)

// Both ends check the text handed to the guest VFS. Preserve relative spelling
// (including ./ and ../); never clean a trip above the grant back into it.
// The host additionally checks actual resolution, including intervening links.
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
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "", ".":
		case "..":
			if depth == 0 {
				return syscall.EXDEV
			}
			depth--
		default:
			if len(part) > 255 {
				return syscall.ENAMETOOLONG
			}
			depth++
		}
	}
	return nil
}

//go:build linux

package sharedfs

import (
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	beneath     = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV
	maxLinkHops = 40 // Linux MAXSYMLINKS, including links in parent directories.
)

type entry struct {
	path   string // Grant-relative name with no symlinks in its ancestors.
	st     unix.Stat_t
	target string // Only set for a symlink.
}

// lstat never traverses a link. Read the text from the very same pinned inode,
// not a potentially replaced directory entry.
func (g *grant) lstat(p string) (entry, error) {
	e := entry{path: p}
	fd, err := g.openAt(p, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return e, err
	}
	defer unix.Close(fd)
	e.st, err = statFD(fd)
	if err != nil {
		return e, err
	}
	switch e.st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if g.depth+dirDepth(p) > maxDirDepth {
			return e, unix.EOVERFLOW
		}
	case unix.S_IFLNK:
		var buf [MaxPathSize]byte
		n, err := unix.Readlinkat(fd, "", buf[:])
		if err != nil {
			return e, err
		}
		e.target = string(buf[:n])
	}
	return e, nil
}

// The kernel checks the complete, uncleaned traversal against this grant, not
// the parent export. O_PATH does not open devices or block on a FIFO. Missing
// targets are allowed for dangling links, but never retry a confinement error.
func (g *grant) checkTraversal(p string) error {
	fd, err := unix.Openat2(g.root, p, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: beneath})
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = statFD(fd)
	return err
}

// The common case needs just one O_PATH lookup. For links we also need the
// resolved name: depth, rename preflight and exclusive creation must operate
// on the actual directory, not the possibly much shorter alias. Every pin in
// the walk and subsequent reopen forbids implicit link traversal.
func (g *grant) lookup(p string, follow bool, expected uint64) (entry, error) {
	e, err := g.lstat(p)
	if err == unix.ELOOP || err == nil && e.target != "" {
		if check := g.checkTraversal(p); check != nil {
			return entry{}, check
		}
		if err == unix.ELOOP {
			e, err = g.walk(".", p, 0, follow)
			if err == nil && e.target != "" {
				err = safeLinkTarget(p, e.target)
			}
		} else if err = safeLinkTarget(p, e.target); err == nil && follow {
			e, err = g.walk(path.Dir(p), e.target, 1, true)
		}
	}
	if err == nil && expected != 0 && e.st.Ino != expected {
		return entry{}, unix.ESTALE
	}
	return e, err
}

func (g *grant) walk(dir, rest string, hops int, follow bool) (entry, error) {
	for {
		part, tail, more := strings.Cut(rest, "/")
		rest = tail
		switch part {
		case "", ".":
		case "..":
			if dir == "." {
				return entry{}, unix.EXDEV
			}
			dir = path.Dir(dir)
		default:
			p := part
			if dir != "." {
				p = dir + "/" + part
			}
			e, err := g.lstat(p)
			if err != nil {
				if more {
					return entry{}, err // A missing ancestor is not a creatable leaf.
				}
				return e, err
			}
			if e.target != "" {
				if err := safeLinkTarget(p, e.target); err != nil {
					return entry{}, err
				}
				if !more && !follow {
					return e, nil
				}
				hops++
				if hops > maxLinkHops {
					return entry{}, unix.ELOOP
				}
				if !more {
					rest = e.target
				} else {
					if len(e.target)+1+len(rest) >= MaxPathSize {
						return entry{}, unix.ENAMETOOLONG
					}
					rest = e.target + "/" + rest
				}
				continue
			}
			if !more {
				return e, nil
			}
			if e.st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return entry{}, unix.ENOTDIR
			}
			dir = p
		}
		if !more {
			return g.lstat(dir)
		}
	}
}

func (g *grant) checkTarget(p, target string) error {
	if err := safeLinkTarget(p, target); err != nil {
		return err
	}
	dir := path.Dir(p)
	if err := g.checkTraversal(dir + "/" + target); err != nil {
		return err
	}
	_, err := g.walk(dir, target, 1, true)
	if err == unix.ENOENT {
		return nil
	}
	return err
}

func (c *stream) symlink(r request, b *message) error {
	fd, p, err := c.parent(r.path)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := c.checkTarget(p, r.target); err != nil {
		return err
	}
	if err := c.quota.check(0, 1); err != nil {
		return err
	}
	if err := unix.Symlinkat(r.target, fd, path.Base(p)); err != nil {
		return err
	}
	c.quota.charge(0, 1)
	e, err := c.lstat(p)
	if err != nil {
		return err
	}
	b.fixed(attr(&e.st))
	return nil
}

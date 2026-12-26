package sharedfs

import (
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Client serializes one mount's RPCs on a single connection. A transport
// failure is terminal: replaying a mutation, or using handles from a previous
// connection on a new one, could modify a different file.
type Client struct {
	conn   net.Conn
	mu     sync.Mutex
	failed bool
}

func NewClient(conn net.Conn) *Client { return &Client{conn: conn} }
func (c *Client) Close() error        { return c.conn.Close() }

func (c *Client) call(b message) decoder {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return decoder{err: syscall.EIO}
	}
	if c.conn.SetDeadline(time.Now().Add(30*time.Second)) == nil && b.send(c.conn) == nil {
		op, d, err := readFrame(c.conn)
		if err == nil && uint16(op) == order.Uint16(b[10:]) {
			return d
		}
	}
	c.failed = true
	c.conn.Close()
	return decoder{err: syscall.EIO}
}

// Hello is the first binary RPC, with no Firecracker text preamble. The host
// returns the effective read-only policy, which can be stricter than requested.
func (c *Client) Hello(name string) (readOnly bool, err error) {
	if len(name) == 0 || len(name) > 64 {
		return false, syscall.EINVAL
	}
	b := frame(opHello)
	b.text(name)
	d := c.call(b)
	v := d.u32()
	if v > 1 {
		return false, syscall.EPROTO
	}
	return v == 1, d.finish()
}

func (c *Client) Lookup(path string) (Attr, error) {
	if len(path) > MaxPathSize {
		return Attr{}, syscall.ENAMETOOLONG
	}
	b := frame(opLookup)
	b.text(path)
	return c.attr(b)
}

func (c *Client) attr(b message) (Attr, error) {
	d := c.call(b)
	var a Attr
	d.fixed(&a)
	return a, d.finish()
}

func (c *Client) Getattr(path string, handle uint64) (Attr, error) {
	if len(path) > MaxPathSize {
		return Attr{}, syscall.ENAMETOOLONG
	}
	b := frame(opGetattr)
	b.u64(handle)
	if handle == 0 {
		b.text(path)
	}
	return c.attr(b)
}

// Setattr checks an optional nonzero inode for path-based changes. A handle
// already pins its inode, even after the original name has been replaced.
func (c *Client) Setattr(path string, handle uint64, changes Changes, expectedInode ...uint64) (Attr, error) {
	if len(expectedInode) > 1 {
		return Attr{}, syscall.EINVAL
	}
	if len(path) > MaxPathSize {
		return Attr{}, syscall.ENAMETOOLONG
	}
	b := frame(opSetattr)
	b.u64(handle)
	if handle == 0 {
		b.text(path)
	}
	b.fixed(changes)
	if handle == 0 && len(expectedInode) == 1 {
		b.u64(expectedInode[0])
	}
	return c.attr(b)
}

// Open accepts CSFS OpenFlag bits and an optional inode from Lookup. Omit
// the inode or pass zero for an unchecked open by name.
func (c *Client) Open(path string, flags uint32, expectedInode ...uint64) (uint64, error) {
	if len(expectedInode) > 1 {
		return 0, syscall.EINVAL
	}
	if len(path) > MaxPathSize {
		return 0, syscall.ENAMETOOLONG
	}
	b := frame(opOpen)
	b.text(path)
	b.u32(flags)
	if len(expectedInode) == 1 {
		b.u64(expectedInode[0])
	}
	d := c.call(b)
	h := d.u64()
	return h, d.finish()
}

func (c *Client) Create(path string, flags, mode uint32) (uint64, Attr, error) {
	if len(path) > MaxPathSize {
		return 0, Attr{}, syscall.ENAMETOOLONG
	}
	b := frame(opCreate)
	b.text(path)
	b.u32(flags)
	b.u32(mode)
	d := c.call(b)
	h := d.u64()
	var a Attr
	d.fixed(&a)
	return h, a, d.finish()
}

func (c *Client) Mkdir(path string, mode uint32) (Attr, error) {
	if len(path) > MaxPathSize {
		return Attr{}, syscall.ENAMETOOLONG
	}
	b := frame(opMkdir)
	b.text(path)
	b.u32(mode)
	return c.attr(b)
}

// Symlink creates a link at path and returns the link's own attributes.
func (c *Client) Symlink(path, target string) (Attr, error) {
	if len(path) > MaxPathSize || len(target) > MaxPathSize {
		return Attr{}, syscall.ENAMETOOLONG
	}
	b := frame(opSymlink)
	b.text(path)
	b.text(target)
	a, err := c.attr(b)
	if err != nil {
		return Attr{}, err
	}
	if a.Ino == 0 || a.Mode&syscall.S_IFMT != syscall.S_IFLNK {
		return Attr{}, syscall.EPROTO
	}
	return a, nil
}

// Readlink reads the link itself, optionally checking its inode from Lookup.
// Omit the inode or pass zero for an unchecked read by name.
func (c *Client) Readlink(path string, expectedInode ...uint64) (string, error) {
	if len(expectedInode) > 1 {
		return "", syscall.EINVAL
	}
	if len(path) > MaxPathSize {
		return "", syscall.ENAMETOOLONG
	}
	b := frame(opReadlink)
	b.text(path)
	if len(expectedInode) == 1 {
		b.u64(expectedInode[0])
	}
	d := c.call(b)
	if len(d.data) > 2+MaxPathSize {
		return "", syscall.EPROTO
	}
	target := d.text()
	if err := d.finish(); err != nil {
		return "", err
	}
	if safeLinkTarget(path, target) != nil {
		return "", syscall.EPROTO
	}
	return target, nil
}

func ioFrame(op opcode, h uint64, offset int64) message {
	b := frame(op)
	b.u64(h)
	b.u64(uint64(offset))
	return b
}

func (c *Client) Read(h uint64, offset int64, size uint32) ([]byte, error) {
	if size > MaxIOSize {
		return nil, syscall.EINVAL
	}
	b := ioFrame(opRead, h, offset)
	b.u32(size)
	d := c.call(b)
	if len(d.data) > int(size) {
		return nil, syscall.EPROTO
	}
	return d.data, d.err
}

func (c *Client) Write(h uint64, offset int64, data []byte) (uint32, error) {
	if len(data) > MaxIOSize {
		return 0, syscall.EINVAL
	}
	b := ioFrame(opWrite, h, offset)
	d := c.call(append(b, data...))
	n := d.u32()
	if int(n) > len(data) {
		return 0, syscall.EPROTO
	}
	return n, d.finish()
}

func (c *Client) Readdir(h uint64, offset int64, size uint32) ([]DirEntry, error) {
	if size > MaxIOSize {
		return nil, syscall.EINVAL
	}
	b := ioFrame(opReaddir, h, offset)
	b.u32(size)
	d := c.call(b)
	if len(d.data) > MaxIOSize {
		return nil, syscall.EPROTO
	}
	var entries []DirEntry
	for len(d.data) > 0 && d.err == nil {
		e := DirEntry{Ino: d.u64(), Offset: d.u64(), Type: d.u32(), Name: d.text()}
		if e.Name == "" || len(e.Name) > 255 || strings.ContainsAny(e.Name, "/\x00") {
			return nil, syscall.EPROTO
		}
		entries = append(entries, e)
	}
	return entries, d.finish()
}

func (c *Client) Unlink(path string) error { return c.remove(opUnlink, path) }
func (c *Client) Rmdir(path string) error  { return c.remove(opRmdir, path) }

func (c *Client) remove(op opcode, path string) error {
	if len(path) > MaxPathSize {
		return syscall.ENAMETOOLONG
	}
	b := frame(op)
	b.text(path)
	d := c.call(b)
	return d.finish()
}

func (c *Client) Rename(from, to string, flags uint32) error {
	if len(from) > MaxPathSize || len(to) > MaxPathSize {
		return syscall.ENAMETOOLONG
	}
	b := frame(opRename)
	b.text(from)
	b.text(to)
	b.u32(flags)
	d := c.call(b)
	return d.finish()
}

func (c *Client) Fsync(h uint64) error   { return c.handleOp(opFsync, h) }
func (c *Client) Release(h uint64) error { return c.handleOp(opRelease, h) }

func (c *Client) handleOp(op opcode, h uint64) error {
	b := frame(op)
	b.u64(h)
	d := c.call(b)
	return d.finish()
}

func (c *Client) Statfs() (StatFS, error) {
	d := c.call(frame(opStatfs))
	var st StatFS
	d.fixed(&st)
	return st, d.finish()
}

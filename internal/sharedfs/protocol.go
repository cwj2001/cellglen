package sharedfs

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"path"
	"strings"
	"syscall"
)

// CSFS v1 is a synchronous little-endian stream. Each frame starts with
// uint32 total length, "CSFS", uint16 version, uint16 opcode, uint32 errno.
// Requests and successful replies have errno zero. Strings are uint16 length
// prefixed; Read replies and Write requests end in the raw I/O bytes.
// Symlink requests carry path then target and return Attr. Readlink requests
// carry path then an optional uint64 expected inode and return the target text.
const (
	MaxFrameSize = 1 << 20
	MaxIOSize    = 256 << 10
	MaxPathSize  = 4096
	headerSize   = 16
	version      = 1
)

type opcode uint16

const (
	opHello opcode = iota + 1
	opLookup
	opGetattr
	opReaddir
	opOpen
	opRead
	opWrite
	opCreate
	opMkdir
	opUnlink
	opRmdir
	opRename
	opSetattr
	opFsync
	opStatfs
	opRelease
	opSymlink
	opReadlink
)

// OPEN and CREATE carry CSFS bits, never the guest's native O_* values.
// The low two bits select the access mode; 3 is invalid.
const (
	OpenFlagRdOnly     uint32 = 0
	OpenFlagWrOnly     uint32 = 1
	OpenFlagRdWr       uint32 = 2
	OpenFlagAccessMode        = OpenFlagWrOnly | OpenFlagRdWr
	OpenFlagAppend     uint32 = 1 << 2
	OpenFlagTrunc      uint32 = 1 << 3
	OpenFlagCreate     uint32 = 1 << 4
	OpenFlagExcl       uint32 = 1 << 5
	OpenFlagDirectory  uint32 = 1 << 6
	OpenFlagSync       uint32 = 1 << 7
	OpenFlagDSync      uint32 = 1 << 8
)

type Attr struct {
	Ino                    uint64
	Size, Blocks           int64
	Atime, Mtime, Ctime    int64 // Unix nanoseconds
	Mode, Nlink, BlockSize uint32
}

type DirEntry struct {
	Ino, Offset uint64
	Type        uint32 // Linux DT_*
	Name        string
}

type StatFS struct {
	Bytes, FreeBytes, Inodes, FreeInodes int64
}

// Changes.Valid uses the corresponding Linux FATTR bits. Ownership, devices
// and privilege bits are never delegated to the guest.
const (
	SetMode      = 1 << 0
	SetSize      = 1 << 3
	SetAtime     = 1 << 4
	SetMtime     = 1 << 5
	SetAtimeNow  = 1 << 7
	SetMtimeNow  = 1 << 8
	validChanges = SetMode | SetSize | SetAtime | SetMtime | SetAtimeNow | SetMtimeNow
)

type Changes struct {
	Valid, Mode        uint32
	Size, Atime, Mtime int64
}

var order = binary.LittleEndian

type message []byte

func frame(op opcode) message {
	b := make(message, headerSize, 96)
	copy(b[4:], "CSFS")
	order.PutUint16(b[8:], version)
	order.PutUint16(b[10:], uint16(op))
	return b
}

func (b *message) u32(v uint32) { *b = order.AppendUint32(*b, v) }
func (b *message) u64(v uint64) { *b = order.AppendUint64(*b, v) }
func (b *message) text(v string) {
	*b = order.AppendUint16(*b, uint16(len(v)))
	*b = append(*b, v...)
}

func (b *message) fixed(v any) {
	var err error
	*b, err = binary.Append(*b, order, v)
	if err != nil {
		panic(err)
	} // only fixed-size wire structs
}

func (b message) send(w io.Writer) error {
	if len(b) > MaxFrameSize {
		return syscall.EMSGSIZE
	}
	order.PutUint32(b, uint32(len(b)))
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func errno(err error) syscall.Errno {
	var code syscall.Errno
	if errors.As(err, &code) && code > 0 && code <= 4095 {
		return code
	}
	return syscall.EIO
}

func readFrame(r io.Reader) (opcode, decoder, error) {
	var h [headerSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, decoder{}, err
	}
	n, op, code := order.Uint32(h[:]), opcode(order.Uint16(h[10:])), order.Uint32(h[12:])
	if n < headerSize || n > MaxFrameSize || string(h[4:8]) != "CSFS" || order.Uint16(h[8:]) != version || code > 4095 || (code != 0 && n != headerSize) {
		return 0, decoder{}, syscall.EPROTO
	}
	if code != 0 {
		return op, decoder{err: syscall.Errno(code)}, nil
	}
	d := decoder{data: make([]byte, n-headerSize)}
	_, err := io.ReadFull(r, d.data)
	return op, d, err
}

type decoder struct {
	data []byte
	err  error
}

func (d *decoder) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n > len(d.data) {
		d.err = syscall.EPROTO
		return nil
	}
	v := d.data[:n]
	d.data = d.data[n:]
	return v
}

func (d *decoder) u32() uint32 {
	if b := d.take(4); b != nil {
		return order.Uint32(b)
	}
	return 0
}
func (d *decoder) u64() uint64 {
	if b := d.take(8); b != nil {
		return order.Uint64(b)
	}
	return 0
}
func (d *decoder) text() string {
	if b := d.take(2); b != nil {
		return string(d.take(int(order.Uint16(b))))
	}
	return ""
}
func (d *decoder) fixed(v any) {
	if d.err != nil {
		return
	}
	n, err := binary.Decode(d.data, order, v)
	if err != nil {
		d.err = syscall.EPROTO
		return
	}
	d.data = d.data[n:]
}
func (d *decoder) finish() error {
	if d.err != nil {
		return d.err
	}
	if len(d.data) != 0 {
		return syscall.EPROTO
	}
	return nil
}

// The only spelling of the root is ".". Never clean an untrusted path into
// a different one, even when openat2 could resolve it beneath the root.
func validPath(p string) bool {
	return p != "" && len(p) <= MaxPathSize && !path.IsAbs(p) && p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsAny(p, "\x00\\") && path.Clean(p) == p
}

type request struct {
	op                opcode
	path, target      string
	handle            uint64
	ExpectedInode     uint64 // Optional trailing field on OPEN, READLINK and path SETATTR; zero is unchecked.
	offset            int64
	flags, mode, size uint32
	data              []byte
	changes           Changes
}

func decodeRequest(op opcode, d decoder) (request, error) {
	r := request{op: op}
	switch op {
	case opHello, opLookup, opUnlink, opRmdir, opReadlink:
		r.path = d.text()
	case opSymlink:
		r.path, r.target = d.text(), d.text()
	case opGetattr, opSetattr:
		r.handle = d.u64()
		if r.handle == 0 {
			r.path = d.text()
		}
		if op == opSetattr {
			d.fixed(&r.changes)
		}
	case opReaddir, opRead, opWrite:
		r.handle, r.offset = d.u64(), int64(d.u64())
		if op == opWrite {
			r.data = d.take(len(d.data))
			r.size = uint32(len(r.data))
		} else {
			r.size = d.u32()
		}
	case opOpen, opCreate, opMkdir:
		r.path = d.text()
		if op != opMkdir {
			r.flags = d.u32()
		}
		if op != opOpen {
			r.mode = d.u32()
		}
	case opRename:
		r.path, r.target, r.flags = d.text(), d.text(), d.u32()
	case opFsync, opRelease:
		r.handle = d.u64()
	case opStatfs:
	default:
		return r, syscall.ENOSYS
	}
	if (op == opOpen || op == opReadlink || op == opSetattr && r.handle == 0) && len(d.data) != 0 {
		r.ExpectedInode = d.u64()
	}
	if err := d.finish(); err != nil {
		return r, err
	}
	// A directory cookie is opaque; MaxInt64 is a valid end-of-directory cookie.
	if r.size > MaxIOSize || r.offset < 0 || (op != opReaddir && r.offset > math.MaxInt64-int64(r.size)) {
		return r, syscall.EINVAL
	}
	if len(r.path) > MaxPathSize || len(r.target) > MaxPathSize {
		return r, syscall.ENAMETOOLONG
	}
	return r, nil
}

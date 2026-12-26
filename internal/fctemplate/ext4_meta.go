package fctemplate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cwj2001/cellglen/internal/oci"
	"golang.org/x/sys/unix"
)

// Read only the layout produced by mkfs.ext4 -O ^inline_data,^dir_index.
// In particular, directory names are bytes, not lines or debugfs tokens.
type ext4Reader struct {
	*os.File
	blockSize, blocks, descriptors uint64
	inodeSize, descSize            uint64
	inodeCount, inodesPerGroup     uint32
	tables                         map[uint32]uint64
}

var le = binary.LittleEndian

func openExt4(path string) (*ext4Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fs := &ext4Reader{File: f, tables: make(map[uint32]uint64)}
	if err := fs.readSuperblock(); err != nil {
		f.Close()
		return nil, err
	}
	return fs, nil
}

func (fs *ext4Reader) readSuperblock() error {
	var sb [1024]byte
	if _, err := fs.ReadAt(sb[:], 1024); err != nil {
		return err
	}
	const (
		metaBG     = 0x10
		bit64      = 0x80
		inlineData = 0x8000
	)
	logSize, incompat := le.Uint32(sb[24:]), le.Uint32(sb[96:])
	if le.Uint16(sb[56:]) != 0xef53 || logSize > 6 || incompat&(metaBG|inlineData) != 0 {
		return errors.New("unsupported ext4 superblock")
	}
	fs.blockSize = 1024 << logSize
	fs.blocks = uint64(le.Uint32(sb[4:]))
	fs.descSize = 32
	if incompat&bit64 != 0 {
		fs.blocks |= uint64(le.Uint32(sb[336:])) << 32
		fs.descSize = uint64(le.Uint16(sb[254:]))
		if fs.descSize < 64 || fs.descSize > fs.blockSize {
			return errors.New("invalid ext4 group descriptor size")
		}
	}
	first, blocksPerGroup := uint64(le.Uint32(sb[20:])), uint64(le.Uint32(sb[32:]))
	fs.inodeCount, fs.inodesPerGroup = le.Uint32(sb[:]), le.Uint32(sb[40:])
	fs.inodeSize = uint64(le.Uint16(sb[88:]))
	info, err := fs.Stat()
	if err != nil {
		return err
	}
	if first > 1 || fs.blocks <= first+1 || fs.blocks > uint64(info.Size())/fs.blockSize || blocksPerGroup == 0 ||
		fs.inodeCount < 2 || fs.inodesPerGroup == 0 || fs.inodeSize < 128 || fs.inodeSize > fs.blockSize ||
		uint64((fs.inodeCount-1)/fs.inodesPerGroup) > (fs.blocks-first-1)/blocksPerGroup {
		return errors.New("invalid ext4 geometry")
	}
	fs.descriptors = (first + 1) * fs.blockSize
	return nil
}

// The first 128 bytes include Linux's high UID and GID words, regardless
// of the extended inode size. Block groups may store tables in other groups.
type ext4RawInode [128]byte

func (fs *ext4Reader) inode(ino uint32) (raw ext4RawInode, err error) {
	if ino == 0 || ino > fs.inodeCount {
		return raw, fmt.Errorf("invalid ext4 inode %d", ino)
	}
	group := (ino - 1) / fs.inodesPerGroup
	table := fs.tables[group]
	if table == 0 {
		var desc [64]byte
		offset := fs.descriptors + uint64(group)*fs.descSize
		if _, err := fs.ReadAt(desc[:min(fs.descSize, 64)], int64(offset)); err != nil {
			return raw, err
		}
		table = uint64(le.Uint32(desc[8:])) | uint64(le.Uint32(desc[40:]))<<32
		if table == 0 || table >= fs.blocks {
			return raw, errors.New("invalid ext4 inode table")
		}
		fs.tables[group] = table
	}
	offset := table*fs.blockSize + uint64((ino-1)%fs.inodesPerGroup)*fs.inodeSize
	_, err = fs.ReadAt(raw[:], int64(offset))
	return raw, err
}

type ext4Fields struct {
	uid, gid uint32
	mode     uint16
}

func (i *ext4RawInode) fields() ext4Fields {
	return ext4Fields{
		uid:  uint32(le.Uint16(i[2:])) | uint32(le.Uint16(i[120:]))<<16,
		gid:  uint32(le.Uint16(i[24:])) | uint32(le.Uint16(i[122:]))<<16,
		mode: le.Uint16(i[:]),
	}
}

func (fs *ext4Reader) readBlock(block uint64, buf []byte) error {
	if block == 0 || block >= fs.blocks {
		return errors.New("invalid ext4 block number")
	}
	_, err := fs.ReadAt(buf, int64(block*fs.blockSize))
	return err
}

// Formatted directories have no holes. Consume exactly i_size blocks in
// logical order, following extent indexes or the classic 12+1+1+1 pointers.
type ext4Directory struct {
	*ext4Reader
	next, count uint64
	visit       func(uint64) error
}

func (d *ext4Directory) extents(node []byte, depth uint16) error {
	entries := int(le.Uint16(node[2:]))
	if depth > 5 || le.Uint16(node[:]) != 0xf30a || le.Uint16(node[6:]) != depth || entries == 0 || 12+entries*12 > len(node) {
		return errors.New("invalid ext4 extent header")
	}
	for off := 12; off <= entries*12; off += 12 {
		e := node[off:]
		if uint64(le.Uint32(e)) != d.next {
			return errors.New("non-contiguous ext4 directory extent")
		}
		if depth != 0 {
			block := uint64(le.Uint32(e[4:])) | uint64(le.Uint16(e[8:]))<<32
			child := make([]byte, d.blockSize)
			if err := d.readBlock(block, child); err != nil {
				return err
			}
			if err := d.extents(child, depth-1); err != nil {
				return err
			}
			continue
		}
		length := uint64(le.Uint16(e[4:]))
		if length == 0 || length > 32768 || d.next+length > d.count {
			return errors.New("invalid or unwritten ext4 directory extent")
		}
		start := uint64(le.Uint32(e[8:])) | uint64(le.Uint16(e[6:]))<<32
		for j := range length {
			if err := d.visit(start + j); err != nil {
				return err
			}
			d.next++
		}
	}
	return nil
}

func (d *ext4Directory) indirect(block uint64, depth int) error {
	if depth == 0 {
		d.next++
		return d.visit(block)
	}
	pointers := make([]byte, d.blockSize)
	if err := d.readBlock(block, pointers); err != nil {
		return err
	}
	for off := 0; off < len(pointers) && d.next < d.count; off += 4 {
		if err := d.indirect(uint64(le.Uint32(pointers[off:])), depth-1); err != nil {
			return err
		}
	}
	return nil
}

func (fs *ext4Reader) directory(i *ext4RawInode, visit func(uint32, string) error) error {
	const extentsFlag = 0x80000
	size := uint64(le.Uint32(i[4:])) | uint64(le.Uint32(i[108:]))<<32
	if size == 0 || size%fs.blockSize != 0 || size/fs.blockSize > fs.blocks {
		return errors.New("invalid ext4 directory size")
	}
	buf := make([]byte, fs.blockSize)
	d := ext4Directory{ext4Reader: fs, count: size / fs.blockSize, visit: func(block uint64) error {
		if err := fs.readBlock(block, buf); err != nil {
			return err
		}
		return ext4DirEntries(buf, visit)
	}}
	if le.Uint32(i[32:])&extentsFlag != 0 {
		if err := d.extents(i[40:100], le.Uint16(i[46:])); err != nil {
			return err
		}
	} else {
		for n := 0; n < 15 && d.next < d.count; n++ {
			if err := d.indirect(uint64(le.Uint32(i[40+4*n:])), max(0, n-11)); err != nil {
				return err
			}
		}
	}
	if d.next != d.count {
		return errors.New("incomplete ext4 directory")
	}
	return nil
}

func ext4DirEntries(block []byte, visit func(uint32, string) error) error {
	for len(block) != 0 {
		if len(block) < 8 {
			return errors.New("truncated ext4 directory entry")
		}
		ino, length, n := le.Uint32(block), int(le.Uint16(block[4:])), int(block[6])
		if len(block) == 65536 && (length == 0xffff || length == 0) {
			length = 65536
		}
		if length < 8+n || length%4 != 0 || length > len(block) {
			return errors.New("invalid ext4 directory record length")
		}
		if ino != 0 { // Unused entries and metadata checksum tails.
			name := string(block[8 : 8+n])
			if name == "" || strings.ContainsAny(name, "/\x00") {
				return errors.New("invalid ext4 directory name")
			}
			if name != "." && name != ".." {
				if err := visit(ino, name); err != nil {
					return err
				}
			}
		}
		block = block[length:]
	}
	return nil
}

type ext4Inode struct {
	current, want ext4Fields
	paths         []string
}

func readExt4Metadata(ctx context.Context, disk string, owners []oci.FileOwnership) (map[uint32]*ext4Inode, error) {
	fs, err := openExt4(disk)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	pending := make(map[string]*oci.FileOwnership, len(owners))
	for i := range owners {
		pending[owners[i].Path] = &owners[i]
	}
	if len(pending) != len(owners) {
		return nil, errors.New("duplicate OCI ownership path")
	}
	inodes := make(map[uint32]*ext4Inode, len(owners))
	var walk func(uint32, string) error
	walk = func(ino uint32, path string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		o := pending[path]
		if o == nil {
			return fmt.Errorf("unexpected ext4 path %q", path)
		}
		delete(pending, path)
		node := inodes[ino]
		var raw ext4RawInode
		if node == nil {
			var err error
			raw, err = fs.inode(ino)
			if err != nil {
				return err
			}
			node = &ext4Inode{current: raw.fields()}
			inodes[ino] = node
		}
		kind := node.current.mode & unix.S_IFMT
		want := ext4Fields{o.UID, o.GID, kind | uint16(o.Mode.Perm())}
		switch kind {
		case unix.S_IFLNK:
			want.mode = unix.S_IFLNK | 0777
		case unix.S_IFDIR:
			if o.Mode&os.ModeSticky != 0 {
				want.mode |= 01000
			}
		case unix.S_IFREG:
		default:
			return fmt.Errorf("unexpected ext4 inode type for %q", path)
		}
		if len(node.paths) > 0 && (kind != unix.S_IFREG || want != node.want) {
			return fmt.Errorf("inconsistent hardlink ownership for ext4 inode %d", ino)
		}
		node.want = want
		node.paths = append(node.paths, o.Path)
		if kind != unix.S_IFDIR {
			return nil
		}
		return fs.directory(&raw, func(child uint32, name string) error {
			if ino == 2 {
				if name == "lost+found" && child == 11 && pending["lost+found"] == nil {
					return nil
				}
				return walk(child, name)
			}
			return walk(child, path+"/"+name)
		})
	}
	if err := walk(2, "."); err != nil {
		return nil, err
	}
	for path := range pending {
		return nil, fmt.Errorf("missing ext4 path %q", path)
	}
	return inodes, nil
}

// Never serialize paths into the command language. One command per changed
// field per inode also prevents hardlinks from racing to set different modes.
func writeExt4Commands(ctx context.Context, dst io.Writer, inodes map[uint32]*ext4Inode) error {
	w := bufio.NewWriter(dst)
	for ino, node := range inodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		have, want := node.current, node.want
		if have.uid != want.uid {
			fmt.Fprintf(w, "set_inode_field <%d> uid %d\n", ino, want.uid)
		}
		if have.gid != want.gid {
			fmt.Fprintf(w, "set_inode_field <%d> gid %d\n", ino, want.gid)
		}
		if have.mode != want.mode {
			fmt.Fprintf(w, "set_inode_field <%d> mode 0%06o\n", ino, want.mode)
		}
	}
	return w.Flush()
}

var debugfsBanner = regexp.MustCompile(`^debugfs [0-9]+(?:\.[0-9]+)+ \([^)]+\)$`)

func patchExt4Metadata(ctx context.Context, disk, work string, owners []oci.FileOwnership) error {
	inodes, err := readExt4Metadata(ctx, disk, owners)
	if err != nil {
		return err
	}
	debugfs, err := e2fsTool("debugfs")
	if err != nil {
		return err
	}
	commands, err := os.OpenFile(filepath.Join(work, "inode-commands"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := errors.Join(writeExt4Commands(ctx, commands, inodes), commands.Close()); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, debugfs, "-w", "-f", commands.Name(), disk)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("debugfs: %w: %s", err, stderr.String())
	}
	// debugfs can report command failures on stderr and still exit zero.
	if text := bytes.TrimSpace(stderr.Bytes()); len(text) != 0 && !debugfsBanner.Match(text) {
		return fmt.Errorf("debugfs: %s", text)
	}
	fs, err := openExt4(disk)
	if err != nil {
		return err
	}
	defer fs.Close()
	for ino, node := range inodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := fs.inode(ino)
		if err != nil {
			return err
		}
		if raw.fields() != node.want {
			return fmt.Errorf("ext4 inode %d metadata mismatch: got %+v, want %+v", ino, raw.fields(), node.want)
		}
	}
	return nil
}

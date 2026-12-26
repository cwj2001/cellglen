//go:build linux

package sharedfs

import (
	"math"

	"golang.org/x/sys/unix"
)

// Pin before dropping mu. Retirement removes the handle under the same lock,
// so no Add can race with a Wait on an idle handle, even at disconnect.
func (c *stream) handleIO(r request, b *message) error {
	q := c.quota
	q.mu.Lock()
	h := c.handles[r.handle]
	if h == nil {
		q.mu.Unlock()
		return unix.EBADF
	}
	h.inFlight.Add(1)
	q.mu.Unlock()
	defer h.inFlight.Done()

	switch r.op {
	case opRead:
		if _, err := statFD(h.fd); err != nil {
			return err
		}
		buf := make(message, headerSize+int(r.size))
		copy(buf, *b)
		n, err := c.pread(h.fd, buf[headerSize:], r.offset)
		if err != nil {
			return err
		}
		*b = buf[:headerSize+n]
		return nil
	case opWrite:
		return c.write(h, r, b)
	case opReaddir:
		h.dirMu.Lock()
		defer h.dirMu.Unlock()
		return readDir(h.fd, r.offset, r.size, b)
	case opFsync:
		return unix.Fsync(h.fd)
	}
	return unix.ENOSYS
}

// Serialize local size changes per inode, not per handle or export. The
// in-flight pin keeps this inode charged through unlink and replacement.
// Reserve the worst-case growth before pwrite and return any unused portion
// (including the hole on a failed sparse write) before waking truncators.
func (c *stream) write(h *handle, r request, b *message) error {
	q := c.quota
	var reserved, used int64
	if !q.external {
		q.mu.Lock()
		q.waitWriter(h.ino)
		f := q.open[h.ino]
		f.writing = true
		q.mu.Unlock()
		defer func() {
			q.mu.Lock()
			q.charge(used-reserved, 0)
			f.writing = false
			if f.idle != nil {
				f.idle.Broadcast()
			}
			q.mu.Unlock()
		}()
	}
	st, err := statFD(h.fd)
	if err != nil {
		return err
	}
	if h.appendMode {
		r.offset = st.Size
		if r.offset > math.MaxInt64-int64(r.size) {
			return unix.EFBIG
		}
	}
	if !q.external && r.size != 0 {
		if growth := r.offset + int64(r.size) - st.Size; growth > 0 {
			q.mu.Lock()
			err = q.check(growth, 0)
			if err == nil {
				reserved = growth
				q.charge(growth, 0)
			}
			q.mu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	n, err := c.pwrite(h.fd, r.data, r.offset)
	if n > 0 && reserved != 0 {
		used = max(0, r.offset+int64(n)-st.Size)
	}
	if err != nil {
		return err
	}
	b.u32(uint32(n))
	return nil
}

func (c *stream) release(id uint64) error {
	c.quota.mu.Lock()
	h := c.handles[id]
	delete(c.handles, id)
	c.quota.mu.Unlock()
	if h == nil {
		return unix.EBADF
	}
	return c.closeHandle(h)
}

func (c *stream) closeHandles() {
	if c.grant == nil {
		return
	}
	c.quota.mu.Lock()
	handles := c.handles
	c.handles = nil
	c.quota.mu.Unlock()
	for _, h := range handles {
		c.closeHandle(h)
	}
}

func (c *stream) closeHandle(h *handle) error {
	h.inFlight.Wait()
	q := c.quota
	q.mu.Lock()
	if f := q.open[h.ino]; f != nil {
		f.refs--
		if f.refs == 0 {
			delete(q.open, h.ino)
			if st, err := statFD(h.fd); err == nil && st.Nlink == 0 {
				q.remove(st.Ino, fileBytes(&st))
			}
		}
	}
	q.mu.Unlock()
	err := unix.Close(h.fd)
	q.mu.Lock()
	q.closed(c.sandboxID)
	q.mu.Unlock()
	return err
}

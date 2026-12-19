package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The subscription predates the first dump. Only the dump is authoritative:
// events either leave its filtered result unchanged or invalidate it.
type hostIPCache struct {
	protected []netip.Prefix
	dump      func(map[int]bool) ([]hostInterfaceAddr, error)
	fd, wake  int
	done      chan struct{}
	closeOnce sync.Once
	stopping  atomic.Bool

	fillMu        sync.Mutex // coalesce concurrent misses without blocking the watcher
	mu            sync.Mutex // protects the receive queue and all fields below
	buf           []byte
	generation    uint64
	degraded      bool
	entries       []hostInterfaceAddr
	slotIfIndexes map[int]bool // false is a known non-slot link, not an unknown index
}

// A failed subscription leaves the daemon on the same live path as the CLI.
func newHostIPCache(protected []netip.Prefix, dump func(map[int]bool) ([]hostInterfaceAddr, error)) *hostIPCache {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil
	}
	// Leave NETLINK_NO_ENOBUFS off: losing a notification invalidates the dump.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	const groups = 1<<(unix.RTNLGRP_IPV4_IFADDR-1) | 1<<(unix.RTNLGRP_IPV6_IFADDR-1) | 1<<(unix.RTNLGRP_LINK-1)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil
	}
	wake, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		unix.Close(fd)
		return nil
	}
	c := &hostIPCache{
		protected: protected, dump: dump, fd: fd, wake: wake, done: make(chan struct{}),
		buf: make([]byte, 64<<10), slotIfIndexes: make(map[int]bool),
	}
	go c.watch()
	return c
}

func (c *hostIPCache) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		c.stopping.Store(true)
		var one [8]byte
		binary.NativeEndian.PutUint64(one[:], 1)
		for {
			if _, err := unix.Write(c.wake, one[:]); err != unix.EINTR {
				break
			}
		}
		<-c.done
		unix.Close(c.wake)
	})
}

func (c *hostIPCache) watch() {
	defer close(c.done)
	defer func() {
		c.mu.Lock()
		c.degraded = true
		c.invalidateLocked()
		unix.Close(c.fd)
		c.mu.Unlock()
	}()
	fds := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}, {Fd: int32(c.wake), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, -1)
		if err == unix.EINTR {
			continue
		}
		if err != nil || fds[1].Revents != 0 || fds[0].Revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
			return
		}
		c.mu.Lock()
		c.drainLocked() // POLLERR can be a recoverable ENOBUFS
		broken := c.degraded
		c.mu.Unlock()
		if broken {
			return
		}
	}
}

func (c *hostIPCache) list() ([]hostInterfaceAddr, error) {
	c.fillMu.Lock()
	defer c.fillMu.Unlock()
	c.mu.Lock()
	// Don't depend on goroutine scheduling for visibility of an address
	// change that has already been acknowledged by the kernel.
	c.drainLocked()
	entries, gen, degraded := c.entries, c.generation, c.degraded
	c.mu.Unlock()
	if degraded {
		return c.dump(nil)
	}
	if entries != nil {
		return entries, nil
	}
	indexes := make(map[int]bool)
	entries, err := c.dump(indexes)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.drainLocked()
	if !c.degraded && gen == c.generation {
		c.entries, c.slotIfIndexes = entries, indexes
	}
	c.mu.Unlock()
	return entries, nil
}

func (c *hostIPCache) invalidateLocked() {
	c.generation++
	c.entries = nil
}

func (c *hostIPCache) receiveErrorLocked(err error) {
	c.invalidateLocked()
	clear(c.slotIfIndexes)
	if err != unix.ENOBUFS {
		c.degraded = true
	}
}

func (c *hostIPCache) drainLocked() {
	if c.degraded {
		return
	}
	// An entire burst can consist of protected slot churn. Don't invalidate
	// based on message count, and let shutdown interrupt a continuous stream.
	for !c.stopping.Load() {
		n, _, flags, from, err := unix.Recvmsg(c.fd, c.buf, nil, unix.MSG_DONTWAIT)
		switch err {
		case unix.EAGAIN:
			return
		case unix.EINTR:
			continue
		case nil:
		default:
			c.receiveErrorLocked(err)
			return
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if !ok || sender.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			c.invalidateLocked()
			clear(c.slotIfIndexes)
			continue
		}
		c.eventsLocked(c.buf[:n])
	}
}

func (c *hostIPCache) eventsLocked(data []byte) {
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil || len(msgs) == 0 {
		c.invalidateLocked()
		clear(c.slotIfIndexes)
		return
	}
	for _, m := range msgs {
		if !c.ignorableLocked(m) {
			c.invalidateLocked()
		}
		data = data[(int(m.Header.Len)+3)&^3:]
	}
	if len(data) != 0 {
		c.invalidateLocked()
	}
}

func (c *hostIPCache) ignorableLocked(m syscall.NetlinkMessage) bool {
	if len(m.Data) < unix.SizeofIfAddrmsg || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
		return false
	}
	// ifinfomsg and ifaddrmsg both place their interface index at byte 4.
	index := int(binary.NativeEndian.Uint32(m.Data[4:]))
	if index == 0 {
		return false
	}
	switch m.Header.Type {
	case unix.RTM_NEWLINK, unix.RTM_DELLINK:
		if len(m.Data) < unix.SizeofIfInfomsg {
			return false
		}
		attrs, err := netlink.NewAttributeDecoder(m.Data[unix.SizeofIfInfomsg:])
		if err != nil {
			return false
		}
		var name string
		for attrs.Next() {
			if attrs.Type() == unix.IFLA_IFNAME {
				b := attrs.Bytes()
				if name != "" || len(b) < 2 || len(b) > unix.IFNAMSIZ || bytes.IndexByte(b, 0) != len(b)-1 {
					return false
				}
				name = string(b[:len(b)-1])
			}
		}
		if attrs.Err() != nil || name == "" {
			return false
		}
		slot := isSlotVethName(name)
		before, known := c.slotIfIndexes[index]
		if m.Header.Type == unix.RTM_DELLINK {
			delete(c.slotIfIndexes, index)
		} else {
			c.slotIfIndexes[index] = slot
		}
		// During a miss the dump may predate this index change. Don't let
		// it overwrite the newer classification when it returns.
		return slot && (!known || before) && c.entries != nil
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		if !c.slotIfIndexes[index] {
			return false
		}
		var size int
		switch m.Data[0] {
		case unix.AF_INET:
			size = 4
		case unix.AF_INET6:
			size = 16
		default:
			return false
		}
		if int(m.Data[1]) > 8*size {
			return false
		}
		attrs, err := netlink.NewAttributeDecoder(m.Data[unix.SizeofIfAddrmsg:])
		if err != nil {
			return false
		}
		var seen uint32
		for attrs.Next() {
			if attrs.Type() != unix.IFA_LOCAL && attrs.Type() != unix.IFA_ADDRESS {
				continue
			}
			bit := uint32(1) << attrs.Type()
			addr, ok := netip.AddrFromSlice(attrs.Bytes())
			if seen&bit != 0 || !ok || addr.BitLen() != size*8 || !addrContainedIn(addr.Unmap(), c.protected) {
				return false
			}
			seen |= bit
		}
		return seen != 0 && attrs.Err() == nil
	default:
		return false
	}
}

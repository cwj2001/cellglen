package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func routeEvent(t *testing.T, kind uint16, index uint32, family byte, attrs ...netlink.Attribute) []byte {
	t.Helper()
	raw, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	size := unix.SizeofIfAddrmsg
	if kind == unix.RTM_NEWLINK || kind == unix.RTM_DELLINK {
		size = unix.SizeofIfInfomsg
	}
	msg := make([]byte, unix.NLMSG_HDRLEN+size+len(raw))
	binary.NativeEndian.PutUint32(msg, uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], kind)
	msg[unix.NLMSG_HDRLEN] = family
	binary.NativeEndian.PutUint32(msg[unix.NLMSG_HDRLEN+4:], index)
	copy(msg[unix.NLMSG_HDRLEN+size:], raw)
	return msg
}

func TestHostIPCacheRouteEvents(t *testing.T) {
	h := &authority{config: networkConfig()}
	h.config.NetworkIPv6 = &firecracker.RoutedIPv6{
		GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112"),
	}
	link := func(kind uint16, index uint32, name string) []byte {
		return routeEvent(t, kind, index, 0, netlink.Attribute{Type: unix.IFLA_IFNAME, Data: []byte(name + "\x00")})
	}
	ip := func(kind uint16, index uint32, str string) []byte {
		addr := netip.MustParseAddr(str)
		if addr.Is4() {
			return routeEvent(t, kind, index, unix.AF_INET, netlink.Attribute{Type: unix.IFA_LOCAL, Data: addr.AsSlice()})
		}
		return routeEvent(t, kind, index, unix.AF_INET6, netlink.Attribute{Type: unix.IFA_ADDRESS, Data: addr.AsSlice()})
	}
	c := &hostIPCache{protected: h.protectedHostPrefixes(), slotIfIndexes: map[int]bool{1: false, 2: true}}
	entries := []hostInterfaceAddr{{ifaceName: "lo", addr: netip.MustParseAddr("127.0.0.1")}}
	c.entries = entries
	c.eventsLocked(link(unix.RTM_NEWLINK, 3, "cgv13"))
	for _, addr := range []string{"10.200.0.6", "fe80::1", "2001:db8:100::1", "2001:db8:200::2"} {
		c.eventsLocked(append(ip(unix.RTM_NEWADDR, 3, addr), ip(unix.RTM_DELADDR, 3, addr)...))
	}
	if !c.slotIfIndexes[3] || c.generation != 0 || c.entries == nil {
		t.Fatal("protected slot traffic invalidated host inventory")
	}
	c.eventsLocked(link(unix.RTM_DELLINK, 3, "cgv13"))
	if _, ok := c.slotIfIndexes[3]; ok || c.entries == nil {
		t.Fatal("deleted slot index retained or inventory discarded")
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"non-slot link", link(unix.RTM_NEWLINK, 4, "eth0")},
		{"non-slot deletion", link(unix.RTM_DELLINK, 4, "eth0")},
		{"non-slot protected address", ip(unix.RTM_NEWADDR, 1, "10.200.0.6")},
		{"unknown address owner", ip(unix.RTM_DELADDR, 3, "10.200.0.6")},
		{"public IPv4 on slot", ip(unix.RTM_NEWADDR, 2, "203.0.113.6")},
		{"public IPv6 on slot", ip(unix.RTM_DELADDR, 2, "2001:db8:300::1")},
		{"missing address", routeEvent(t, unix.RTM_NEWADDR, 2, unix.AF_INET)},
		{"bad family", routeEvent(t, unix.RTM_NEWADDR, 2, unix.AF_INET6, netlink.Attribute{Type: unix.IFA_ADDRESS, Data: []byte{10, 0, 0, 1}})},
		{"short address", routeEvent(t, unix.RTM_NEWADDR, 2, unix.AF_INET, netlink.Attribute{Type: unix.IFA_LOCAL, Data: []byte{10}})},
		{"missing link name", routeEvent(t, unix.RTM_NEWLINK, 2, 0)},
		{"bad link name", link(unix.RTM_NEWLINK, 2, "cgv2\x00x")},
		{"rename into slot", link(unix.RTM_NEWLINK, 1, "cgv1")},
		{"rename out of slot", link(unix.RTM_NEWLINK, 2, "cgv2x")},
		{"overrun notification", routeEvent(t, unix.NLMSG_OVERRUN, 2, 0)},
		{"truncated message", []byte{1, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.entries = entries
			gen := c.generation
			c.eventsLocked(tc.data)
			if c.entries != nil || gen == c.generation {
				t.Fatal("event left host inventory usable")
			}
		})
	}
}

func TestHostIPCacheKernel(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	ip := func(args ...string) {
		t.Helper()
		if err := run("ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	ip("link", "set", "lo", "up")
	h := &authority{config: networkConfig()}
	var dumps atomic.Int32
	c := newHostIPCache(h.protectedHostPrefixes(), func(indexes map[int]bool) ([]hostInterfaceAddr, error) {
		dumps.Add(1)
		return h.listHostInterfaceAddrs(indexes)
	})
	if c == nil {
		t.Fatal("route multicast socket unavailable")
	}
	h.hostIPCache = c
	t.Cleanup(h.close)
	check := func(address string, present bool, wantDumps int32) []netip.Addr {
		t.Helper()
		got, err := h.hostAddresses()
		if err != nil || slices.Contains(got, netip.MustParseAddr(address)) != present || dumps.Load() != wantDumps {
			t.Fatalf("host addresses = %v, %v; want %s present=%t; dumps=%d want=%d", got, err, address, present, dumps.Load(), wantDumps)
		}
		return got
	}
	var readers sync.WaitGroup
	for range 16 {
		readers.Go(func() {
			addrs, err := h.listHostAddresses()
			if err != nil || !slices.Contains(addrs, netip.MustParseAddr("127.0.0.1")) {
				t.Errorf("loopback missing: %v, %v", addrs, err)
			}
			clear(addrs)
		})
	}
	readers.Wait()
	check("127.0.0.1", true, 1)
	// Both ends are named as slots so no unrelated link notification can
	// legitimately dirty the cache. Wait for the watcher, not a cache read.
	ip("link", "add", "cgv1", "type", "veth", "peer", "name", "cgv2")
	iface, err := net.InterfaceByName("cgv1")
	if err != nil {
		t.Fatal(err)
	}
	waitForNetwork(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.slotIfIndexes[iface.Index]
	})
	ip("addr", "add", "10.200.0.2/31", "dev", "cgv1")
	ip("link", "set", "cgv1", "up")
	check("10.200.0.2", false, 1)
	ip("addr", "del", "10.200.0.2/31", "dev", "cgv1")
	check("10.200.0.2", false, 1)
	ip("link", "del", "cgv1")
	check("127.0.0.1", true, 1)

	ip("addr", "add", "192.0.2.10/32", "dev", "lo")
	check("192.0.2.10", true, 2)
	ip("addr", "del", "192.0.2.10/32", "dev", "lo")
	check("192.0.2.10", false, 3)
	ip("-6", "addr", "add", "2001:db8::1/128", "dev", "lo", "nodad")
	check("2001:db8::1", true, 4)
	ip("-6", "addr", "del", "2001:db8::1/128", "dev", "lo")
	check("2001:db8::1", false, 5)
	ip("link", "add", "cgv7", "type", "veth", "peer", "name", "cgv8")
	ip("addr", "add", "203.0.113.9/32", "dev", "cgv7")
	check("203.0.113.9", true, 6)
	ip("addr", "del", "203.0.113.9/32", "dev", "cgv7")
	check("203.0.113.9", false, 7)
	// The refreshed dump must remember cgv7 even when it has no addresses.
	ip("addr", "add", "10.200.0.14/31", "dev", "cgv7")
	check("10.200.0.14", false, 7)
	c.mu.Lock()
	c.receiveErrorLocked(unix.ENOBUFS)
	c.mu.Unlock()
	check("127.0.0.1", true, 8)
	check("10.200.0.14", false, 8)
	ip("link", "del", "cgv7")
	check("127.0.0.1", true, 8)

	closed := make(chan struct{})
	go func() {
		h.close()
		c.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("host cache did not interrupt poll on shutdown")
	}
	for _, fd := range []int{c.fd, c.wake} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("cache descriptor %d still open: %v", fd, err)
		}
	}
	check("127.0.0.1", true, 9)
	check("127.0.0.1", true, 10)
}

func TestHostIPCacheDirtyDuringFill(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	h := &authority{}
	started, resume := make(chan struct{}), make(chan struct{})
	var dumps int
	old := netip.MustParseAddr("192.0.2.1")
	fresh := netip.MustParseAddr("192.0.2.2")
	c := newHostIPCache(h.protectedHostPrefixes(), func(indexes map[int]bool) ([]hostInterfaceAddr, error) {
		dumps++
		switch dumps {
		case 1:
			close(started)
			<-resume
			return []hostInterfaceAddr{{ifaceName: "eth0", addr: old}}, nil
		case 2:
			return nil, io.ErrUnexpectedEOF
		default:
			return []hostInterfaceAddr{{ifaceName: "eth0", addr: fresh}}, nil
		}
	})
	if c == nil {
		t.Fatal("route multicast socket unavailable")
	}
	h.hostIPCache = c
	defer h.close()
	result := make(chan []netip.Addr, 1)
	go func() {
		addrs, err := h.hostAddresses()
		if err != nil {
			t.Error(err)
		}
		result <- addrs
	}()
	<-started
	c.mu.Lock()
	c.receiveErrorLocked(unix.ENOBUFS)
	c.mu.Unlock()
	close(resume)
	if got := <-result; !slices.Equal(got, []netip.Addr{old}) {
		t.Fatalf("discarded live result: %v", got)
	}
	if _, err := h.hostAddresses(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("stale fill was cached or failed dump suppressed: %v", err)
	}
	for range 2 {
		got, err := h.hostAddresses()
		if err != nil || !slices.Equal(got, []netip.Addr{fresh}) || dumps != 3 {
			t.Fatalf("recovery: %v, %v, dumps=%d", got, err, dumps)
		}
	}
	c.mu.Lock()
	c.receiveErrorLocked(unix.EBADF)
	c.mu.Unlock()
	for range 2 {
		if _, err := h.hostAddresses(); err != nil {
			t.Fatal(err)
		}
	}
	if dumps != 5 {
		t.Fatalf("permanently broken subscription reused cache; dumps=%d", dumps)
	}
}

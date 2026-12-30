package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	netBackendEnv = "CELLGLEN_VMM_HELPER_NET_BACKEND"
	netnsDir      = "/run/netns"
)

func useNetlinkBackend(env, configured string) (bool, error) {
	value := configured
	if override := os.Getenv(env); override != "" {
		value = override
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "netlink":
		return true, nil
	case "cli":
		return false, nil
	default:
		return false, fmt.Errorf("invalid %s %q: expected netlink or cli", env, value)
	}
}

func openNetnsDir() (*os.File, error) {
	run, err := absolute("/run", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer run.Close()
	if err := unix.Mkdirat(int(run.Fd()), "netns", 0755); err != nil && err != unix.EEXIST {
		return nil, err
	}
	dir, err := beneath(run, "netns", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	if err := rootFile(dir, true); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// Exit locked: a changed namespace or security domain must never leak to
// another goroutine through the runtime's thread pool.
func onDisposableThread(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		done <- fn()
	}()
	return <-done
}

func createNetNSNative(name string) error {
	if !identifier.MatchString(name) {
		return errors.New("invalid network namespace name")
	}
	dir, err := openNetnsDir()
	if err != nil {
		return err
	}
	defer dir.Close()
	target, err := beneath(dir, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDONLY, 0600)
	if err != nil {
		return err
	}
	defer target.Close()
	// Bind to the exact file we created, never a fresh pathname lookup.
	path := "/proc/self/fd/" + strconv.Itoa(int(target.Fd()))
	err = onDisposableThread(func() error {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			return err
		}
		return unix.Mount("/proc/thread-self/ns/net", path, "", unix.MS_BIND, "")
	})
	if err != nil {
		return errors.Join(err, unix.Unlinkat(int(dir.Fd()), name, 0))
	}
	return nil
}

func deleteNetNSNative(name string) error {
	if !identifier.MatchString(name) {
		return errors.New("invalid network namespace name")
	}
	dir, err := absolute(netnsDir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	ns, err := beneath(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer ns.Close()
	path := "/proc/self/fd/" + strconv.Itoa(int(ns.Fd()))
	if err := unix.Unmount(path, unix.MNT_DETACH); err != nil && err != unix.EINVAL && err != unix.ENOENT {
		return err
	}
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != unix.ENOENT {
		return err
	}
	return nil
}

// Use targeted ioctls rather than a dump which can be interrupted by a
// concurrent link mutation. Only ENODEV/ENXIO constitute evidence of absence.
func interfaceIndex(name string) (uint32, error) {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, req); err != nil {
		return 0, err
	}
	return req.Uint32(), nil
}

// A connection belongs to the namespace in which it was opened. Reuse it
// for the whole setup sequence, waiting for each dependent operation's ACK.
type routeConn struct{ *netlink.Conn }

func openRouteConn() (*routeConn, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.Close()
		return nil, err
	}
	return &routeConn{c}, nil
}

const routeCreate = unix.NLM_F_CREATE | unix.NLM_F_EXCL

// RTNETLINK payloads start with a fixed native-endian UAPI structure.
// VETH_INFO_PEER carries another complete ifinfomsg followed by attributes.
func routePayload(header any, attrs *netlink.AttributeEncoder) ([]byte, error) {
	var data []byte
	if attrs != nil {
		var err error
		data, err = attrs.Encode()
		if err != nil {
			return nil, err
		}
	}
	payload := make([]byte, binary.Size(header)+len(data))
	n, err := binary.Encode(payload, binary.NativeEndian, header)
	if err != nil {
		return nil, err
	}
	copy(payload[n:], data)
	return payload, nil
}

func (c *routeConn) request(op netlink.HeaderType, flags netlink.HeaderFlags, header any, attrs *netlink.AttributeEncoder) error {
	data, err := routePayload(header, attrs)
	if err != nil {
		return err
	}
	_, err = c.Execute(netlink.Message{
		Header: netlink.Header{Type: op, Flags: netlink.Request | netlink.Acknowledge | flags},
		Data:   data,
	})
	if err != nil {
		return fmt.Errorf("rtnetlink type %d: %w", op, err)
	}
	return nil
}

func (c *routeConn) addVeth(name string, nsFD int) error {
	const vethInfoPeer = 1 // linux/veth.h: VETH_INFO_PEER
	peer := netlink.NewAttributeEncoder()
	peer.String(unix.IFLA_IFNAME, "uplink")
	peer.Uint32(unix.IFLA_NET_NS_FD, uint32(nsFD))
	payload, err := routePayload(unix.IfInfomsg{}, peer)
	if err != nil {
		return err
	}
	attrs := netlink.NewAttributeEncoder()
	attrs.String(unix.IFLA_IFNAME, name)
	attrs.Nested(unix.IFLA_LINKINFO, func(info *netlink.AttributeEncoder) error {
		info.String(unix.IFLA_INFO_KIND, "veth")
		info.Nested(unix.IFLA_INFO_DATA, func(data *netlink.AttributeEncoder) error {
			data.Bytes(vethInfoPeer, payload)
			return nil
		})
		return nil
	})
	return c.request(unix.RTM_NEWLINK, routeCreate, unix.IfInfomsg{}, attrs)
}

func (c *routeConn) up(index uint32) error {
	return c.request(unix.RTM_NEWLINK, 0, unix.IfInfomsg{Index: int32(index), Flags: unix.IFF_UP, Change: unix.IFF_UP}, nil)
}

func addressFamily(addr netip.Addr) uint8 {
	if addr.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func (c *routeConn) addAddress(index uint32, addr netip.Addr, bits uint8) error {
	attrs := netlink.NewAttributeEncoder()
	ip := addr.AsSlice()
	attrs.Bytes(unix.IFA_LOCAL, ip)
	attrs.Bytes(unix.IFA_ADDRESS, ip)
	return c.request(unix.RTM_NEWADDR, routeCreate, unix.IfAddrmsg{Family: addressFamily(addr), Prefixlen: bits, Index: index}, attrs)
}

func (c *routeConn) addRoute(index uint32, dst netip.Prefix, via netip.Addr) error {
	msg := unix.RtMsg{Family: addressFamily(via), Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BOOT, Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNICAST}
	attrs := netlink.NewAttributeEncoder()
	if dst.IsValid() {
		msg.Dst_len = uint8(dst.Bits())
		attrs.Bytes(unix.RTA_DST, dst.Masked().Addr().AsSlice())
	}
	attrs.Bytes(unix.RTA_GATEWAY, via.AsSlice())
	attrs.Uint32(unix.RTA_OIF, index)
	return c.request(unix.RTM_NEWROUTE, routeCreate, msg, attrs)
}

func (h *authority) createHostVethNative(n int, host string) (slotNetCreation, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return slotNetCreation{}, err
	}
	name := namespace(n)
	if err := createNetNSNative(name); err != nil {
		return slotNetCreation{}, err
	}
	created := slotNetCreation{netns: true}
	err = h.withHostIFLock(unix.LOCK_EX, func() error {
		ns, err := absolute(netnsDir+"/"+name, unix.O_RDONLY)
		if err != nil {
			return err
		}
		defer ns.Close()
		c, err := openRouteConn()
		if err != nil {
			return err
		}
		defer c.Close()
		link := veth(n)
		if err := c.addVeth(link, int(ns.Fd())); err != nil {
			return err
		}
		created.veth = true
		index, err := interfaceIndex(link)
		if err != nil {
			return err
		}
		if err := c.addAddress(index, addr, 31); err != nil {
			return err
		}
		return c.up(index)
	})
	return created, err
}

func deleteLinkNative(name string) error {
	index, err := interfaceIndex(name)
	if err != nil {
		_, err = interfaceProbeResult(err)
		return err
	}
	c, err := openRouteConn()
	if err != nil {
		return err
	}
	defer c.Close()
	err = c.request(unix.RTM_DELLINK, 0, unix.IfInfomsg{Index: int32(index)}, nil)
	if errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

func configureHostIPv6Native(link string, guest, host, peer netip.Addr) error {
	index, err := interfaceIndex(link)
	if err != nil {
		return err
	}
	c, err := openRouteConn()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.addAddress(index, host, 127); err != nil {
		return err
	}
	return c.addRoute(index, netip.PrefixFrom(guest, 64), peer)
}

func createSlotTAP(vmUID int) error {
	req, err := unix.NewIfreq("tap0")
	if err != nil {
		return err
	}
	req.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return err
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETOWNER, vmUID); err != nil {
		return err
	}
	return unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1)
}

func configureBlankLinksNative(host, peer string, vmUID int) error {
	gateway, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return err
	}
	c, err := openRouteConn()
	if err != nil {
		return err
	}
	defer c.Close()
	lo, err := interfaceIndex("lo")
	if err != nil {
		return err
	}
	if err := c.up(lo); err != nil {
		return err
	}
	uplink, err := interfaceIndex("uplink")
	if err != nil {
		return err
	}
	if err := c.addAddress(uplink, addr, 31); err != nil {
		return err
	}
	if err := c.up(uplink); err != nil {
		return err
	}
	if err := c.addRoute(uplink, netip.Prefix{}, gateway); err != nil {
		return err
	}
	if err := createSlotTAP(vmUID); err != nil {
		return fmt.Errorf("create tap0: %w", err)
	}
	tap, err := interfaceIndex("tap0")
	if err != nil {
		return err
	}
	if err := c.addAddress(tap, netip.MustParseAddr(guestHostAlias), 30); err != nil {
		return err
	}
	return c.up(tap)
}

func configureSlotIPv6Native(gateway, host, peer netip.Addr) error {
	c, err := openRouteConn()
	if err != nil {
		return err
	}
	defer c.Close()
	uplink, err := interfaceIndex("uplink")
	if err != nil {
		return err
	}
	if err := c.addAddress(uplink, peer, 127); err != nil {
		return err
	}
	if err := c.addRoute(uplink, netip.Prefix{}, host); err != nil {
		return err
	}
	tap, err := interfaceIndex("tap0")
	if err != nil {
		return err
	}
	return c.addAddress(tap, gateway, 64)
}

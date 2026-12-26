// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package guestinit

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	guestEthernet = "eth0"
	guestIPv4     = "172.30.0.2/30"
	guestGateway4 = "172.30.0.1"
)

// RunGuestIP implements envd's network bootstrap runner. It accepts only
// deletion/replacement of an IPv6 address and replacement of the IPv6 default
// route, on eth0. The request succeeds only after a kernel ACK.
func RunGuestIP(ctx context.Context, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req, err := parseGuestIP(args)
	if err != nil {
		return err
	}
	index, err := interfaceIndex(guestEthernet)
	if err != nil {
		return err
	}
	msg, err := req.message(index)
	if err != nil {
		return err
	}
	return withRouteConn(ctx, func(c *netlink.Conn) error { return executeRoute(c, msg) })
}

type guestIPRequest struct {
	op      netlink.HeaderType
	prefix  netip.Prefix
	gateway netip.Addr
}

func (r guestIPRequest) message(index uint32) (netlink.Message, error) {
	switch r.op {
	case unix.RTM_DELADDR:
		return addressMessage(r.op, 0, index, r.prefix, 0)
	case unix.RTM_NEWADDR:
		return addressMessage(r.op, netlink.Create|netlink.Replace, index, r.prefix, unix.IFA_F_NODAD)
	default:
		return defaultRouteMessage(index, r.gateway)
	}
}

func parseGuestIP(args []string) (guestIPRequest, error) {
	switch {
	case len(args) == 6 && args[0] == "-6" && args[1] == "addr" && args[2] == "del" && args[4] == "dev" && args[5] == guestEthernet:
		return guestAddressRequest(unix.RTM_DELADDR, args[3])
	case len(args) == 7 && args[0] == "-6" && args[1] == "addr" && args[2] == "replace" && args[4] == "dev" && args[5] == guestEthernet && args[6] == "nodad":
		return guestAddressRequest(unix.RTM_NEWADDR, args[3])
	case len(args) == 8 && args[0] == "-6" && args[1] == "route" && args[2] == "replace" && args[3] == "default" && args[4] == "via" && args[6] == "dev" && args[7] == guestEthernet:
		gw, err := netip.ParseAddr(args[5])
		if err != nil || !gw.Is6() || gw.Is4In6() || gw.Zone() != "" {
			return guestIPRequest{}, errors.New("invalid guest IPv6 gateway")
		}
		return guestIPRequest{op: unix.RTM_NEWROUTE, gateway: gw}, nil
	default:
		return guestIPRequest{}, errors.New("unsupported guest IP operation")
	}
}

func guestAddressRequest(op netlink.HeaderType, raw string) (guestIPRequest, error) {
	pfx, err := netip.ParsePrefix(raw)
	if err != nil || pfx.Bits() != 64 || !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
		return guestIPRequest{}, errors.New("invalid guest IPv6 address")
	}
	return guestIPRequest{op: op, prefix: pfx}, nil
}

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
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	return req.Uint32(), nil
}

func withRouteConn(ctx context.Context, run func(*netlink.Conn) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return fmt.Errorf("open rtnetlink: %w", err)
	}
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	if err := run(c); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	return nil
}

func routeMessage(op netlink.HeaderType, flags netlink.HeaderFlags, header any, attrs *netlink.AttributeEncoder) (netlink.Message, error) {
	var data []byte
	if attrs != nil {
		var err error
		data, err = attrs.Encode()
		if err != nil {
			return netlink.Message{}, err
		}
	}
	payload := make([]byte, binary.Size(header)+len(data))
	n, err := binary.Encode(payload, binary.NativeEndian, header)
	if err != nil {
		return netlink.Message{}, err
	}
	copy(payload[n:], data)
	return netlink.Message{Header: netlink.Header{Type: op, Flags: netlink.Request | netlink.Acknowledge | flags}, Data: payload}, nil
}

func executeRoute(c *netlink.Conn, msg netlink.Message) error {
	if _, err := c.Execute(msg); err != nil {
		return fmt.Errorf("rtnetlink type %d: %w", msg.Header.Type, err)
	}
	return nil
}

func addressFamily(addr netip.Addr) uint8 {
	if addr.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func addressMessage(op netlink.HeaderType, flags netlink.HeaderFlags, index uint32, pfx netip.Prefix, addrFlags uint8) (netlink.Message, error) {
	ip := pfx.Addr().AsSlice()
	attrs := netlink.NewAttributeEncoder()
	attrs.Bytes(unix.IFA_LOCAL, ip)
	attrs.Bytes(unix.IFA_ADDRESS, ip)
	return routeMessage(op, flags, unix.IfAddrmsg{
		Family: addressFamily(pfx.Addr()), Prefixlen: uint8(pfx.Bits()), Flags: addrFlags, Index: index,
	}, attrs)
}

func defaultRouteMessage(index uint32, via netip.Addr) (netlink.Message, error) {
	attrs := netlink.NewAttributeEncoder()
	attrs.Bytes(unix.RTA_GATEWAY, via.AsSlice())
	attrs.Uint32(unix.RTA_OIF, index)
	return routeMessage(unix.RTM_NEWROUTE, netlink.Create|netlink.Replace, unix.RtMsg{
		Family: addressFamily(via), Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BOOT,
		Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNICAST,
	}, attrs)
}

func linkUp(c *netlink.Conn, index uint32) error {
	msg, err := routeMessage(unix.RTM_NEWLINK, 0, unix.IfInfomsg{Index: int32(index), Flags: unix.IFF_UP, Change: unix.IFF_UP}, nil)
	if err != nil {
		return err
	}
	return executeRoute(c, msg)
}

func setupBootNetwork(proc int) error {
	loopback, err := interfaceIndex("lo")
	if err != nil {
		return err
	}
	eth0, err := interfaceIndex(guestEthernet)
	if err != nil && !errors.Is(err, unix.ENODEV) && !errors.Is(err, unix.ENXIO) {
		return err
	}
	return withRouteConn(context.Background(), func(c *netlink.Conn) error {
		if err := linkUp(c, loopback); err != nil {
			return fmt.Errorf("bring up lo: %w", err)
		}
		if eth0 == 0 {
			return nil
		}
		if err := disableBootIPv6(proc); err != nil {
			return fmt.Errorf("disable eth0 IPv6: %w", err)
		}
		addr, err := addressMessage(unix.RTM_NEWADDR, netlink.Create|netlink.Replace, eth0, netip.MustParsePrefix(guestIPv4), 0)
		if err != nil {
			return err
		}
		if err := executeRoute(c, addr); err != nil {
			return fmt.Errorf("set eth0 address: %w", err)
		}
		if err := linkUp(c, eth0); err != nil {
			return fmt.Errorf("bring up eth0: %w", err)
		}
		route, err := defaultRouteMessage(eth0, netip.MustParseAddr(guestGateway4))
		if err != nil {
			return err
		}
		if err := executeRoute(c, route); err != nil {
			return fmt.Errorf("set guest default route: %w", err)
		}
		return nil
	})
}

func disableBootIPv6(proc int) error {
	fd, err := unix.Openat2(proc, "sys/net/ipv6/conf/eth0/disable_ipv6", &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if errors.Is(err, unix.ENOENT) {
		return nil // a kernel built without IPv6 has no sysctl
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	n, err := unix.Write(fd, []byte("1\n"))
	if err == nil && n != len("1\n") {
		return errors.New("short disable_ipv6 sysctl write")
	}
	return err
}

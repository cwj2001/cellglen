// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package guestinit

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestGuestIPNetlinkMessages(t *testing.T) {
	const index = 27
	for _, tc := range []struct {
		args  string
		op    netlink.HeaderType
		flags netlink.HeaderFlags
		nodad uint8
	}{
		{"-6 addr del fd13:1234::25/64 dev eth0", unix.RTM_DELADDR, 0, 0},
		{"-6 addr replace fd13:1234::25/64 dev eth0 nodad", unix.RTM_NEWADDR, netlink.Create | netlink.Replace, unix.IFA_F_NODAD},
		{"-6 route replace default via fe80::beef dev eth0", unix.RTM_NEWROUTE, netlink.Create | netlink.Replace, 0},
	} {
		t.Run(tc.args, func(t *testing.T) {
			req, err := parseGuestIP(strings.Fields(tc.args))
			if err != nil {
				t.Fatal(err)
			}
			msg, err := req.message(index)
			if err != nil {
				t.Fatal(err)
			}
			if want := netlink.Request | netlink.Acknowledge | tc.flags; msg.Header.Type != tc.op || msg.Header.Flags != want {
				t.Fatalf("netlink header = %+v, want type %d flags %v", msg.Header, tc.op, want)
			}
			if tc.op == unix.RTM_NEWROUTE {
				var header unix.RtMsg
				n, err := binary.Decode(msg.Data, binary.NativeEndian, &header)
				want := unix.RtMsg{Family: unix.AF_INET6, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BOOT, Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNICAST}
				if err != nil || header != want {
					t.Fatalf("default route header = %+v, %v, want %+v", header, err, want)
				}
				attrs := decodeGuestIPAttrs(t, msg.Data[n:])
				iface := binary.NativeEndian.AppendUint32(nil, index)
				if len(attrs) != 2 || !bytes.Equal(attrs[unix.RTA_GATEWAY], netip.MustParseAddr("fe80::beef").AsSlice()) || !bytes.Equal(attrs[unix.RTA_OIF], iface) {
					t.Fatalf("default route attributes = %v, want gateway and output interface", attrs)
				}
				return
			}
			var header unix.IfAddrmsg
			n, err := binary.Decode(msg.Data, binary.NativeEndian, &header)
			want := unix.IfAddrmsg{Family: unix.AF_INET6, Prefixlen: 64, Flags: tc.nodad, Index: index}
			if err != nil || header != want {
				t.Fatalf("address header = %+v, %v, want %+v", header, err, want)
			}
			attrs := decodeGuestIPAttrs(t, msg.Data[n:])
			ip := netip.MustParseAddr("fd13:1234::25").AsSlice()
			if len(attrs) != 2 || !bytes.Equal(attrs[unix.IFA_LOCAL], ip) || !bytes.Equal(attrs[unix.IFA_ADDRESS], ip) {
				t.Fatalf("address attributes = %v, want the specific host address, not its masked prefix", attrs)
			}
		})
	}
}

func decodeGuestIPAttrs(t *testing.T, payload []byte) map[uint16][]byte {
	t.Helper()
	decoder, err := netlink.NewAttributeDecoder(payload)
	if err != nil {
		t.Fatal(err)
	}
	attrs := make(map[uint16][]byte)
	for decoder.Next() {
		kind := decoder.Type()
		if _, ok := attrs[kind]; ok {
			t.Fatalf("duplicate netlink attribute %d", kind)
		}
		attrs[kind] = decoder.Bytes()
	}
	if err := decoder.Err(); err != nil {
		t.Fatal(err)
	}
	return attrs
}

func TestGuestIPRejectsOtherOperations(t *testing.T) {
	for _, args := range []string{
		"",
		"-4 addr del 172.30.0.2/30 dev eth0",
		"-6 addr add fd13::2/64 dev eth0",
		"-6 addr del fd13::2/64 dev eth1",
		"-6 addr del fd13::2/64 dev eth0 nodad",
		"-6 addr del fd13::2/63 dev eth0",
		"-6 addr del ::ffff:172.30.0.2/64 dev eth0",
		"-6 addr del fe80::2%eth0/64 dev eth0",
		"-6 addr replace fd13::2/64 dev eth0",
		"-6 addr replace fd13::2/64 dev eth0 nodad optimistic",
		"-6 route replace fd13::/64 via fd13::1 dev eth0",
		"-6 route replace default via fd13::1 dev lo",
		"-6 route replace default via 172.30.0.1 dev eth0",
		"-6 route replace default via fe80::beef%eth0 dev eth0",
		"-6 route replace default via ::ffff:172.30.0.1 dev eth0",
		"-6 route replace default via fd13::1 dev eth0 table 2",
	} {
		if _, err := parseGuestIP(strings.Fields(args)); err == nil {
			t.Errorf("accepted unsupported operation %q", args)
		}
	}
}

func TestRunGuestIPHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RunGuestIP(ctx, "invalid"); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunGuestIP with a canceled context = %v", err)
	}
}

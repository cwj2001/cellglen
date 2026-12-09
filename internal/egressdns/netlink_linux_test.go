//go:build linux

package egressdns

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type testNLElem struct {
	key            []byte
	timeoutMS      *uint64
	expirationMS   *uint64
	flags          *uint32
	withPad        bool
	extraAttrType  uint16
	extraAttrValue []byte
}

func u64Ptr(v uint64) *uint64 { return &v }
func u32Ptr(v uint32) *uint32 { return &v }

func buildTestSetElemMsg(seq uint32, flags uint16, family uint8, table, setName string, elems ...testNLElem) []byte {
	var listPayload []byte
	for _, e := range elems {
		var elemAttrs []byte
		if e.key != nil {
			keyNested := appendNetlinkAttr(nil, nftaDataValue, e.key)
			elemAttrs = appendNetlinkAttr(elemAttrs, nlaFNested|nftaSetElemKey, keyNested)
		}
		if e.flags != nil {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], *e.flags)
			elemAttrs = appendNetlinkAttr(elemAttrs, nftaSetElemFlags, b[:])
		}
		if e.withPad {
			elemAttrs = appendNetlinkAttr(elemAttrs, nftaSetElemPad, nil)
		}
		if e.timeoutMS != nil {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], *e.timeoutMS)
			elemAttrs = appendNetlinkAttr(elemAttrs, nftaSetElemTimeout, b[:])
		}
		if e.expirationMS != nil {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], *e.expirationMS)
			elemAttrs = appendNetlinkAttr(elemAttrs, nftaSetElemExpiration, b[:])
		}
		if e.extraAttrType != 0 {
			elemAttrs = appendNetlinkAttr(elemAttrs, e.extraAttrType, e.extraAttrValue)
		}
		listPayload = appendNetlinkAttr(listPayload, nlaFNested|nftaListElem, elemAttrs)
	}
	msg := make([]byte, 20)
	binary.NativeEndian.PutUint16(msg[4:6], (nfnlSubsysNFTables<<8)|nftMsgNewSetElem)
	binary.NativeEndian.PutUint16(msg[6:8], flags)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	msg[16] = family
	msg[17] = nfnlVersion0
	msg = appendNetlinkAttr(msg, nftaSetElemListTable, append([]byte(table), 0))
	msg = appendNetlinkAttr(msg, nftaSetElemListSet, append([]byte(setName), 0))
	if len(elems) > 0 {
		msg = appendNetlinkAttr(msg, nlaFNested|nftaSetElemListElements, listPayload)
	}
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg
}

func buildTestDoneMsg(seq uint32, flags uint16, errno int32) []byte {
	msg := make([]byte, 20)
	binary.NativeEndian.PutUint32(msg[0:4], 20)
	binary.NativeEndian.PutUint16(msg[4:6], unix.NLMSG_DONE)
	binary.NativeEndian.PutUint16(msg[6:8], flags)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	binary.NativeEndian.PutUint32(msg[16:20], uint32(errno))
	return msg
}

func buildTestErrMsg(seq uint32, errno int32) []byte {
	msg := make([]byte, 20)
	binary.NativeEndian.PutUint32(msg[0:4], 20)
	binary.NativeEndian.PutUint16(msg[4:6], unix.NLMSG_ERROR)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	binary.NativeEndian.PutUint32(msg[16:20], uint32(errno))
	return msg
}

func TestBuildGetSetElemNetlinkRequest(t *testing.T) {
	req, err := BuildGetSetElemNetlinkRequest(7, NFTTableName, "cg_d4_0000")
	if err != nil {
		t.Fatal(err)
	}
	if int(binary.NativeEndian.Uint32(req[0:4])) != len(req) {
		t.Fatalf("nlmsg_len mismatch: header=%d actual=%d", binary.NativeEndian.Uint32(req[0:4]), len(req))
	}
	if binary.NativeEndian.Uint16(req[4:6]) != (nfnlSubsysNFTables<<8)|nftMsgGetSetElem {
		t.Fatalf("unexpected msg type: 0x%x", binary.NativeEndian.Uint16(req[4:6]))
	}
	if binary.NativeEndian.Uint16(req[6:8]) != unix.NLM_F_REQUEST|unix.NLM_F_DUMP {
		t.Fatalf("unexpected flags: 0x%x", binary.NativeEndian.Uint16(req[6:8]))
	}
	if binary.NativeEndian.Uint32(req[8:12]) != 7 || req[16] != nfprotoInet {
		t.Fatalf("unexpected seq/family: seq=%d fam=%d", binary.NativeEndian.Uint32(req[8:12]), req[16])
	}
	attrs, err := parseNetlinkAttrs(req[20:])
	if err != nil || len(attrs) != 2 {
		t.Fatalf("attrs=%v err=%v", attrs, err)
	}
	tbl, _ := parseCString(attrs[0].payload)
	set, _ := parseCString(attrs[1].payload)
	if tbl != NFTTableName || set != "cg_d4_0000" {
		t.Fatalf("table=%q set=%q", tbl, set)
	}

	for _, bad := range []string{"", "Bad-Name", "a b", "table;drop"} {
		if _, err := BuildGetSetElemNetlinkRequest(1, bad, "cg_d4_0000"); err == nil {
			t.Fatalf("invalid table %q accepted", bad)
		}
		if _, err := BuildGetSetElemNetlinkRequest(1, NFTTableName, bad); err == nil {
			t.Fatalf("invalid set %q accepted", bad)
		}
	}
}

func TestParseGetSetElemNetlinkSubsecondIPv4AndIPv6(t *testing.T) {
	// 750ms timeout with 749ms kernel remaining expiration (the exact short-TTL case
	// where nft JSON rounds expires to 0).
	ip1 := netip.MustParseAddr("198.51.100.20").As4()
	ip2 := netip.MustParseAddr("198.51.100.10").As4()
	frame1 := buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000",
		testNLElem{key: ip1[:], timeoutMS: u64Ptr(750), expirationMS: u64Ptr(749), withPad: true},
	)
	frame2 := buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000",
		testNLElem{key: ip2[:], timeoutMS: u64Ptr(30000), expirationMS: u64Ptr(29850), flags: u32Ptr(0)},
	)
	doneMsg := buildTestDoneMsg(1, unix.NLM_F_MULTI, 0)

	elems, err := ParseGetSetElemNetlinkMessages([][]byte{frame1, append(frame2, doneMsg...)}, 1, NFTTableName, "cg_d4_0000", "ipv4")
	if err != nil {
		t.Fatal(err)
	}
	if len(elems) != 2 {
		t.Fatalf("expected 2 elements, got %d", len(elems))
	}
	// Sorted by address: .10 before .20.
	if elems[0].Address.String() != "198.51.100.10" || elems[0].Timeout != 30*time.Second || elems[0].Expiration != 29850*time.Millisecond {
		t.Fatalf("elem[0]=%+v", elems[0])
	}
	if elems[1].Address.String() != "198.51.100.20" || elems[1].Timeout != 750*time.Millisecond || elems[1].Expiration != 749*time.Millisecond {
		t.Fatalf("elem[1]=%+v", elems[1])
	}

	// IPv6 16-byte key readback.
	v6 := netip.MustParseAddr("2001:db8:43::1").As16()
	v6Frame := buildTestSetElemMsg(2, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d6_0000",
		testNLElem{key: v6[:], timeoutMS: u64Ptr(1500), expirationMS: u64Ptr(1495)},
	)
	elems6, err := ParseGetSetElemNetlinkMessages([][]byte{v6Frame, buildTestDoneMsg(2, unix.NLM_F_MULTI, 0)}, 2, NFTTableName, "cg_d6_0000", "ipv6")
	if err != nil || len(elems6) != 1 || elems6[0].Address.String() != "2001:db8:43::1" || elems6[0].Expiration != 1495*time.Millisecond {
		t.Fatalf("ipv6 readback=%+v err=%v", elems6, err)
	}

	// Empty set dump (NLMSG_DONE only) returns empty slice.
	empty, err := ParseGetSetElemNetlinkMessages([][]byte{buildTestDoneMsg(3, 0, 0)}, 3, NFTTableName, "cg_d4_0000", "ipv4")
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty dump=%v err=%v", empty, err)
	}
}

func TestParseGetSetElemNetlinkFailClosedNegatives(t *testing.T) {
	ip4 := netip.MustParseAddr("198.51.100.10").As4()
	ip6 := netip.MustParseAddr("2001:db8:43::1").As16()
	mapped := netip.MustParseAddr("::ffff:198.51.100.10").As16()
	done := buildTestDoneMsg(1, unix.NLM_F_MULTI, 0)

	// 1. NLM_F_DUMP_INTR fails closed with ErrNetlinkInterrupted.
	intrFrame := buildTestSetElemMsg(1, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR, nfprotoInet, NFTTableName, "cg_d4_0000",
		testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(999)},
	)
	if _, err := ParseGetSetElemNetlinkMessages([][]byte{intrFrame, done}, 1, NFTTableName, "cg_d4_0000", "ipv4"); !errors.Is(err, ErrNetlinkInterrupted) {
		t.Fatalf("NLM_F_DUMP_INTR err=%v, want ErrNetlinkInterrupted", err)
	}

	// 2. NLMSG_ERROR with -ENOENT propagates unix.ENOENT.
	if _, err := ParseGetSetElemNetlinkMessages([][]byte{buildTestErrMsg(1, -int32(unix.ENOENT))}, 1, NFTTableName, "cg_d4_0000", "ipv4"); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("NLMSG_ERROR err=%v, want ENOENT", err)
	}

	cases := []struct {
		name   string
		family string
		frames [][]byte
	}{
		{
			name:   "missing_nlmsg_done",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)})},
		},
		{
			name:   "wrong_seq",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(99, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)}), done},
		},
		{
			name:   "wrong_table",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, "other_table", "cg_d4_0000", testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)}), done},
		},
		{
			name:   "wrong_set",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0001", testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)}), done},
		},
		{
			name:   "ipv6_key_in_ipv4_set",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: ip6[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)}), done},
		},
		{
			name:   "ipv4_mapped_in_ipv6_set",
			family: "ipv6",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: mapped[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)}), done},
		},
		{
			name:   "nonzero_elem_flags",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900), flags: u32Ptr(1)}), done},
		},
		{
			name:   "missing_expiration",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000)}), done},
		},
		{
			name:   "missing_timeout",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000", testNLElem{key: ip4[:], expirationMS: u64Ptr(900)}), done},
		},
		{
			name:   "duplicate_address",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000",
				testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900)},
				testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(800)},
			), done},
		},
		{
			name:   "unexpected_elem_attr",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000",
				testNLElem{key: ip4[:], timeoutMS: u64Ptr(1000), expirationMS: u64Ptr(900), extraAttrType: 6, extraAttrValue: []byte("userdata")},
			), done},
		},
		{
			name:   "duration_overflow",
			family: "ipv4",
			frames: [][]byte{buildTestSetElemMsg(1, unix.NLM_F_MULTI, nfprotoInet, NFTTableName, "cg_d4_0000",
				testNLElem{key: ip4[:], timeoutMS: u64Ptr(math.MaxUint64), expirationMS: u64Ptr(900)},
			), done},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseGetSetElemNetlinkMessages(tc.frames, 1, NFTTableName, "cg_d4_0000", tc.family); !errors.Is(err, ErrNetlinkMalformed) {
				t.Fatalf("got err=%v, want ErrNetlinkMalformed", err)
			}
		})
	}
}

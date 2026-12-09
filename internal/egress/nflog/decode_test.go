package nflog

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func attribute(typ uint16, data []byte) []byte {
	n := len(data) + 4
	out := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(out, uint16(n))
	binary.NativeEndian.PutUint16(out[2:], typ)
	copy(out[4:], data)
	return out
}
func record(family uint8, payload []byte, seq uint32) []byte {
	out := []byte{family, 0, 0, 42}
	sequence := make([]byte, 4)
	binary.BigEndian.PutUint32(sequence, seq)
	out = append(out, attribute(9, payload)...)
	out = append(out, attribute(10, []byte("cg1:7:1\x00"))...)
	return append(out, attribute(12, sequence)...)
}
func ipv4(protocol uint8) []byte {
	p := make([]byte, 60)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], 60)
	p[9] = protocol
	copy(p[12:16], []byte{172, 30, 0, 2})
	copy(p[16:20], []byte{203, 0, 113, 9})
	binary.BigEndian.PutUint16(p[20:], 32100)
	binary.BigEndian.PutUint16(p[22:], 443)
	return p
}
func ipv6(protocol uint8) []byte {
	p := make([]byte, 64)
	p[0] = 0x60
	p[6] = protocol
	binary.BigEndian.PutUint16(p[4:], 24)
	src, dst := netip.MustParseAddr("2001:db8:1::2").As16(), netip.MustParseAddr("2001:db8:2::9").As16()
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	binary.BigEndian.PutUint16(p[40:], 32100)
	binary.BigEndian.PutUint16(p[42:], 443)
	return p
}

func TestNumericHeadersAndNoPayloadRetention(t *testing.T) {
	for _, fixture := range []struct {
		family                     uint8
		payload                    []byte
		proto, source, destination string
	}{{2, ipv4(6), "tcp", "172.30.0.2", "203.0.113.9"}, {2, ipv4(17), "udp", "172.30.0.2", "203.0.113.9"}, {10, ipv6(17), "udp", "2001:db8:1::2", "2001:db8:2::9"}} {
		copy(fixture.payload[len(fixture.payload)-20:], []byte("secret-password-data"))
		raw := record(fixture.family, fixture.payload, 123)
		stamp := make([]byte, 16)
		binary.BigEndian.PutUint64(stamp, 1794268800)
		binary.BigEndian.PutUint64(stamp[8:], 123456)
		raw = append(raw, attribute(3, stamp)...)
		p, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		if p.Protocol != fixture.proto || p.SourceIP.String() != fixture.source || p.DestinationIP.String() != fixture.destination || p.Ports == nil || p.Ports.Source != 32100 || p.Ports.Destination != 443 || !p.HasSequence || p.Sequence != 123 || p.Generation != 7 || p.Rule != 1 || p.TupleUnavailable != "" {
			t.Fatalf("invalid numeric record: %+v", p)
		}
		if p.KernelAt == nil || !p.KernelAt.Equal(time.Unix(1794268800, 123456000)) {
			t.Fatal("kernel timestamp mismatch")
		}
		encoded, _ := json.Marshal(p)
		if bytes.Contains(encoded, []byte("secret")) {
			t.Fatal("payload retained")
		}
		clear(raw)
		again, _ := json.Marshal(p)
		if !bytes.Equal(encoded, again) {
			t.Fatal("decoded record aliases input buffer")
		}
	}
}

func TestFragmentsExtensionsAndUnavailableTuples(t *testing.T) {
	fragmented4 := ipv4(17)
	binary.BigEndian.PutUint16(fragmented4[6:], 1)
	short4 := ipv4(6)
	binary.BigEndian.PutUint16(short4[2:], 20)
	frag6 := ipv6(44)
	frag6[40] = 17
	frag6[41] = 0
	binary.BigEndian.PutUint16(frag6[42:], 8)
	ext6 := ipv6(0)
	ext6[40] = 17
	ext6[41] = 0
	binary.BigEndian.PutUint16(ext6[48:], 32100)
	binary.BigEndian.PutUint16(ext6[50:], 443)
	for _, tc := range []struct {
		family  uint8
		payload []byte
		reason  string
	}{{2, fragmented4, "noninitial_fragment"}, {2, short4, "truncated_transport"}, {2, ipv4(1), "unsupported_transport"}, {10, frag6, "noninitial_fragment"}, {10, ipv6(50), "unsupported_transport"}, {10, ipv6(0)[:41], "truncated_extension"}, {2, []byte{0x45}, "ipv4_header"}} {
		p, err := Decode(record(tc.family, tc.payload, 1))
		if err != nil {
			t.Fatal(err)
		}
		if p.Ports != nil || p.TupleUnavailable != tc.reason {
			t.Fatalf("tuple fabricated or wrong reason: %+v", p)
		}
	}
	p, err := Decode(record(10, ext6, 1))
	if err != nil || p.Ports == nil || p.Ports.Destination != 443 {
		t.Fatalf("extension traversal: %+v %v", p, err)
	}
	firstFragment := ipv6(44)
	firstFragment[40] = 17
	firstFragment[41] = 0
	firstFragment[42] = 0
	firstFragment[43] = 1
	binary.BigEndian.PutUint16(firstFragment[48:], 32100)
	binary.BigEndian.PutUint16(firstFragment[50:], 443)
	p, err = Decode(record(10, firstFragment, 2))
	if err != nil || p.Ports == nil || p.Ports.Source != 32100 {
		t.Fatalf("initial IPv6 fragment: %+v %v", p, err)
	}
}

func TestMalformedNFLOGRetainsValidatedSequenceOnly(t *testing.T) {
	valid := record(2, ipv4(6), 10)
	for _, data := range [][]byte{nil, {2, 0, 0}, append([]byte{2, 0, 0, 42}, []byte{3, 0, 9, 0}...), record(2, make([]byte, 129), 10), record(99, ipv4(6), 10)} {
		if _, err := Decode(data); err == nil {
			t.Fatal("malformed record accepted")
		}
	}
	// A rejected payload is one received decode loss, not a kernel sequence gap.
	bad := record(2, make([]byte, 129), 10)
	p, err := Decode(bad)
	if err == nil || !p.HasSequence || p.Sequence != 10 {
		t.Fatal("validated sequence lost on decode rejection")
	}
	dup := append(bytes.Clone(valid), attribute(9, ipv4(6))...)
	if _, err = Decode(dup); err == nil {
		t.Fatal("duplicate NFLOG attribute")
	}
	malformedPrefix := bytes.Replace(valid, []byte("cg1:7:1"), []byte("bad:7:1"), 1)
	if _, err = Decode(malformedPrefix); err == nil {
		t.Fatal("unowned prefix")
	}
	stamp := make([]byte, 16)
	binary.BigEndian.PutUint64(stamp[8:], 1000000)
	if _, err = Decode(append(bytes.Clone(valid), attribute(3, stamp)...)); err == nil {
		t.Fatal("invalid timestamp")
	}
}

func TestSequenceKnownGapsWrapAndUncertainty(t *testing.T) {
	var tracker SequenceTracker
	for _, tc := range []struct {
		seq     uint32
		present bool
		gap     uint64
		unknown bool
	}{{0xfffffffe, true, 0, false}, {0xffffffff, true, 0, false}, {0, true, 0, false}, {3, true, 2, false}, {3, true, 0, false}, {4, true, 0, false}, {2, true, 0, true}, {6, true, 0, false}} {
		gap, unknown := tracker.Observe(tc.seq, tc.present)
		if gap != tc.gap || unknown != tc.unknown {
			t.Fatalf("sequence %+v: gap=%d unknown=%v", tc, gap, unknown)
		}
	}
	var missing SequenceTracker
	if gap, unknown := missing.Observe(0, false); gap != 0 || !unknown {
		t.Fatal("missing sequence claimed complete")
	}
	if gap, unknown := missing.Observe(100, true); gap != 0 || unknown {
		t.Fatal("unknown sequence epoch invented known gaps")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(record(2, ipv4(6), 1))
	f.Add(record(10, ipv6(17), 1))
	f.Add([]byte{2, 0, 0, 42})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Decode(data)
		if err != nil {
			if strings.Contains(err.Error(), "secret") {
				t.Fatal("input echoed")
			}
			return
		}
		if p.Ports != nil && p.TupleUnavailable != "" {
			t.Fatal("inconsistent tuple availability")
		}
		if p.Generation == 0 || (p.Family != 4 && p.Family != 6) {
			t.Fatal("invalid packet identity")
		}
		if _, err := json.Marshal(p); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDuplicateSequenceCannotInventKnownGap(t *testing.T) {
	raw := record(2, ipv4(6), 10)
	next := make([]byte, 4)
	binary.BigEndian.PutUint32(next, 20)
	packet, err := Decode(append(raw, attribute(12, next)...))
	if err == nil || packet.HasSequence {
		t.Fatal("ambiguous sequence used for exact gap accounting")
	}
}

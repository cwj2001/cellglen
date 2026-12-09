// Package nflog decodes bounded numeric NFLOG headers. It never retains packet
// buffers, payload, kernel strings, credentials or application identity.
package nflog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"time"
)

const HeaderBytes = 128

type Ports struct {
	Source      uint16 `json:"source"`
	Destination uint16 `json:"destination"`
}

type Packet struct {
	Family           int        `json:"family"`
	Protocol         string     `json:"protocol"`
	ProtocolNumber   uint8      `json:"protocolNumber"`
	SourceIP         netip.Addr `json:"sourceIP,omitzero"`
	DestinationIP    netip.Addr `json:"destinationIP,omitzero"`
	Ports            *Ports     `json:"ports,omitempty"`
	TupleUnavailable string     `json:"tupleUnavailable,omitempty"`
	KernelAt         *time.Time `json:"kernelAt,omitempty"`
	Sequence         uint32     `json:"sequence"`
	HasSequence      bool       `json:"hasSequence"`
	Generation       uint32     `json:"generation"`
	Rule             uint32     `json:"rule"`
}

var errMalformed = errors.New("invalid NFLOG record")

// Decode consumes one nfgenmsg and its attributes, not an nlmsghdr. Sequence
// metadata is returned even for a rejected record whenever it can be validated;
// decode loss must not be counted again as a missing kernel sequence position.
func Decode(data []byte) (Packet, error) {
	var packet Packet
	if len(data) < 4 || len(data) > 4096 || data[1] != 0 {
		return packet, errMalformed
	}
	switch data[0] {
	case 2:
		packet.Family = 4
	case 10:
		packet.Family = 6
	default:
		return packet, errMalformed
	}
	var payload, prefix []byte
	var seen uint32
	var malformed, duplicateSequence bool
	for offset := 4; offset < len(data); {
		if len(data)-offset < 4 {
			return packet, errMalformed
		}
		n := int(binary.NativeEndian.Uint16(data[offset:]))
		typ := binary.NativeEndian.Uint16(data[offset+2:]) & 0x3fff
		if n < 4 || n > len(data)-offset {
			return packet, errMalformed
		}
		value := data[offset+4 : offset+n]
		if typ < 32 {
			mask := uint32(1) << typ
			if seen&mask != 0 {
				malformed = true
				if typ == 12 {
					duplicateSequence = true
				}
			}
			seen |= mask
		}
		switch typ {
		case 3:
			if len(value) != 16 {
				malformed = true
				break
			}
			sec, usec := binary.BigEndian.Uint64(value), binary.BigEndian.Uint64(value[8:])
			if sec > 253402300799 || usec >= 1000000 {
				malformed = true
				break
			}
			packet.KernelAt = new(time.Unix(int64(sec), int64(usec)*1000).UTC())
		case 9:
			payload = value
		case 10:
			prefix = value
		case 12:
			if len(value) != 4 {
				malformed = true
				break
			}
			packet.Sequence = binary.BigEndian.Uint32(value)
			packet.HasSequence = true
		}
		offset += (n + 3) &^ 3
		if offset > len(data) {
			return packet, errMalformed
		}
	}
	if duplicateSequence {
		packet.HasSequence = false
	}
	if malformed || len(payload) == 0 || len(payload) > HeaderBytes || len(prefix) < 8 || len(prefix) > 32 || prefix[len(prefix)-1] != 0 {
		return packet, errMalformed
	}
	prefix = prefix[:len(prefix)-1]
	if !bytes.HasPrefix(prefix, []byte("cg1:")) {
		return packet, errMalformed
	}
	generation, rule, ok := bytes.Cut(prefix[4:], []byte(":"))
	if !ok || bytes.IndexByte(rule, ':') >= 0 {
		return packet, errMalformed
	}
	g, err := strconv.ParseUint(string(generation), 10, 16)
	if err != nil || g == 0 {
		return packet, errMalformed
	}
	r, err := strconv.ParseUint(string(rule), 10, 16)
	if err != nil || r == 65535 {
		return packet, errMalformed
	}
	packet.Generation, packet.Rule = uint32(g), uint32(r)
	decodeIP(&packet, payload)
	return packet, nil
}

func decodeIP(p *Packet, data []byte) {
	p.Protocol = "other"
	offset := 0
	protocol := uint8(0)
	unavailable := func(reason string) { p.TupleUnavailable = reason }
	if p.Family == 4 {
		if len(data) < 20 || data[0]>>4 != 4 {
			unavailable("ipv4_header")
			return
		}
		p.SourceIP = netip.AddrFrom4([4]byte(data[12:16]))
		p.DestinationIP = netip.AddrFrom4([4]byte(data[16:20]))
		offset = int(data[0]&15) * 4
		protocol = data[9]
		if offset < 20 || offset > len(data) || int(binary.BigEndian.Uint16(data[2:])) < offset {
			unavailable("ipv4_header")
			return
		}
		if binary.BigEndian.Uint16(data[6:])&0x1fff != 0 {
			unavailable("noninitial_fragment")
			return
		}
		if total := int(binary.BigEndian.Uint16(data[2:])); total < len(data) {
			data = data[:total]
		}
	} else {
		if len(data) < 40 || data[0]>>4 != 6 {
			unavailable("ipv6_header")
			return
		}
		p.SourceIP = netip.AddrFrom16([16]byte(data[8:24]))
		p.DestinationIP = netip.AddrFrom16([16]byte(data[24:40]))
		protocol = data[6]
		offset = 40
		length := int(binary.BigEndian.Uint16(data[4:]))
		if length == 0 {
			unavailable("unsupported_jumbogram")
			return
		}
		if total := 40 + length; total < len(data) {
			data = data[:total]
		}
		for extensions := 0; protocol != 6 && protocol != 17; extensions++ {
			if extensions == 8 {
				unavailable("extension_limit")
				return
			}
			if protocol != 0 && protocol != 43 && protocol != 44 && protocol != 51 && protocol != 60 {
				p.ProtocolNumber = protocol
				unavailable("unsupported_transport")
				return
			}
			if len(data)-offset < 2 {
				unavailable("truncated_extension")
				return
			}
			next := data[offset]
			length := (int(data[offset+1]) + 1) * 8
			if protocol == 44 {
				length = 8
				if len(data)-offset < 8 {
					unavailable("truncated_extension")
					return
				}
				if binary.BigEndian.Uint16(data[offset+2:])&0xfff8 != 0 {
					unavailable("noninitial_fragment")
					return
				}
			}
			if protocol == 51 {
				length = (int(data[offset+1]) + 2) * 4
			}
			if length > len(data)-offset {
				unavailable("truncated_extension")
				return
			}
			offset += length
			protocol = next
		}
	}
	p.ProtocolNumber = protocol
	switch protocol {
	case 6:
		p.Protocol = "tcp"
	case 17:
		p.Protocol = "udp"
	default:
		unavailable("unsupported_transport")
		return
	}
	if len(data)-offset < 4 {
		unavailable("truncated_transport")
		return
	}
	p.Ports = &Ports{Source: binary.BigEndian.Uint16(data[offset:]), Destination: binary.BigEndian.Uint16(data[offset+2:])}
}

// SequenceTracker counts only reliable forward gaps in this reader attachment.
// Once ordering/reset metadata becomes ambiguous, exact gap accounting stops for
// the attachment and an unknown interval is required. It never invents a reset
// baseline that could count an already received position again.
type SequenceTracker struct {
	last                    uint32
	initialized, unreliable bool
}

func (s *SequenceTracker) Observe(sequence uint32, present bool) (gap uint64, unknown bool) {
	if s.unreliable {
		return 0, false
	}
	if !present {
		s.unreliable = true
		return 0, true
	}
	if !s.initialized {
		s.last = sequence
		s.initialized = true
		return 0, false
	}
	delta := sequence - s.last
	if delta == 0 {
		return 0, false
	}
	if delta >= 1<<31 {
		s.unreliable = true
		return 0, true
	}
	s.last = sequence
	return uint64(delta - 1), false
}

//go:build linux

package egressdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

const (
	nfnlSubsysNFTables = 10
	nftMsgNewSetElem   = 12
	nftMsgGetSetElem   = 13
	nfprotoInet        = 1
	nfnlVersion0       = 0

	nlaFNested       uint16 = 1 << 15
	nlaFNetByteOrder uint16 = 1 << 14
	nlaTypeMask      uint16 = ^(nlaFNested | nlaFNetByteOrder)

	nftaListElem = 1

	nftaSetElemListTable    = 1
	nftaSetElemListSet      = 2
	nftaSetElemListElements = 3

	nftaSetElemKey        = 1
	nftaSetElemFlags      = 3
	nftaSetElemTimeout    = 4
	nftaSetElemExpiration = 5
	nftaSetElemPad        = 8

	nftaDataValue = 1

	maxNetlinkDumpFrames = 128
	maxNetlinkElements   = egress.MaxDomainSetElements * 4
)

var (
	ErrNetlinkInterrupted = errors.New("nft_netlink_dump_interrupted")
	ErrNetlinkMalformed   = errors.New("nft_netlink_malformed")
)

func validNFTIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func align4(n int) int { return (n + 3) &^ 3 }

func appendNetlinkAttr(dst []byte, attrType uint16, payload []byte) []byte {
	n := 4 + len(payload)
	aligned := align4(n)
	start := len(dst)
	dst = append(dst, make([]byte, aligned)...)
	binary.NativeEndian.PutUint16(dst[start:start+2], uint16(n))
	binary.NativeEndian.PutUint16(dst[start+2:start+4], attrType)
	copy(dst[start+4:start+n], payload)
	return dst
}

// BuildGetSetElemNetlinkRequest encodes one read-only NFT_MSG_GETSETELEM dump
// request for inet table/setName. It performs no kernel mutations.
func BuildGetSetElemNetlinkRequest(seq uint32, table, setName string) ([]byte, error) {
	if !validNFTIdentifier(table) || !validNFTIdentifier(setName) {
		return nil, fmt.Errorf("%w: invalid table or set identifier", ErrNetlinkMalformed)
	}
	msg := make([]byte, 20, 96)
	binary.NativeEndian.PutUint16(msg[4:6], (nfnlSubsysNFTables<<8)|nftMsgGetSetElem)
	binary.NativeEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	msg[16] = nfprotoInet
	msg[17] = nfnlVersion0
	msg = appendNetlinkAttr(msg, nftaSetElemListTable, append([]byte(table), 0))
	msg = appendNetlinkAttr(msg, nftaSetElemListSet, append([]byte(setName), 0))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	return msg, nil
}

type netlinkAttr struct {
	typ     uint16
	nested  bool
	payload []byte
}

func parseNetlinkAttrs(data []byte) ([]netlinkAttr, error) {
	var attrs []netlinkAttr
	off := 0
	for off < len(data) {
		if off+4 > len(data) {
			return nil, fmt.Errorf("%w: truncated attribute header", ErrNetlinkMalformed)
		}
		nlaLen := int(binary.NativeEndian.Uint16(data[off : off+2]))
		rawType := binary.NativeEndian.Uint16(data[off+2 : off+4])
		if nlaLen < 4 || off+nlaLen > len(data) {
			return nil, fmt.Errorf("%w: invalid attribute length", ErrNetlinkMalformed)
		}
		attrs = append(attrs, netlinkAttr{
			typ:     rawType & uint16(nlaTypeMask),
			nested:  rawType&nlaFNested != 0,
			payload: data[off+4 : off+nlaLen],
		})
		step := align4(nlaLen)
		if off+step > len(data) {
			return nil, fmt.Errorf("%w: truncated attribute padding", ErrNetlinkMalformed)
		}
		off += step
	}
	return attrs, nil
}

func parseCString(b []byte) (string, error) {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return "", fmt.Errorf("%w: missing NUL terminator", ErrNetlinkMalformed)
	}
	s := string(b[:len(b)-1])
	if strings.IndexByte(s, 0) >= 0 {
		return "", fmt.Errorf("%w: embedded NUL byte", ErrNetlinkMalformed)
	}
	return s, nil
}

func msToDuration(ms uint64) (time.Duration, error) {
	const maxSafeMS = uint64(math.MaxInt64 / int64(time.Millisecond))
	if ms > maxSafeMS {
		return 0, fmt.Errorf("%w: millisecond duration overflow", ErrNetlinkMalformed)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

func parseSetElemAttr(payload []byte, setName, family string, wantKeyLen int) (ObservedElement, error) {
	attrs, err := parseNetlinkAttrs(payload)
	if err != nil {
		return ObservedElement{}, err
	}
	var (
		addr          netip.Addr
		hasKey        bool
		timeout       time.Duration
		hasTimeout    bool
		expiration    time.Duration
		hasExpiration bool
	)
	for _, a := range attrs {
		switch a.typ {
		case nftaSetElemPad:
			continue
		case nftaSetElemKey:
			dataAttrs, err := parseNetlinkAttrs(a.payload)
			if err != nil {
				return ObservedElement{}, err
			}
			var keyBytes []byte
			for _, da := range dataAttrs {
				if da.typ != nftaDataValue || keyBytes != nil {
					return ObservedElement{}, fmt.Errorf("%w: unexpected key data attribute", ErrNetlinkMalformed)
				}
				keyBytes = da.payload
			}
			if len(keyBytes) != wantKeyLen {
				return ObservedElement{}, fmt.Errorf("%w: key length %d != %d", ErrNetlinkMalformed, len(keyBytes), wantKeyLen)
			}
			if wantKeyLen == 4 {
				addr = netip.AddrFrom4([4]byte(keyBytes))
			} else {
				addr = netip.AddrFrom16([16]byte(keyBytes))
				if addr.Is4In6() {
					return ObservedElement{}, fmt.Errorf("%w: IPv4-mapped IPv6 kernel element", ErrNetlinkMalformed)
				}
			}
			hasKey = true
		case nftaSetElemFlags:
			if len(a.payload) != 4 {
				return ObservedElement{}, fmt.Errorf("%w: invalid element flags length", ErrNetlinkMalformed)
			}
			if binary.BigEndian.Uint32(a.payload) != 0 {
				return ObservedElement{}, fmt.Errorf("%w: unexpected set element flags", ErrNetlinkMalformed)
			}
		case nftaSetElemTimeout:
			if len(a.payload) != 8 {
				return ObservedElement{}, fmt.Errorf("%w: invalid timeout length", ErrNetlinkMalformed)
			}
			d, err := msToDuration(binary.BigEndian.Uint64(a.payload))
			if err != nil {
				return ObservedElement{}, err
			}
			timeout = d
			hasTimeout = true
		case nftaSetElemExpiration:
			if len(a.payload) != 8 {
				return ObservedElement{}, fmt.Errorf("%w: invalid expiration length", ErrNetlinkMalformed)
			}
			d, err := msToDuration(binary.BigEndian.Uint64(a.payload))
			if err != nil {
				return ObservedElement{}, err
			}
			expiration = d
			hasExpiration = true
		default:
			return ObservedElement{}, fmt.Errorf("%w: unexpected set element attribute %d", ErrNetlinkMalformed, a.typ)
		}
	}
	if !hasKey || !hasTimeout || !hasExpiration {
		return ObservedElement{}, fmt.Errorf("%w: incomplete timeout set element", ErrNetlinkMalformed)
	}
	return ObservedElement{
		SetName:    setName,
		Family:     family,
		Address:    addr,
		Timeout:    timeout,
		Expiration: expiration,
	}, nil
}

// ParseGetSetElemNetlinkMessages parses raw kernel netlink dump frames returned
// for an NFT_MSG_GETSETELEM request. It preserves millisecond-precision timeout
// and remaining expiration values (solving nft JSON's subsecond rounding to 0)
// and fails closed on interrupted dumps, kernel errors, mismatched table/set
// identities, malformed attributes, or missing NLMSG_DONE termination.
func ParseGetSetElemNetlinkMessages(frames [][]byte, seq uint32, table, setName, family string) ([]ObservedElement, error) {
	if !validNFTIdentifier(table) || !validNFTIdentifier(setName) {
		return nil, fmt.Errorf("%w: invalid table or set identifier", ErrNetlinkMalformed)
	}
	wantKeyLen := 0
	switch family {
	case "ipv4":
		wantKeyLen = 4
	case "ipv6":
		wantKeyLen = 16
	default:
		return nil, fmt.Errorf("%w: invalid address family", ErrNetlinkMalformed)
	}

	const expectedType = uint16((nfnlSubsysNFTables << 8) | nftMsgNewSetElem)
	seenAddr := make(map[netip.Addr]struct{})
	var elems []ObservedElement
	done := false

	for _, frame := range frames {
		off := 0
		for off < len(frame) {
			if off+16 > len(frame) {
				return nil, fmt.Errorf("%w: truncated nlmsghdr", ErrNetlinkMalformed)
			}
			msgLen := int(binary.NativeEndian.Uint32(frame[off : off+4]))
			msgType := binary.NativeEndian.Uint16(frame[off+4 : off+6])
			msgFlags := binary.NativeEndian.Uint16(frame[off+6 : off+8])
			msgSeq := binary.NativeEndian.Uint32(frame[off+8 : off+12])
			if msgLen < 16 || off+msgLen > len(frame) {
				return nil, fmt.Errorf("%w: invalid nlmsg length", ErrNetlinkMalformed)
			}
			msg := frame[off : off+msgLen]
			if msgSeq != seq {
				return nil, fmt.Errorf("%w: netlink sequence mismatch", ErrNetlinkMalformed)
			}
			if msgFlags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, ErrNetlinkInterrupted
			}
			switch msgType {
			case unix.NLMSG_ERROR:
				if len(msg) < 20 {
					return nil, fmt.Errorf("%w: short NLMSG_ERROR", ErrNetlinkMalformed)
				}
				code := int32(binary.NativeEndian.Uint32(msg[16:20]))
				if code != 0 {
					return nil, fmt.Errorf("nft netlink error: %w", unix.Errno(-code))
				}
			case unix.NLMSG_DONE:
				if len(msg) >= 20 {
					if code := int32(binary.NativeEndian.Uint32(msg[16:20])); code != 0 {
						return nil, fmt.Errorf("nft netlink dump error: %w", unix.Errno(-code))
					}
				}
				done = true
			case expectedType:
				if len(msg) < 20 {
					return nil, fmt.Errorf("%w: short nfgenmsg", ErrNetlinkMalformed)
				}
				if msg[16] != nfprotoInet {
					return nil, fmt.Errorf("%w: unexpected nfgen family %d", ErrNetlinkMalformed, msg[16])
				}
				topAttrs, err := parseNetlinkAttrs(msg[20:])
				if err != nil {
					return nil, err
				}
				var gotTable, gotSet string
				var listPayload []byte
				hasList := false
				for _, a := range topAttrs {
					switch a.typ {
					case nftaSetElemListTable:
						gotTable, err = parseCString(a.payload)
						if err != nil {
							return nil, err
						}
					case nftaSetElemListSet:
						gotSet, err = parseCString(a.payload)
						if err != nil {
							return nil, err
						}
					case nftaSetElemListElements:
						listPayload = a.payload
						hasList = true
					}
				}
				if gotTable != table || gotSet != setName {
					return nil, fmt.Errorf("%w: mismatched table/set in dump", ErrNetlinkMalformed)
				}
				if hasList {
					listAttrs, err := parseNetlinkAttrs(listPayload)
					if err != nil {
						return nil, err
					}
					for _, la := range listAttrs {
						if la.typ != nftaListElem {
							return nil, fmt.Errorf("%w: unexpected list attribute %d", ErrNetlinkMalformed, la.typ)
						}
						elem, err := parseSetElemAttr(la.payload, setName, family, wantKeyLen)
						if err != nil {
							return nil, err
						}
						if _, dup := seenAddr[elem.Address]; dup {
							return nil, fmt.Errorf("%w: duplicate address in kernel set", ErrNetlinkMalformed)
						}
						seenAddr[elem.Address] = struct{}{}
						elems = append(elems, elem)
						if len(elems) > maxNetlinkElements {
							return nil, fmt.Errorf("%w: kernel set element limit exceeded", ErrNetlinkMalformed)
						}
					}
				}
			default:
				return nil, fmt.Errorf("%w: unexpected netlink message type %d", ErrNetlinkMalformed, msgType)
			}
			step := align4(msgLen)
			if off+step > len(frame) {
				off = len(frame)
			} else {
				off += step
			}
		}
	}
	if !done {
		return nil, fmt.Errorf("%w: missing NLMSG_DONE", ErrNetlinkMalformed)
	}
	slices.SortFunc(elems, func(a, b ObservedElement) int {
		return a.Address.Compare(b.Address)
	})
	return elems, nil
}

// ReadSetElementsNetlink performs a read-only kernel NFT_MSG_GETSETELEM dump in
// the current network namespace to observe exact millisecond timeout and
// remaining expiration values for all live elements of inet table/setName.
func ReadSetElementsNetlink(ctx context.Context, table, setName, family string) ([]ObservedElement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	const seq uint32 = 1
	req, err := BuildGetSetElemNetlinkRequest(seq, table, setName)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(2 * time.Second)
	}
	buf := make([]byte, 65536)
	var frames [][]byte
	ignoredPeers := 0
	for len(frames) < maxNetlinkDumpFrames {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		pollMS := int(min(rem, 50*time.Millisecond) / time.Millisecond)
		if pollMS < 1 {
			pollMS = 1
		}
		fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		nReady, err := unix.Poll(fds[:], pollMS)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if nReady == 0 {
			continue
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return nil, fmt.Errorf("%w: netlink socket error", ErrNetlinkMalformed)
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if flags&unix.MSG_TRUNC != 0 {
			return nil, fmt.Errorf("%w: truncated netlink frame", ErrNetlinkMalformed)
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 {
			ignoredPeers++
			if ignoredPeers > maxNetlinkDumpFrames {
				return nil, fmt.Errorf("%w: exceeded non-kernel netlink datagrams", ErrNetlinkMalformed)
			}
			continue
		}
		frame := slices.Clone(buf[:n])
		frames = append(frames, frame)
		if frameContainsTerminal(frame, seq) {
			return ParseGetSetElemNetlinkMessages(frames, seq, table, setName, family)
		}
	}
	return nil, fmt.Errorf("%w: netlink dump frame limit exceeded", ErrNetlinkMalformed)
}

func frameContainsTerminal(frame []byte, seq uint32) bool {
	off := 0
	for off+16 <= len(frame) {
		msgLen := int(binary.NativeEndian.Uint32(frame[off : off+4]))
		if msgLen < 16 || off+msgLen > len(frame) {
			return true
		}
		msgType := binary.NativeEndian.Uint16(frame[off+4 : off+6])
		msgSeq := binary.NativeEndian.Uint32(frame[off+8 : off+12])
		if msgSeq == seq && (msgType == unix.NLMSG_DONE || msgType == unix.NLMSG_ERROR) {
			return true
		}
		step := align4(msgLen)
		if off+step > len(frame) {
			return false
		}
		off += step
	}
	return false
}

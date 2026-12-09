// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"unicode/utf8"
)

// Protobuf wire types per the Protobuf Encoding specification.
const (
	wireVarint     = 0
	wireFixed64    = 1
	wireBytes      = 2
	wireStartGroup = 3
	wireEndGroup   = 4
	wireFixed32    = 5
)

var (
	errProtoTruncated = errors.New("protobuf: unexpected EOF")
	errProtoOverflow  = errors.New("protobuf: varint overflow")
	errProtoInvalid   = errors.New("protobuf: invalid wire format")
)

func appendTag(dst []byte, fieldNum uint32, wireType uint8) []byte {
	return binary.AppendUvarint(dst, uint64(fieldNum)<<3|uint64(wireType))
}

func appendVarintField(dst []byte, fieldNum uint32, v uint64) []byte {
	dst = appendTag(dst, fieldNum, wireVarint)
	return binary.AppendUvarint(dst, v)
}

func appendBoolField(dst []byte, fieldNum uint32, v bool) []byte {
	var u uint64
	if v {
		u = 1
	}
	return appendVarintField(dst, fieldNum, u)
}

func appendSint32Field(dst []byte, fieldNum uint32, v int32) []byte {
	zz := uint32((v << 1) ^ (v >> 31))
	return appendVarintField(dst, fieldNum, uint64(zz))
}

func appendBytesField(dst []byte, fieldNum uint32, b []byte) []byte {
	dst = appendTag(dst, fieldNum, wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func appendStringField(dst []byte, fieldNum uint32, s string) []byte {
	dst = appendTag(dst, fieldNum, wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func appendMessageField(dst []byte, fieldNum uint32, encoded []byte) []byte {
	return appendBytesField(dst, fieldNum, encoded)
}

func appendMapEntry(dst []byte, fieldNum uint32, k, v string) []byte {
	var entry []byte
	if k != "" {
		entry = appendStringField(entry, 1, k)
	}
	if v != "" {
		entry = appendStringField(entry, 2, v)
	}
	return appendBytesField(dst, fieldNum, entry)
}

func consumeTag(b []byte) (fieldNum uint32, wireType uint8, n int, err error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, 0, errProtoTruncated
	}
	if n < 0 {
		return 0, 0, 0, errProtoOverflow
	}
	fn := v >> 3
	if fn == 0 || fn > (1<<29-1) {
		return 0, 0, 0, errProtoInvalid
	}
	return uint32(fn), uint8(v & 7), n, nil
}

func consumeVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, errProtoTruncated
	}
	if n < 0 {
		return 0, 0, errProtoOverflow
	}
	return v, n, nil
}

func consumeBytes(b []byte) ([]byte, int, error) {
	length, n, err := consumeVarint(b)
	if err != nil {
		return nil, 0, err
	}
	if length > uint64(len(b)-n) {
		return nil, 0, errProtoTruncated
	}
	end := n + int(length)
	out := make([]byte, int(length))
	copy(out, b[n:end])
	return out, end, nil
}

func consumeString(b []byte) (string, int, error) {
	raw, n, err := consumeBytes(b)
	if err != nil {
		return "", 0, err
	}
	if !utf8.Valid(raw) {
		return "", 0, fmt.Errorf("%w: invalid UTF-8 string", errProtoInvalid)
	}
	return string(raw), n, nil
}

func consumeMapEntry(b []byte) (string, string, int, error) {
	raw, n, err := consumeBytes(b)
	if err != nil {
		return "", "", 0, err
	}
	var k, v string
	for len(raw) > 0 {
		fn, wt, tn, err := consumeTag(raw)
		if err != nil {
			return "", "", 0, err
		}
		raw = raw[tn:]
		switch {
		case fn == 1 && wt == wireBytes:
			s, vn, err := consumeString(raw)
			if err != nil {
				return "", "", 0, err
			}
			k = s
			raw = raw[vn:]
		case fn == 2 && wt == wireBytes:
			s, vn, err := consumeString(raw)
			if err != nil {
				return "", "", 0, err
			}
			v = s
			raw = raw[vn:]
		default:
			sn, err := skipField(raw, wt, 0)
			if err != nil {
				return "", "", 0, err
			}
			raw = raw[sn:]
		}
	}
	return k, v, n, nil
}

func skipField(b []byte, wireType uint8, depth int) (int, error) {
	if depth > 64 {
		return 0, errProtoInvalid
	}
	switch wireType {
	case wireVarint:
		_, n, err := consumeVarint(b)
		return n, err
	case wireFixed64:
		if len(b) < 8 {
			return 0, errProtoTruncated
		}
		return 8, nil
	case wireBytes:
		length, n, err := consumeVarint(b)
		if err != nil {
			return 0, err
		}
		if length > uint64(len(b)-n) {
			return 0, errProtoTruncated
		}
		return n + int(length), nil
	case wireFixed32:
		if len(b) < 4 {
			return 0, errProtoTruncated
		}
		return 4, nil
	case wireStartGroup:
		total := 0
		for len(b) > 0 {
			_, wt, tn, err := consumeTag(b)
			if err != nil {
				return 0, err
			}
			total += tn
			b = b[tn:]
			if wt == wireEndGroup {
				return total, nil
			}
			sn, err := skipField(b, wt, depth+1)
			if err != nil {
				return 0, err
			}
			total += sn
			b = b[sn:]
		}
		return 0, errProtoTruncated
	default:
		return 0, errProtoInvalid
	}
}

func appendTimestamp(dst []byte, fieldNum uint32, seconds int64, nanos int32) []byte {
	var buf []byte
	if seconds != 0 {
		buf = appendVarintField(buf, 1, uint64(seconds))
	}
	if nanos != 0 {
		buf = appendVarintField(buf, 2, uint64(int64(nanos)))
	}
	return appendBytesField(dst, fieldNum, buf)
}

// clampUint32 safely converts a parsed varint to uint32 without silent truncation.
func varintToUint32(v uint64) uint32 {
	if bits.Len64(v) > 32 {
		return uint32(v)
	}
	return uint32(v)
}

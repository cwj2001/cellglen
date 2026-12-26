// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ConnectRPC error codes and HTTP status mappings per the Connect protocol.
const (
	connectCanceled           = "canceled"
	connectUnknown            = "unknown"
	connectInvalidArgument    = "invalid_argument"
	connectDeadlineExceeded   = "deadline_exceeded"
	connectNotFound           = "not_found"
	connectAlreadyExists      = "already_exists"
	connectPermissionDenied   = "permission_denied"
	connectResourceExhausted  = "resource_exhausted"
	connectFailedPrecondition = "failed_precondition"
	connectUnimplemented      = "unimplemented"
	connectInternal           = "internal"
	connectUnavailable        = "unavailable"
	connectUnauthenticated    = "unauthenticated"
)

type connectError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *connectError) Error() string {
	return e.Code + ": " + e.Message
}

func newConnectError(code, msg string) *connectError {
	return &connectError{Code: code, Message: msg}
}

func connectHTTPStatus(code string) int {
	switch code {
	case connectCanceled:
		return 499
	case connectInvalidArgument:
		return http.StatusBadRequest
	case connectDeadlineExceeded:
		return http.StatusRequestTimeout
	case connectNotFound:
		return http.StatusNotFound
	case connectAlreadyExists:
		return http.StatusConflict
	case connectPermissionDenied:
		return http.StatusForbidden
	case connectResourceExhausted:
		return http.StatusTooManyRequests
	case connectFailedPrecondition:
		return http.StatusPreconditionFailed
	case connectUnimplemented:
		return http.StatusNotImplemented
	case connectUnavailable:
		return http.StatusServiceUnavailable
	case connectUnauthenticated:
		return http.StatusUnauthorized
	default:
		return http.StatusInternalServerError
	}
}

type codecKind int

const (
	codecJSON codecKind = iota + 1
	codecProto
)

const (
	connectFlagCompressed = 0x01
	connectFlagEndStream  = 0x02
	maxConnectMessageSize = 16 << 20
)

func parseUnaryCodec(r *http.Request) (codecKind, error) {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return codecJSON, nil
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return 0, newConnectError(connectInvalidArgument, "invalid Content-Type")
	}
	switch strings.ToLower(mt) {
	case "application/json":
		return codecJSON, nil
	case "application/proto":
		return codecProto, nil
	default:
		return 0, newConnectError(connectInvalidArgument, "unsupported Connect Content-Type")
	}
}

func parseStreamCodec(r *http.Request) (codecKind, error) {
	ct := r.Header.Get("Content-Type")
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return 0, newConnectError(connectInvalidArgument, "invalid Content-Type")
	}
	switch strings.ToLower(mt) {
	case "application/connect+json":
		return codecJSON, nil
	case "application/connect+proto":
		return codecProto, nil
	default:
		return 0, newConnectError(connectInvalidArgument, "unsupported Connect streaming Content-Type")
	}
}

func parseConnectTimeout(r *http.Request) (time.Duration, bool, error) {
	raw := strings.TrimSpace(r.Header.Get("Connect-Timeout-Ms"))
	if raw == "" {
		return 0, false, nil
	}
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ms < 0 {
		return 0, false, newConnectError(connectInvalidArgument, "invalid Connect-Timeout-Ms")
	}
	if ms == 0 {
		return 0, false, nil
	}
	return time.Duration(ms) * time.Millisecond, true, nil
}

func withConnectTimeout(ctx context.Context, r *http.Request) (context.Context, context.CancelFunc, error) {
	d, ok, err := parseConnectTimeout(r)
	if err != nil {
		return ctx, func() {}, err
	}
	if !ok {
		return ctx, func() {}, nil
	}
	c, cancel := context.WithTimeout(ctx, d)
	return c, cancel, nil
}

func decodeMessage(codec codecKind, raw []byte, dst protoMessage) error {
	switch codec {
	case codecJSON:
		if len(bytes.TrimSpace(raw)) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return newConnectError(connectInvalidArgument, "invalid JSON message")
		}
		return nil
	case codecProto:
		if err := dst.unmarshalProto(raw); err != nil {
			return newConnectError(connectInvalidArgument, "invalid protobuf message")
		}
		return nil
	default:
		return newConnectError(connectInternal, "unknown codec")
	}
}

func encodeMessage(codec codecKind, msg protoMessage) ([]byte, error) {
	switch codec {
	case codecJSON:
		b, err := json.Marshal(msg)
		if err != nil {
			return nil, newConnectError(connectInternal, "failed to encode JSON message")
		}
		return b, nil
	case codecProto:
		return msg.marshalProto(), nil
	default:
		return nil, newConnectError(connectInternal, "unknown codec")
	}
}

func readConnectUnaryBody(r *http.Request, codec codecKind, dst protoMessage) error {
	defer r.Body.Close()
	var reader io.Reader = r.Body
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			return newConnectError(connectInvalidArgument, "invalid gzip request body")
		}
		defer gz.Close()
		reader = gz
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxConnectMessageSize+1))
	if err != nil {
		return newConnectError(connectInvalidArgument, "failed to read request body")
	}
	if len(raw) > maxConnectMessageSize {
		return newConnectError(connectInvalidArgument, "request body exceeds maximum size")
	}
	return decodeMessage(codec, raw, dst)
}

func writeConnectUnaryError(w http.ResponseWriter, err error) {
	var ce *connectError
	if !errors.As(err, &ce) {
		ce = newConnectError(connectInternal, err.Error())
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(connectHTTPStatus(ce.Code))
	_ = json.NewEncoder(w).Encode(ce)
}

func writeConnectUnaryResponse(w http.ResponseWriter, codec codecKind, msg protoMessage) {
	encoded, err := encodeMessage(codec, msg)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if codec == codecProto {
		w.Header().Set("Content-Type", "application/proto")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

func readConnectFrame(r io.Reader, compression string) (flags uint8, payload []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	flags = hdr[0]
	length := binary.BigEndian.Uint32(hdr[1:])
	if length > maxConnectMessageSize {
		return 0, nil, newConnectError(connectInvalidArgument, "connect frame exceeds limit")
	}
	raw := make([]byte, length)
	if _, err := io.ReadFull(r, raw); err != nil {
		return 0, nil, err
	}
	if flags&connectFlagCompressed != 0 {
		if !strings.EqualFold(compression, "gzip") {
			return 0, nil, newConnectError(connectUnimplemented, "unsupported Connect-Content-Encoding")
		}
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return 0, nil, newConnectError(connectInvalidArgument, "invalid gzip frame")
		}
		decompressed, err := io.ReadAll(io.LimitReader(gz, maxConnectMessageSize+1))
		_ = gz.Close()
		if err != nil || len(decompressed) > maxConnectMessageSize {
			return 0, nil, newConnectError(connectInvalidArgument, "invalid gzip frame payload")
		}
		return flags, decompressed, nil
	}
	return flags, raw, nil
}

type connectStreamWriter struct {
	w       http.ResponseWriter
	flusher http.Flusher
	codec   codecKind
	started bool
}

func newConnectStreamWriter(w http.ResponseWriter, codec codecKind) *connectStreamWriter {
	flusher, _ := w.(http.Flusher)
	return &connectStreamWriter{w: w, flusher: flusher, codec: codec}
}

func (s *connectStreamWriter) start() {
	if s.started {
		return
	}
	s.started = true
	if s.codec == codecProto {
		s.w.Header().Set("Content-Type", "application/connect+proto")
	} else {
		s.w.Header().Set("Content-Type", "application/connect+json")
	}
	s.w.Header().Set("Cache-Control", "no-store")
	s.w.WriteHeader(http.StatusOK)
}

func (s *connectStreamWriter) writeFrame(flags uint8, payload []byte) error {
	s.start()
	var hdr [5]byte
	hdr[0] = flags
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := s.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := s.w.Write(payload); err != nil {
			return err
		}
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

func (s *connectStreamWriter) Send(msg protoMessage) error {
	payload, err := encodeMessage(s.codec, msg)
	if err != nil {
		return err
	}
	return s.writeFrame(0, payload)
}

func (s *connectStreamWriter) End(err error) error {
	if err == nil {
		return s.writeFrame(connectFlagEndStream, []byte("{}"))
	}
	var ce *connectError
	if !errors.As(err, &ce) {
		ce = newConnectError(connectInternal, err.Error())
	}
	endPayload, mErr := json.Marshal(struct {
		Error *connectError `json:"error"`
	}{Error: ce})
	if mErr != nil {
		endPayload = []byte(fmt.Sprintf(`{"error":{"code":%q,"message":"internal error"}}`, connectInternal))
	}
	return s.writeFrame(connectFlagEndStream, endPayload)
}

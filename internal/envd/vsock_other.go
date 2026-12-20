// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package envd

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

const (
	DefaultVsockPort uint32 = 49983
	VsockCIDAny      uint32 = 0xffffffff
	VsockPortAny     uint32 = 0xffffffff
)

var (
	ErrVsockUnsupported = errors.New("vsock unsupported")
	ErrInvalidVsockPort = errors.New("invalid vsock port")
)

type VsockAddr struct {
	CID  uint32
	Port uint32
}

func (VsockAddr) Network() string  { return "vsock" }
func (a VsockAddr) String() string { return fmt.Sprintf("%d:%d", a.CID, a.Port) }

func IsVsockUnsupported(err error) bool {
	return errors.Is(err, ErrVsockUnsupported) || errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENXIO)
}

func ProbeVsockDevice(string) (uint32, error) { return 0, ErrVsockUnsupported }

func ListenVsock(port uint32) (net.Listener, error) {
	return ListenVsockCID(VsockCIDAny, port)
}

func ListenVsockCID(_, port uint32) (net.Listener, error) {
	if port == 0 {
		return nil, ErrInvalidVsockPort
	}
	return nil, ErrVsockUnsupported
}

func TryListenVsock(port uint32) (net.Listener, bool, error) {
	_, err := ListenVsock(port)
	if IsVsockUnsupported(err) {
		return nil, false, nil
	}
	return nil, false, err
}

func ListenVsockOrFallback(port uint32, fallback func() (net.Listener, error)) (net.Listener, bool, error) {
	_, _, err := TryListenVsock(port)
	if err != nil {
		return nil, false, err
	}
	if fallback == nil {
		return nil, false, ErrVsockUnsupported
	}
	ln, err := fallback()
	return ln, false, err
}

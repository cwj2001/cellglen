//go:build !linux

package sharedfs

import (
	"net"
	"syscall"
)

func pinExport(ExportConfig, func(*export) error) (*export, error) { return nil, syscall.ENOSYS }
func (*export) checkOverlap(*export, bool) error                   { return syscall.ENOSYS }
func (*export) close() error                                       { return syscall.ENOSYS }
func (*export) pinGrant(string, bool) (grant, error)               { return grant{}, syscall.ENOSYS }
func (grant) close() error                                         { return syscall.ENOSYS }
func (*Server) serve(net.Conn) error                               { return syscall.ENOSYS }

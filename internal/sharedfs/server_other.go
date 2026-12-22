//go:build !linux

package sharedfs

import (
	"net"
	"syscall"
)

func pinExport(ExportConfig) (*export, error) { return nil, syscall.ENOSYS }
func (*export) close() error                  { return syscall.ENOSYS }
func (*Server) serve(net.Conn) error          { return syscall.ENOSYS }

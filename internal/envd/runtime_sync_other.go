// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package envd

func setGuestWallClock(int64) error          { return nil }
func injectGuestEntropy([]byte) error        { return nil }
func bindGuestBootID(string, string) error   { return nil }
func (s *Server) rotateGuestIdentity() error { return nil }

// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package envd

import (
	"context"
	"errors"

	"github.com/cwj2001/cellglen/internal/guestvolume"
)

type unsupportedGuestVolumes struct{}

func newGuestVolumeControl() guestVolumeControl { return unsupportedGuestVolumes{} }

func (unsupportedGuestVolumes) mountVolume(context.Context, guestvolume.Request) error {
	return errors.ErrUnsupported
}

func (unsupportedGuestVolumes) quiesceVolume(context.Context, guestvolume.Request, bool) error {
	return errors.ErrUnsupported
}

package worker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestvolume"
)

func TestFCGuestVolumeQuiesceClassifiesEveryFailedDrive(t *testing.T) {
	for _, tc := range []struct {
		name     string
		second   int
		syncOnly bool
		allBusy  bool
		cause    error
		message  string
	}{
		{name: "all-busy", second: http.StatusConflict, allBusy: true},
		{name: "busy-and-success", second: http.StatusNoContent, allBusy: true},
		{name: "busy-and-syncfs-failure", second: http.StatusInternalServerError, cause: fcGuestVolumeStatus(http.StatusInternalServerError)},
		{name: "busy-and-transport-failure", message: "internal envd transport failed"},
		{name: "busy-and-timeout", cause: context.DeadlineExceeded},
		{name: "sync-conflict-is-not-unmount-proof", second: http.StatusConflict, syncOnly: true, cause: fcGuestVolumeStatus(http.StatusConflict)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				i := core.Instance{ID: "sandbox", AccessToken: "test-token", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
				drives := []FCVolumeDrive{
					{VolumeID: "one", HostPath: "/images/one", MountPath: "/data"},
					{VolumeID: "two", HostPath: "/images/two", MountPath: "/workspace"},
				}
				path := guestvolume.UnmountPath
				if tc.syncOnly {
					path = guestvolume.SyncPath
				}
				var calls []string
				tr := suspensionTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					if r.URL.Path != path {
						t.Fatalf("unexpected volume endpoint: %s", r.URL.Path)
					}
					req, err := decodeFCGuestVolumeRequest(r, i.AccessToken)
					fcMust(t, err)
					calls = append(calls, req.Device)
					status := http.StatusConflict
					if req.Device == "/dev/vdb" {
						status = tc.second
						if status == 0 {
							if tc.cause == context.DeadlineExceeded {
								<-r.Context().Done()
								return nil, r.Context().Err()
							}
							return nil, io.ErrUnexpectedEOF
						}
					}
					return &http.Response{StatusCode: status, Body: http.NoBody}, nil
				})
				f := &Firecracker{mountGuestVolumes: true, w: &Worker{client: &http.Client{Transport: tr}}}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				quiesce := f.UnmountGuestVolumeDrives
				if tc.syncOnly {
					quiesce = f.SyncGuestVolumeDrives
				}
				err := quiesce(ctx, i, drives)
				if err == nil || OnlyGuestVolumeUnmountBusy(err) != tc.allBusy || errors.Is(err, ErrGuestVolumeUnmountBusy) != (path == guestvolume.UnmountPath) ||
					tc.cause != nil && !errors.Is(err, tc.cause) || tc.message != "" && !strings.Contains(err.Error(), tc.message) {
					t.Fatalf("wrong volume quiescence proof: %v (all-busy=%t)", err, OnlyGuestVolumeUnmountBusy(err))
				}
				if !slices.Equal(calls, []string{"/dev/vdc", "/dev/vdb"}) {
					t.Fatalf("missed a drive after conflict: %v", calls)
				}
			})
		})
	}
}

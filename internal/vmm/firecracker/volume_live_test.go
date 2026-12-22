package firecracker

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestLiveVolumeDriver(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, tc := range []struct {
		name               string
		slot               int
		ro, detach, refuse bool
	}{
		{"first", 0, false, false, false},
		{"last read-only", 7, true, false, false},
		{"detach", 1, false, true, false},
		{"helper refusal", 2, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const image = "/state/staged-volumes/one/work-fence-2.ext4"
			verb := "vol-attach"
			want := []string{"--id", "one", "--slot", string(rune('0' + tc.slot))}
			if tc.detach {
				verb = "vol-detach"
			} else {
				want = append(want, "--image", image)
				if tc.ro {
					want = append(want, "--read-only")
				}
			}
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, data []byte) mockRPCResult {
				if req.Verb != verb || !slices.Equal(req.Args, want) || len(data) != 0 {
					t.Errorf("unexpected volume authority: %+v %q", req, data)
				}
				if tc.refuse {
					return mockRPCResult{resp: HelperRPCResponse{Error: "slot occupied"}}
				}
				return mockRPCResult{resp: HelperRPCResponse{OK: true}}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			d := Driver{Helper: "/test/vmm-helper"}
			var err error
			if tc.detach {
				err = d.DetachVolume(t.Context(), "one", tc.slot)
			} else {
				err = d.AttachVolume(t.Context(), "one", tc.slot, image, tc.ro)
			}
			if calls.Load() != 1 || (err != nil) != tc.refuse || tc.refuse && !strings.Contains(err.Error(), "slot occupied") {
				t.Fatalf("calls=%d, err=%v", calls.Load(), err)
			}
		})
	}
}

func TestLiveVolumeDriverRetainsUncertainOutcome(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	daemon, calls := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
		// Cancellation after dispatch cannot erase the helper's disposition.
		cancel()
		return mockRPCResult{resp: HelperRPCResponse{Error: ErrVolumeChangeUnknown.Error() + "\nmonitor disconnected"}}
	})
	t.Setenv(HelperDaemonSocketEnv, daemon)
	d := Driver{Helper: "/test/vmm-helper"}
	err := d.AttachVolume(ctx, "one", 1, "/state/staged-volumes/one/work-fence-2.ext4", false)
	if !errors.Is(err, ErrVolumeChangeUnknown) || !strings.Contains(err.Error(), "monitor disconnected") || calls.Load() != 1 {
		t.Fatalf("lost outcome after cancellation: %v (%d calls)", err, calls.Load())
	}
}

func TestLiveVolumeDriverRefusesBeforeDispatch(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	mock, calls := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
		return mockRPCResult{resp: HelperRPCResponse{OK: true}}
	})
	t.Setenv(HelperDaemonSocketEnv, mock)
	d := Driver{Helper: "/test/vmm-helper"}
	for _, path := range []string{"", "/", "relative", "/a/../disk", "//disk", "/disk\x00", "/disk\n", "/bad\xff", "/" + strings.Repeat("a", 4095)} {
		if err := d.AttachVolume(t.Context(), "one", 0, path, false); err == nil {
			t.Errorf("accepted invalid path %q", path)
		}
	}
	for _, tc := range []struct {
		id   string
		slot int
	}{{"", 0}, {"../vm", 0}, {"one", -1}, {"one", 8}} {
		if d.AttachVolume(t.Context(), tc.id, tc.slot, "/disk", false) == nil || d.DetachVolume(t.Context(), tc.id, tc.slot) == nil {
			t.Errorf("accepted invalid target %+v", tc)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(d.AttachVolume(ctx, "one", 0, "/disk", false), context.Canceled) || calls.Load() != 0 {
		t.Fatalf("invalid or cancelled mutation reached helper: %d", calls.Load())
	}
}

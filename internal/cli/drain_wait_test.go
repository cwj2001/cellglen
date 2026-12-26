package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestDrainWaitDurationAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		stop time.Duration
		want time.Duration
	}{
		{"default", nil, 0, 5 * time.Second},
		{"configured", []string{"--duration=125ms"}, 0, 125 * time.Millisecond},
		{"negative", []string{"--duration=-1s"}, 0, 0},
		{"maximum", []string{"--duration=5m"}, 0, time.Minute},
		{"canceled", []string{"--duration=30s"}, time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.stop > 0 {
					timer := time.AfterFunc(tc.stop, cancel)
					defer timer.Stop()
				}
				var out, diag bytes.Buffer
				start := time.Now()
				args := append([]string{"drain-wait"}, tc.args...)
				code := Run(ctx, args, strings.NewReader(""), &out, &diag)
				if elapsed := time.Since(start); code != 0 || elapsed != tc.want || out.Len() != 0 || diag.Len() != 0 {
					t.Fatalf("drain-wait: exit=%d elapsed=%v (want %v), stdout=%q stderr=%q", code, elapsed, tc.want, &out, &diag)
				}
			})
		})
	}
}

func TestDrainWaitRejectsInvalidArguments(t *testing.T) {
	for _, args := range [][]string{{"--duration=invalid"}, {"leftover"}, {"--unknown"}} {
		var diag bytes.Buffer
		if code := Run(t.Context(), append([]string{"drain-wait"}, args...), strings.NewReader(""), io.Discard, &diag); code != 2 || !strings.Contains(diag.String(), "invalid_arguments") {
			t.Errorf("drain-wait %v: exit=%d stderr=%q", args, code, &diag)
		}
	}
}

func TestServingRolesRejectOutOfRangeDrainDelays(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, serve := range []func(context.Context, []string, io.Writer, *slog.Logger) error{serveController, serveGateway} {
		for _, delay := range []string{"-1ns", "30.000000001s"} {
			err := serve(t.Context(), []string{"--config=unused.json", "--shutdown-drain-delay=" + delay}, io.Discard, logger)
			if err == nil || !strings.Contains(err.Error(), "--shutdown-drain-delay must be between 0 and 30s") {
				t.Errorf("drain delay %s: %v", delay, err)
			}
		}
	}
}

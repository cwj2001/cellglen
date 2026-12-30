package controlstreams

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

type watchTestTransport func(*http.Request) (*http.Response, error)

func (f watchTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWatchFailsOverAndPrefersSuccessfulReplicas(t *testing.T) {
	const snapshot = "snapshot"
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"server_error", http.StatusInternalServerError, ""},
		{"forbidden", http.StatusForbidden, ""},
		{"unauthorized", http.StatusUnauthorized, ""},
		{"not_found", http.StatusNotFound, ""},
		{"oversize", http.StatusOK, strings.Repeat("x", MaxBytes+1)},
		{"read_error", http.StatusOK, ""},
		{"apply_failure", http.StatusOK, "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				steps := []struct {
					host, since string
					status      int
					body        string
				}{
					{"first", "7", tc.status, tc.body},
					{"second", "7", http.StatusOK, snapshot},
					{"second", "8", http.StatusInternalServerError, ""},
					{"third", "8", http.StatusNotModified, ""},
					{"third", "8", http.StatusOK, snapshot},
				}
				attempts := 0
				transport := &http.Transport{}
				transport.RegisterProtocol("replica", watchTestTransport(func(r *http.Request) (*http.Response, error) {
					if attempts >= len(steps) {
						t.Fatalf("unexpected extra watch request to %s", r.URL)
					}
					want := steps[attempts]
					attempts++
					if r.URL.Host != want.host || r.URL.Query().Get("since") != want.since || r.URL.Query().Get("watch") != "1" {
						t.Fatalf("request %d: %s, want host=%s since=%s watch=1", attempts, r.URL, want.host, want.since)
					}
					var body io.Reader = strings.NewReader(want.body)
					if attempts == 1 && tc.name == "read_error" {
						body = iotest.ErrReader(errors.New("read failed"))
					}
					return &http.Response{StatusCode: want.status, Body: io.NopCloser(body)}, nil
				}))
				origins := []string{"replica://first", "replica://second", "replica://third"}
				revision := uint64(7)
				rejected := 0
				type recovery struct {
					attempt  int
					revision uint64
				}
				var recoveries []recovery
				Watch(ctx, transport, func() []string { return origins }, "/watch", func() uint64 { return revision }, func(body []byte) error {
					switch string(body) {
					case "invalid":
						rejected++
						return errors.New("invalid snapshot")
					case snapshot:
						revision++
						if revision == 9 {
							cancel()
						}
					default:
						t.Fatalf("apply received unexpected body (%d bytes)", len(body))
					}
					return nil
				}, func(connected bool) {
					if !connected {
						t.Fatal("disconnected despite a healthy replica")
					}
					recoveries = append(recoveries, recovery{attempts, revision})
				})
				if want := []recovery{{2, 8}, {4, 8}, {5, 9}}; !slices.Equal(recoveries, want) {
					t.Fatalf("reported successful polls %v, want %v", recoveries, want)
				}
				wantRejected := 0
				if tc.name == "apply_failure" {
					wantRejected = 1
				}
				if attempts != len(steps) || revision != 9 || rejected != wantRejected {
					t.Fatalf("attempts=%d revision=%d rejected=%d; want %d, 9, %d", attempts, revision, rejected, len(steps), wantRejected)
				}
			})
		})
	}
}

func TestWatchRotatesAfterAllReplicasFail(t *testing.T) {
	var logs bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		var attempts []string
		transport := &http.Transport{}
		transport.RegisterProtocol("replica", watchTestTransport(func(r *http.Request) (*http.Response, error) {
			attempts = append(attempts, r.URL.Host)
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: http.NoBody}, nil
		}))
		origins := []string{"replica://first", "replica://second"}
		cycles := 0
		Watch(ctx, transport, func() []string { return origins }, "/watch", func() uint64 { return 7 }, func([]byte) error {
			t.Fatal("applied a failed response")
			return nil
		}, func(connected bool) {
			if connected {
				t.Fatal("reported recovery despite every replica failing")
			}
			cycles++
			// The first five sweeps are inside the 30s cooldown; the sixth is not.
			if cycles == 5 && strings.Count(logs.String(), "level=WARN") != 1 {
				t.Fatalf("retry warnings not rate limited: %s", &logs)
			}
			if cycles == 6 {
				cancel()
			}
		})
		want := []string{"first", "second", "second", "first", "first", "second", "second", "first", "first", "second", "second", "first"}
		if !slices.Equal(attempts, want) || cycles != 6 {
			t.Fatalf("attempts=%v disconnections=%d, want %v and 6", attempts, cycles, want)
		}
		if strings.Count(logs.String(), "level=WARN") != 2 {
			t.Fatalf("expected warning to resume after cooldown: %s", &logs)
		}
	})
}

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func serveFCBalloon(t *testing.T, resolver FCBalloonSocketResolver, id string, handler http.Handler) {
	t.Helper()
	socket, err := resolver(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(filepath.Dir(socket))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	listener, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/api.sock", dir.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			server.Close()
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
}

func testFCBalloonClient(t *testing.T, handler http.HandlerFunc, opts ...FCBalloonClientOption) *FCBalloonClient {
	t.Helper()
	resolver, err := DirectFCSocketResolver(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	serveFCBalloon(t, resolver, "vm", handler)
	client, err := NewFCBalloonClient(resolver, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

type fcBalloonExchange struct {
	method, path, body string
	status             int
	response           string
}

// Compare decoded JSON objects, including the exact set of keys. Decoding
// into FCBalloonConfig would hide both absent zeroes and unexpected fields.
func fcBalloonSequence(t *testing.T, steps ...fcBalloonExchange) http.HandlerFunc {
	t.Helper()
	var requests atomic.Int32
	t.Cleanup(func() {
		if n := requests.Load(); int(n) != len(steps) {
			t.Errorf("received %d requests, want %d", n, len(steps))
		}
	})
	return func(w http.ResponseWriter, r *http.Request) {
		i := int(requests.Add(1)) - 1
		if i >= len(steps) {
			t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		step := steps[i]
		if r.Method != step.method || r.RequestURI != step.path || r.Host != "firecracker" {
			t.Errorf("request %d: got %s %s%s, want %s firecracker%s", i, r.Method, r.Host, r.RequestURI, step.method, step.path)
		}
		if !r.Close || r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("unexpected keepalive or compression: %v", r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if step.body == "" {
			if len(body) != 0 {
				t.Errorf("request %d: unexpected body %s", i, body)
			}
		} else {
			var got, want map[string]any
			if r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(body, &got) != nil || json.Unmarshal([]byte(step.body), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("request %d: got %q %s, want JSON %s", i, r.Header.Get("Content-Type"), body, step.body)
			}
		}
		w.WriteHeader(step.status)
		if step.response != "" {
			io.WriteString(w, step.response)
		}
	}
}

func TestFirecrackerBalloonPolicy(t *testing.T) {
	c, _ := fcTemplateFixture(t, 4)
	c.Helper = "/opt/helper"
	c.Balloon = &FCBalloonConfig{AmountMiB: 16, StatsPollingIntervalS: 2}
	fcMust(t, ValidateConfigFields(c))
	f := &Firecracker{w: &Worker{config: c}}
	other := f.Config()
	if !other.Equal(c) {
		t.Fatal("identical balloon values differed")
	}
	other.Balloon.AmountMiB++
	if other.Equal(c) || c.Balloon.AmountMiB != 16 {
		t.Fatal("config aliases or ignores balloon settings")
	}
	other.Balloon = nil
	if other.Equal(c) || c.Equal(other) {
		t.Fatal("disabled balloon equals configured balloon")
	}
	for _, bad := range []FCBalloonConfig{{AmountMiB: -1}, {StatsPollingIntervalS: -1}} {
		c.Balloon = &bad
		if ValidateConfigFields(c) == nil {
			t.Fatalf("invalid balloon accepted: %+v", bad)
		}
	}
}

type fcBalloonTestDriver struct {
	fcDriver
	*FCBalloonClient
}

func TestFirecrackerBalloonDelegation(t *testing.T) {
	for _, driver := range []bool{false, true} {
		f := new(Firecracker)
		client := testFCBalloonClient(t, fcBalloonSequence(t,
			fcBalloonExchange{"GET", "/balloon", "", 200, `{"amount_mib":0,"deflate_on_oom":true,"stats_polling_interval_s":1}`},
			fcBalloonExchange{"PATCH", "/balloon/statistics", `{"stats_polling_interval_s":2}`, 204, ""},
			fcBalloonExchange{"PATCH", "/balloon", `{"amount_mib":16}`, 204, ""},
			fcBalloonExchange{"PATCH", "/balloon", `{"amount_mib":24}`, 204, ""},
			fcBalloonExchange{"GET", "/balloon/statistics", "", 200, `{"actual_mib":23,"target_mib":24}`},
		))
		if driver {
			f.driver = fcBalloonTestDriver{&fcAbsentDriver{}, client}
		} else {
			f.SetBalloonClient(client)
			if f.BalloonClient() != client {
				t.Fatal("client override not retained")
			}
		}
		cfg := FCBalloonConfig{AmountMiB: 16, StatsPollingIntervalS: 2, DeflateOnOOM: true}
		result, err := f.ConfigureBalloon(t.Context(), "vm", cfg)
		fcMust(t, err)
		if result.EffectiveConfig != cfg {
			t.Fatalf("effective configuration = %+v", result)
		}
		fcMust(t, f.SetBalloonTarget(t.Context(), "vm", 24))
		stats, err := f.GetBalloonStats(t.Context(), "vm")
		fcMust(t, err)
		if stats.ActualMiB != 23 || stats.TargetMiB != 24 {
			t.Fatalf("wrong balloon stats: %+v", stats)
		}
	}
}

func TestFirecrackerStartupBalloon(t *testing.T) {
	f, _, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	resolver, err := JailedFCSocketResolver(t.TempDir())
	fcMust(t, err)
	const body = `{"amount_mib":17}`
	serveFCBalloon(t, resolver, i.ID, fcBalloonSequence(t,
		fcBalloonExchange{"PATCH", "/balloon", body, 204, ""},
		fcBalloonExchange{"PATCH", "/balloon", body, 400, `{"fault_message":"Balloon update error: Failed perform action on device: Device not found"}`},
		fcBalloonExchange{"PATCH", "/balloon", body, 400, `{"fault_message":"refused"}`},
	))
	client, err := NewFCBalloonClient(resolver)
	fcMust(t, err)
	f.SetBalloonClient(client)
	// Having an API client alone must not configure a balloon.
	_, err = f.Provision(t.Context(), i, core.Storage{})
	fcMust(t, err)
	fcMust(t, f.Remove(t.Context(), i))
	f.w.config.Balloon = &FCBalloonConfig{AmountMiB: 17}
	// A captured balloon can be updated; a legacy capture without one can
	// still start. Neither launch tries to add a device after snapshot load.
	for range 2 {
		_, err = f.Provision(t.Context(), i, core.Storage{})
		fcMust(t, err)
		fcMust(t, f.Remove(t.Context(), i))
	}
	_, err = f.Provision(t.Context(), i, core.Storage{})
	var startup *StartupError
	if !IsFCBalloonStatus(err, 400) || !errors.As(err, &startup) || !startup.NativeStarted() || startup.CleanupComplete() {
		t.Fatalf("balloon failure lost post-boot custody: %v", err)
	}
	fcMust(t, f.Remove(t.Context(), i))
}

func TestFCBalloonConfigureWire(t *testing.T) {
	client := testFCBalloonClient(t, fcBalloonSequence(t,
		fcBalloonExchange{"PUT", "/balloon", `{"amount_mib":64,"deflate_on_oom":true,"stats_polling_interval_s":3,"free_page_reporting":true}`, 204, ""},
		fcBalloonExchange{"PUT", "/balloon", `{"amount_mib":0,"deflate_on_oom":true,"stats_polling_interval_s":0}`, 200, `{}`},
	))
	for _, cfg := range []FCBalloonConfig{{AmountMiB: 64, StatsPollingIntervalS: 3, FreePageReporting: true}, {}} {
		result, err := client.ConfigureBalloon(t.Context(), "vm", cfg)
		cfg.DeflateOnOOM = true
		want := FCBalloonConfigureResult{EffectiveConfig: cfg, FreePageReportingActive: cfg.FreePageReporting}
		if err != nil || result != want || client.FallbackWithoutFreePageReportingCount() != 0 {
			t.Fatalf("configuration = %+v, %v; want %+v without fallback", result, err, want)
		}
	}
}

func TestFCBalloonFreePageReportingFallback(t *testing.T) {
	with := `{"amount_mib":7,"deflate_on_oom":true,"stats_polling_interval_s":1,"free_page_reporting":true}`
	without := `{"amount_mib":7,"deflate_on_oom":true,"stats_polling_interval_s":1}`
	unsupported := fcBalloonExchange{"PUT", "/balloon", with, 400, `{"fault_message":"unknown field free_page_reporting"}`}
	cfg := FCBalloonConfig{AmountMiB: 7, StatsPollingIntervalS: 1, FreePageReporting: true}
	t.Run("older Firecracker", func(t *testing.T) {
		client := testFCBalloonClient(t, fcBalloonSequence(t, unsupported, fcBalloonExchange{"PUT", "/balloon", without, 204, ""}))
		got, err := client.ConfigureBalloon(t.Context(), "vm", cfg)
		want := FCBalloonConfigureResult{
			EffectiveConfig:                  FCBalloonConfig{AmountMiB: 7, DeflateOnOOM: true, StatsPollingIntervalS: 1},
			FallbackWithoutFreePageReporting: true,
		}
		if err != nil || got != want || client.FallbackWithoutFreePageReportingCount() != 1 {
			t.Fatalf("fallback = %+v, %v; count %d", got, err, client.FallbackWithoutFreePageReportingCount())
		}
	})
	for _, tc := range []struct {
		name      string
		reporting bool
		status    int
		body      string
		fault     string
		fallbacks uint64
	}{
		{"retry also rejected", true, 400, `{"fault_message":"invalid amount"}`, "invalid amount", 1},
		{"retry failed", true, 500, " VMM failed\n", "VMM failed", 1},
		{"no reporting requested", false, 400, `{"fault_message":"invalid interval"}`, "invalid interval", 0},
		{"server failure", true, 500, " internal error \n", "internal error", 0},
		{"not found", true, 404, `{"error":"absent"}`, `{"error":"absent"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var steps []fcBalloonExchange
			payload := without
			if tc.fallbacks > 0 {
				steps = append(steps, unsupported)
			} else if tc.reporting {
				payload = with
			}
			steps = append(steps, fcBalloonExchange{"PUT", "/balloon", payload, tc.status, tc.body})
			client := testFCBalloonClient(t, fcBalloonSequence(t, steps...))
			request := cfg
			request.FreePageReporting = tc.reporting
			_, err := client.ConfigureBalloon(t.Context(), "vm", request)
			var apiErr *FCBalloonAPIError
			if !errors.As(err, &apiErr) || apiErr.Method != "PUT" || apiErr.Path != "/balloon" || apiErr.StatusCode != tc.status || apiErr.FaultMessage != tc.fault {
				t.Fatalf("wrong Firecracker fault: %#v", err)
			}
			if !IsFCBalloonStatus(fmt.Errorf("configure: %w", err), tc.status) || IsFCBalloonStatus(err, 200) || !strings.Contains(err.Error(), tc.fault) {
				t.Errorf("error lost status or fault: %v", err)
			}
			if got := client.FallbackWithoutFreePageReportingCount(); got != tc.fallbacks {
				t.Errorf("fallback attempts = %d, want %d", got, tc.fallbacks)
			}
		})
	}
}

func TestFCBalloonOperations(t *testing.T) {
	client := testFCBalloonClient(t, fcBalloonSequence(t,
		fcBalloonExchange{"PATCH", "/balloon", `{"amount_mib":45}`, 204, ""},
		fcBalloonExchange{"PATCH", "/balloon/statistics", `{"stats_polling_interval_s":2}`, 200, `{}`},
		fcBalloonExchange{"GET", "/balloon", "", 200, `{"amount_mib":45,"deflate_on_oom":true,"stats_polling_interval_s":2,"free_page_reporting":true,"future_field":1}`},
		fcBalloonExchange{"GET", "/balloon/statistics", "", 200, `{
			"target_pages":11520,"actual_pages":10240,"target_mib":45,"actual_mib":40,
			"free_memory":300,"available_memory":600,"total_memory":4096,"disk_caches":200,
			"swap_in":17,"swap_out":18,"major_faults":19,"minor_faults":20,"hugetlb_allocations":21,
			"oom_kill":1,"alloc_stall":2,"async_scan":3,"direct_scan":4,"async_reclaim":5,"direct_reclaim":6
		}`},
		fcBalloonExchange{"PATCH", "/balloon", `{"amount_mib":0}`, 200, ""},
		fcBalloonExchange{"PATCH", "/balloon/statistics", `{"stats_polling_interval_s":0}`, 204, ""},
	))
	ctx := t.Context()
	if err := client.SetBalloonTarget(ctx, "vm", 45); err != nil {
		t.Fatal(err)
	}
	if err := client.SetBalloonStatsInterval(ctx, "vm", 2); err != nil {
		t.Fatal(err)
	}
	cfg, err := client.GetBalloonConfig(ctx, "vm")
	if err != nil || cfg != (FCBalloonConfig{AmountMiB: 45, DeflateOnOOM: true, StatsPollingIntervalS: 2, FreePageReporting: true}) {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	stats, err := client.GetBalloonStats(ctx, "vm")
	want := FCBalloonStats{
		TargetPages: 11520, ActualPages: 10240, TargetMiB: 45, ActualMiB: 40,
		FreeMemory: 300, AvailableMemory: 600, TotalMemory: 4096, DiskCaches: 200,
		SwapIn: 17, SwapOut: 18, MajorFaults: 19, MinorFaults: 20,
		OOMKill: 1, AllocStall: 2, AsyncScan: 3, DirectScan: 4, AsyncReclaim: 5, DirectReclaim: 6,
	}
	if err != nil || stats != want || !stats.HasGuestMemoryStats() || stats.EffectiveAvailableBytes() != 600 {
		t.Fatalf("stats = %+v, %v", stats, err)
	}
	if err := client.SetBalloonTarget(ctx, "vm", 0); err != nil {
		t.Fatal(err)
	}
	if err := client.SetBalloonStatsInterval(ctx, "vm", 0); err != nil {
		t.Fatal(err)
	}
}

func TestFCBalloonOptionalGuestCounters(t *testing.T) {
	client := testFCBalloonClient(t, fcBalloonSequence(t,
		fcBalloonExchange{"GET", "/balloon/statistics", "", 200, `{
			"actual_mib":0,"free_memory":-1,"available_memory":-1,"total_memory":-1,"disk_caches":-1,
			"swap_in":-1,"swap_out":-1,"major_faults":-1,"minor_faults":-1,
			"oom_kill":-1,"alloc_stall":-1,"async_scan":-1,"direct_scan":-1,"async_reclaim":-1,"direct_reclaim":-1
		}`},
		fcBalloonExchange{"GET", "/balloon/statistics", "", 200, `{"actual_mib":1,"total_memory":1000,"free_memory":500,"disk_caches":100}`},
	))
	stats, err := client.GetBalloonStats(t.Context(), "vm")
	if err != nil || stats != (FCBalloonStats{}) || stats.HasGuestMemoryStats() || stats.EffectiveAvailableBytes() != 0 {
		t.Fatalf("unsupported guest counters = %+v, %v", stats, err)
	}
	stats, err = client.GetBalloonStats(t.Context(), "vm")
	if err != nil || stats.EffectiveAvailableBytes() != 600 {
		t.Fatalf("free + cache = %+v, %v", stats, err)
	}
	stats.DiskCaches = math.MaxInt64
	if got := stats.EffectiveAvailableBytes(); got != 1000 {
		t.Errorf("free + cache exceeded total or wrapped: %d", got)
	}
	stats.TotalMemory = 0
	if stats.EffectiveAvailableBytes() != 0 {
		t.Error("unsupported total made free + cache usable")
	}
	stats.AvailableMemory = 300
	if stats.EffectiveAvailableBytes() != 300 {
		t.Error("explicit available counter did not take precedence")
	}
}

func TestFCBalloonSocketResolvers(t *testing.T) {
	root := filepath.Join(t.TempDir(), strings.Repeat("d", 115))
	id := "vm-" + strings.Repeat("x", 98)
	for _, tc := range []struct {
		name    string
		resolve func(string) (FCBalloonSocketResolver, error)
		want    string
	}{
		{"jailed", JailedFCSocketResolver, filepath.Join(root, "vms", id, "root", "run", "api.sock")},
		{"direct", DirectFCSocketResolver, filepath.Join(root, id, "api.sock")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, invalid := range []string{"", "relative", "/", "/tmp/", "/tmp/../etc", "/tmp//vm"} {
				if _, err := tc.resolve(invalid); err == nil {
					t.Errorf("accepted invalid root %q", invalid)
				}
			}
			resolver, err := tc.resolve(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []string{"", "../escape", "a/b", "a.b", id + "z"} {
				if _, err := resolver(invalid); err == nil {
					t.Errorf("accepted invalid ID %q", invalid)
				}
			}
			if got, err := resolver(id); err != nil || got != tc.want || len(got) <= 108 {
				t.Fatalf("resolved socket = %q, %v; want %q", got, err, tc.want)
			}
			serveFCBalloon(t, resolver, id, fcBalloonSequence(t, fcBalloonExchange{"GET", "/balloon/statistics", "", 200, `{"actual_mib":31}`}))
			client, err := NewFCBalloonClient(resolver)
			if err != nil {
				t.Fatal(err)
			}
			if stats, err := client.GetBalloonStats(t.Context(), id); err != nil || stats.ActualMiB != 31 {
				t.Fatalf("deep socket: %+v, %v", stats, err)
			}
		})
	}
}

func TestFCBalloonInputValidation(t *testing.T) {
	if _, err := NewFCBalloonClient(nil); err == nil {
		t.Fatal("accepted nil resolver")
	}
	var resolutions atomic.Int32
	resolver := func(string) (string, error) {
		resolutions.Add(1)
		return "", errors.New("unexpected resolution")
	}
	for _, opt := range []FCBalloonClientOption{nil, WithFCBalloonTimeout(0), WithFCBalloonTimeout(-1)} {
		if _, err := NewFCBalloonClient(resolver, opt); err == nil {
			t.Error("accepted invalid client option")
		}
	}
	client, err := NewFCBalloonClient(resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, id := range []string{"", "../escape", "a/b"} {
		_, put := client.ConfigureBalloon(ctx, id, FCBalloonConfig{})
		_, config := client.GetBalloonConfig(ctx, id)
		_, stats := client.GetBalloonStats(ctx, id)
		if put == nil || config == nil || stats == nil || client.SetBalloonTarget(ctx, id, 0) == nil || client.SetBalloonStatsInterval(ctx, id, 0) == nil {
			t.Errorf("accepted ID %q", id)
		}
	}
	for _, cfg := range []FCBalloonConfig{{AmountMiB: -1}, {StatsPollingIntervalS: -1}} {
		if _, err := client.ConfigureBalloon(ctx, "vm", cfg); err == nil {
			t.Errorf("accepted negative config: %+v", cfg)
		}
	}
	if client.SetBalloonTarget(ctx, "vm", -1) == nil || client.SetBalloonStatsInterval(ctx, "vm", -1) == nil || resolutions.Load() != 0 {
		t.Fatal("invalid request reached socket resolution")
	}
	root := t.TempDir()
	for _, path := range []string{"api.sock", root + "//api.sock", root + "/vm/../api.sock"} {
		client, err := NewFCBalloonClient(func(string) (string, error) { return path, nil })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.GetBalloonStats(ctx, "vm"); err == nil || !strings.Contains(err.Error(), "absolute path") {
			t.Errorf("unsafe resolved path %q was not rejected before dialing: %v", path, err)
		}
	}
	missing, err := NewFCBalloonClient(func(string) (string, error) {
		resolutions.Add(1)
		return filepath.Join(root, "missing.sock"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = missing.ConfigureBalloon(ctx, "vm", FCBalloonConfig{FreePageReporting: true})
	if err == nil || IsFCBalloonStatus(err, 400) || missing.FallbackWithoutFreePageReportingCount() != 0 || resolutions.Load() != 1 {
		t.Fatalf("socket failure retried or misclassified: %v, resolutions %d", err, resolutions.Load())
	}
}

func TestFCBalloonInvalidResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"malformed", `{`}, {"null", `null`}, {"array", `[{}]`}, {"missing actual", `{"target_mib":5}`},
		{"null actual", `{"actual_mib":null}`}, {"negative actual", `{"actual_mib":-1}`},
		{"negative target", `{"actual_mib":0,"target_mib":-1}`}, {"trailing object", `{"actual_mib":0}{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testFCBalloonClient(t, fcBalloonSequence(t, fcBalloonExchange{"GET", "/balloon/statistics", "", 200, tc.body}))
			if _, err := client.GetBalloonStats(t.Context(), "vm"); err == nil {
				t.Fatalf("accepted malformed statistics %s", tc.body)
			}
		})
	}
	for _, body := range []string{`{`, `null`, `{"amount_mib":-1}`, `{"amount_mib":0,"stats_polling_interval_s":-1}`} {
		client := testFCBalloonClient(t, fcBalloonSequence(t, fcBalloonExchange{"GET", "/balloon", "", 200, body}))
		if _, err := client.GetBalloonConfig(t.Context(), "vm"); err == nil {
			t.Errorf("accepted malformed config %s", body)
		}
	}
	valid := `{"actual_mib":12}`
	limit := valid + strings.Repeat(" ", 65536-len(valid))
	client := testFCBalloonClient(t, fcBalloonSequence(t,
		fcBalloonExchange{"GET", "/balloon/statistics", "", 200, limit},
		fcBalloonExchange{"GET", "/balloon/statistics", "", 200, limit + " "},
		fcBalloonExchange{"PATCH", "/balloon", `{"amount_mib":0}`, 200, limit + " "},
		fcBalloonExchange{"GET", "/balloon", "", 204, ""},
	))
	if stats, err := client.GetBalloonStats(t.Context(), "vm"); err != nil || stats.ActualMiB != 12 {
		t.Fatalf("rejected 64 KiB response: %+v, %v", stats, err)
	}
	if _, err := client.GetBalloonStats(t.Context(), "vm"); err == nil {
		t.Error("accepted oversized statistics")
	}
	if err := client.SetBalloonTarget(t.Context(), "vm", 0); err == nil {
		t.Error("accepted oversized PATCH response")
	}
	if _, err := client.GetBalloonConfig(t.Context(), "vm"); !IsFCBalloonStatus(err, 204) {
		t.Errorf("GET accepted 204: %v", err)
	}
}

func TestFCBalloonCancellationAndTimeout(t *testing.T) {
	t.Run("cancel in flight", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := testFCBalloonClient(t, func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			cancel()
			<-r.Context().Done()
		})
		_, err := client.ConfigureBalloon(ctx, "vm", FCBalloonConfig{FreePageReporting: true})
		if !errors.Is(err, context.Canceled) || client.FallbackWithoutFreePageReportingCount() != 0 {
			t.Fatalf("cancellation lost or retried: %v", err)
		}
		if err := client.SetBalloonTarget(ctx, "vm", 12); !errors.Is(err, context.Canceled) {
			t.Errorf("pre-cancelled request: %v", err)
		}
	})
	for _, tc := range []struct {
		name            string
		client, request time.Duration
	}{
		{"client timeout", 50 * time.Millisecond, 5 * time.Second},
		{"caller deadline", 5 * time.Second, 50 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testFCBalloonClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}, WithFCBalloonTimeout(tc.client))
			ctx, cancel := context.WithTimeout(t.Context(), tc.request)
			defer cancel()
			if _, err := client.GetBalloonStats(ctx, "vm"); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("deadline while reading body: %v", err)
			}
			if tc.client < tc.request && ctx.Err() != nil {
				t.Error("caller deadline elapsed before the shorter client timeout fired")
			}
		})
	}
}

func TestFCBalloonConcurrentFallbacks(t *testing.T) {
	var attempts, accepted atomic.Int32
	client := testFCBalloonClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["deflate_on_oom"] != true {
			t.Errorf("unsafe config: %v, %v", body, err)
		}
		if _, requested := body["free_page_reporting"]; requested {
			attempts.Add(1)
			w.WriteHeader(400)
			return
		}
		accepted.Add(1)
		w.WriteHeader(204)
	})
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			result, err := client.ConfigureBalloon(t.Context(), "vm", FCBalloonConfig{FreePageReporting: true})
			if err != nil || !result.FallbackWithoutFreePageReporting {
				t.Errorf("concurrent fallback = %+v, %v", result, err)
			}
		})
	}
	wg.Wait()
	if attempts.Load() != 12 || accepted.Load() != 12 || client.FallbackWithoutFreePageReportingCount() != 12 {
		t.Fatalf("attempts=%d accepted=%d fallbacks=%d", attempts.Load(), accepted.Load(), client.FallbackWithoutFreePageReportingCount())
	}
}

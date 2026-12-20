package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// FCBalloonSocketResolver locates one sandbox's Firecracker API socket on the host.
type FCBalloonSocketResolver func(sandboxID string) (string, error)

func JailedFCSocketResolver(stateDir string) (FCBalloonSocketResolver, error) {
	return fcBalloonResolver(stateDir, true)
}

func DirectFCSocketResolver(rootDir string) (FCBalloonSocketResolver, error) {
	return fcBalloonResolver(rootDir, false)
}

func fcBalloonResolver(root string, jailed bool) (FCBalloonSocketResolver, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, errors.New("Firecracker socket root must be a clean absolute non-root path")
	}
	return func(sandboxID string) (string, error) {
		if !identifier.MatchString(sandboxID) {
			return "", errors.New("invalid sandbox ID")
		}
		if jailed {
			return filepath.Join(root, "vms", sandboxID, "root", "run", "api.sock"), nil
		}
		return filepath.Join(root, sandboxID, "api.sock"), nil
	}, nil
}

type FCBalloonAPIError struct {
	Method       string
	Path         string
	StatusCode   int
	FaultMessage string
}

func (e *FCBalloonAPIError) Error() string {
	return fmt.Sprintf("Firecracker %s %s: HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.FaultMessage)
}

func IsFCBalloonStatus(err error, code int) bool {
	var apiErr *FCBalloonAPIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}

type FCBalloonConfig struct {
	AmountMiB             int64 `json:"amount_mib"`
	DeflateOnOOM          bool  `json:"deflate_on_oom"`
	StatsPollingIntervalS int   `json:"stats_polling_interval_s,omitempty"`
	FreePageReporting     bool  `json:"free_page_reporting,omitempty"`
}

// A zero interval explicitly disables polling. Older Firecracker versions
// reject even a false free_page_reporting field, so omit it unless requested.
type fcBalloonPutWire struct {
	AmountMiB             int64 `json:"amount_mib"`
	DeflateOnOOM          bool  `json:"deflate_on_oom"`
	StatsPollingIntervalS int   `json:"stats_polling_interval_s"`
	FreePageReporting     *bool `json:"free_page_reporting,omitempty"`
}

type FCBalloonConfigureResult struct {
	EffectiveConfig                  FCBalloonConfig
	FreePageReportingActive          bool
	FallbackWithoutFreePageReporting bool
}

// FCBalloonStats reports balloon sizes in pages and MiB, and guest memory in bytes.
type FCBalloonStats struct {
	TargetPages     int64 `json:"target_pages"`
	ActualPages     int64 `json:"actual_pages"`
	TargetMiB       int64 `json:"target_mib"`
	ActualMiB       int64 `json:"actual_mib"`
	FreeMemory      int64 `json:"free_memory"`
	AvailableMemory int64 `json:"available_memory"`
	TotalMemory     int64 `json:"total_memory"`
	DiskCaches      int64 `json:"disk_caches"`
	SwapIn          int64 `json:"swap_in"`
	SwapOut         int64 `json:"swap_out"`
	MajorFaults     int64 `json:"major_faults"`
	MinorFaults     int64 `json:"minor_faults"`
	OOMKill         int64 `json:"oom_kill"`
	AllocStall      int64 `json:"alloc_stall"`
	AsyncScan       int64 `json:"async_scan"`
	DirectScan      int64 `json:"direct_scan"`
	AsyncReclaim    int64 `json:"async_reclaim"`
	DirectReclaim   int64 `json:"direct_reclaim"`
}

func (s FCBalloonStats) HasGuestMemoryStats() bool { return s.TotalMemory > 0 }

func (s FCBalloonStats) EffectiveAvailableBytes() int64 {
	if s.AvailableMemory > 0 {
		return s.AvailableMemory
	}
	if !s.HasGuestMemoryStats() {
		return 0
	}
	// Cap before adding: even inconsistent guest counters must not wrap.
	free := min(s.TotalMemory, max(0, s.FreeMemory))
	return free + min(s.TotalMemory-free, max(0, s.DiskCaches))
}

type FCBalloonClient struct {
	resolve   FCBalloonSocketResolver
	timeout   time.Duration
	fallbacks atomic.Uint64
}

type fcBalloonDriver interface {
	GetBalloonConfig(context.Context, string) (FCBalloonConfig, error)
	SetBalloonTarget(context.Context, string, int64) error
	SetBalloonStatsInterval(context.Context, string, int) error
	GetBalloonStats(context.Context, string) (FCBalloonStats, error)
}

func isFCBalloonMissing(err error) bool {
	var apiErr *FCBalloonAPIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest &&
		apiErr.FaultMessage == "Balloon update error: Failed perform action on device: Device not found"
}

func (f *Firecracker) SetBalloonClient(c *FCBalloonClient) { f.balloon = c }
func (f *Firecracker) BalloonClient() *FCBalloonClient     { return f.balloon }

func (f *Firecracker) balloonDriver() (fcBalloonDriver, error) {
	if driver, ok := f.driver.(fcBalloonDriver); ok {
		return driver, nil
	}
	if f.balloon == nil {
		return nil, errors.New("Firecracker balloon client unavailable")
	}
	return f.balloon, nil
}

// ConfigureBalloon applies the mutable settings of an already restored balloon.
// Device features (including whether polling is enabled) come from the build.
func (f *Firecracker) ConfigureBalloon(ctx context.Context, sandboxID string, cfg FCBalloonConfig) (FCBalloonConfigureResult, error) {
	if cfg.AmountMiB < 0 || cfg.StatsPollingIntervalS < 0 {
		return FCBalloonConfigureResult{}, errors.New("negative balloon amount or polling interval")
	}
	driver, err := f.balloonDriver()
	if err != nil {
		return FCBalloonConfigureResult{}, err
	}
	effective, err := driver.GetBalloonConfig(ctx, sandboxID)
	if err != nil {
		return FCBalloonConfigureResult{}, err
	}
	if effective.StatsPollingIntervalS > 0 && cfg.StatsPollingIntervalS > 0 && effective.StatsPollingIntervalS != cfg.StatsPollingIntervalS {
		if err := driver.SetBalloonStatsInterval(ctx, sandboxID, cfg.StatsPollingIntervalS); err != nil {
			return FCBalloonConfigureResult{}, err
		}
		effective.StatsPollingIntervalS = cfg.StatsPollingIntervalS
	}
	if effective.AmountMiB != cfg.AmountMiB {
		if err := driver.SetBalloonTarget(ctx, sandboxID, cfg.AmountMiB); err != nil {
			return FCBalloonConfigureResult{}, err
		}
		effective.AmountMiB = cfg.AmountMiB
	}
	return FCBalloonConfigureResult{EffectiveConfig: effective, FreePageReportingActive: effective.FreePageReporting}, nil
}

func (f *Firecracker) SetBalloonTarget(ctx context.Context, sandboxID string, amountMiB int64) error {
	driver, err := f.balloonDriver()
	if err != nil {
		return err
	}
	return driver.SetBalloonTarget(ctx, sandboxID, amountMiB)
}

func (f *Firecracker) GetBalloonStats(ctx context.Context, sandboxID string) (FCBalloonStats, error) {
	driver, err := f.balloonDriver()
	if err != nil {
		return FCBalloonStats{}, err
	}
	return driver.GetBalloonStats(ctx, sandboxID)
}

type FCBalloonClientOption func(*FCBalloonClient) error

func WithFCBalloonTimeout(d time.Duration) FCBalloonClientOption {
	return func(c *FCBalloonClient) error {
		if d <= 0 {
			return errors.New("Firecracker balloon timeout must be positive")
		}
		c.timeout = d
		return nil
	}
}

func NewFCBalloonClient(resolver FCBalloonSocketResolver, opts ...FCBalloonClientOption) (*FCBalloonClient, error) {
	if resolver == nil {
		return nil, errors.New("Firecracker balloon client requires a socket resolver")
	}
	c := &FCBalloonClient{resolve: resolver, timeout: 10 * time.Second}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("nil Firecracker balloon client option")
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *FCBalloonClient) FallbackWithoutFreePageReportingCount() uint64 {
	return c.fallbacks.Load()
}

func (c *FCBalloonClient) ConfigureBalloon(ctx context.Context, sandboxID string, cfg FCBalloonConfig) (FCBalloonConfigureResult, error) {
	if cfg.AmountMiB < 0 || cfg.StatsPollingIntervalS < 0 {
		return FCBalloonConfigureResult{}, errors.New("negative balloon amount or polling interval")
	}
	cfg.DeflateOnOOM = true
	wire := fcBalloonPutWire{
		AmountMiB:             cfg.AmountMiB,
		DeflateOnOOM:          true,
		StatsPollingIntervalS: cfg.StatsPollingIntervalS,
	}
	if cfg.FreePageReporting {
		wire.FreePageReporting = &cfg.FreePageReporting
	}
	_, err := c.call(ctx, sandboxID, http.MethodPut, "/balloon", wire)
	fallback := cfg.FreePageReporting && IsFCBalloonStatus(err, http.StatusBadRequest) && ctx.Err() == nil
	if fallback {
		c.fallbacks.Add(1)
		wire.FreePageReporting = nil
		cfg.FreePageReporting = false
		_, err = c.call(ctx, sandboxID, http.MethodPut, "/balloon", wire)
	}
	if err != nil {
		return FCBalloonConfigureResult{}, err
	}
	return FCBalloonConfigureResult{
		EffectiveConfig:                  cfg,
		FreePageReportingActive:          cfg.FreePageReporting,
		FallbackWithoutFreePageReporting: fallback,
	}, nil
}

func (c *FCBalloonClient) GetBalloonConfig(ctx context.Context, sandboxID string) (FCBalloonConfig, error) {
	body, err := c.call(ctx, sandboxID, http.MethodGet, "/balloon", nil)
	if err != nil {
		return FCBalloonConfig{}, err
	}
	var cfg *FCBalloonConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return FCBalloonConfig{}, fmt.Errorf("invalid Firecracker balloon config: %w", err)
	}
	if cfg == nil || cfg.AmountMiB < 0 || cfg.StatsPollingIntervalS < 0 {
		return FCBalloonConfig{}, errors.New("invalid Firecracker balloon config")
	}
	return *cfg, nil
}

func (c *FCBalloonClient) SetBalloonTarget(ctx context.Context, sandboxID string, amountMiB int64) error {
	if amountMiB < 0 {
		return errors.New("negative balloon target")
	}
	_, err := c.call(ctx, sandboxID, http.MethodPatch, "/balloon", struct {
		AmountMiB int64 `json:"amount_mib"`
	}{amountMiB})
	return err
}

func (c *FCBalloonClient) SetBalloonStatsInterval(ctx context.Context, sandboxID string, intervalS int) error {
	if intervalS < 0 {
		return errors.New("negative balloon polling interval")
	}
	_, err := c.call(ctx, sandboxID, http.MethodPatch, "/balloon/statistics", struct {
		IntervalS int `json:"stats_polling_interval_s"`
	}{intervalS})
	return err
}

func (c *FCBalloonClient) GetBalloonStats(ctx context.Context, sandboxID string) (FCBalloonStats, error) {
	body, err := c.call(ctx, sandboxID, http.MethodGet, "/balloon/statistics", nil)
	if err != nil {
		return FCBalloonStats{}, err
	}
	// Shadow the embedded value to distinguish a legitimate zero from a
	// missing or null actual_mib. Newer guest counters are forward-compatible.
	var wire struct {
		FCBalloonStats
		ActualMiB *int64 `json:"actual_mib"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return FCBalloonStats{}, fmt.Errorf("invalid Firecracker balloon statistics: %w", err)
	}
	s := wire.FCBalloonStats
	if wire.ActualMiB == nil || *wire.ActualMiB < 0 || s.TargetMiB < 0 {
		return FCBalloonStats{}, errors.New("invalid Firecracker balloon size in statistics")
	}
	s.ActualMiB = *wire.ActualMiB
	// Some virtio guests report unsupported optional counters as -1.
	s.FreeMemory = max(0, s.FreeMemory)
	s.AvailableMemory = max(0, s.AvailableMemory)
	s.TotalMemory = max(0, s.TotalMemory)
	s.DiskCaches = max(0, s.DiskCaches)
	s.SwapIn = max(0, s.SwapIn)
	s.SwapOut = max(0, s.SwapOut)
	s.MajorFaults = max(0, s.MajorFaults)
	s.MinorFaults = max(0, s.MinorFaults)
	s.OOMKill = max(0, s.OOMKill)
	s.AllocStall = max(0, s.AllocStall)
	s.AsyncScan = max(0, s.AsyncScan)
	s.DirectScan = max(0, s.DirectScan)
	s.AsyncReclaim = max(0, s.AsyncReclaim)
	s.DirectReclaim = max(0, s.DirectReclaim)
	return s, nil
}

func (c *FCBalloonClient) call(ctx context.Context, sandboxID, method, path string, body any) ([]byte, error) {
	if !identifier.MatchString(sandboxID) {
		return nil, errors.New("invalid sandbox ID")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	socket, err := c.resolve(sandboxID)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("Firecracker socket must be a clean absolute path")
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://firecracker"+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	transport := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// Keep sun_path short, and own the descriptor inside the dial:
			// a cancelled RoundTrip can return before its dial goroutine.
			dirfd, err := unix.Open(filepath.Dir(socket), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, err
			}
			defer unix.Close(dirfd)
			addr := fmt.Sprintf("/proc/self/fd/%d/%s", dirfd, filepath.Base(socket))
			return (&net.Dialer{}).DialContext(ctx, "unix", addr)
		},
	}
	defer transport.CloseIdleConnections()
	// A Firecracker operation is one request, never an HTTP redirect chain.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if len(data) > 65536 {
		return nil, errors.New("Firecracker balloon response exceeds 65536 bytes")
	}
	if resp.StatusCode == http.StatusOK || (method != http.MethodGet && resp.StatusCode == http.StatusNoContent) {
		return data, nil
	}
	var fault struct {
		Message *string `json:"fault_message"`
	}
	apiErr := &FCBalloonAPIError{Method: method, Path: path, StatusCode: resp.StatusCode}
	if json.Unmarshal(data, &fault) == nil && fault.Message != nil {
		apiErr.FaultMessage = *fault.Message
	} else {
		apiErr.FaultMessage = strings.TrimSpace(string(data))
	}
	return nil, apiErr
}

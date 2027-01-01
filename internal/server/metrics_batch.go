package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sync/errgroup"
)

const (
	MaxBatchMetricsSandboxIDs             = 100
	DefaultBatchMetricsTimeout            = 5 * time.Second
	DefaultBatchMetricsPerNodeConcurrency = 4
	DefaultBatchMetricsMaxNodeWorkers     = 8
)

var errBatchMetricsLimit = fmt.Errorf("sandbox_ids must contain at most %d IDs", MaxBatchMetricsSandboxIDs)

func validateBatchMetricsID(id string) error {
	if id == "" {
		return errors.New("sandbox_ids contains an empty ID")
	}
	if !identifier.MatchString(id) {
		return errors.New("sandbox_ids contains an invalid ID")
	}
	return nil
}

// ParseBatchMetricsSandboxIDs accepts repeated and comma-separated values.
// Count raw tokens before deduplication and avoid splitting an unbounded list.
func ParseBatchMetricsSandboxIDs(query url.Values) ([]string, error) {
	values := query["sandbox_ids"]
	if len(values) == 0 {
		return nil, errors.New("sandbox_ids is required")
	}
	var ids []string
	seen := make(map[string]bool)
	count := 0
	for _, value := range values {
		for id := range strings.SplitSeq(value, ",") {
			count++
			if count > MaxBatchMetricsSandboxIDs {
				return nil, errBatchMetricsLimit
			}
			if err := validateBatchMetricsID(id); err != nil {
				return nil, err
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	return ids, nil
}

// SandboxMetric is the E2B representation of one envd sample.
type SandboxMetric struct {
	Timestamp     string  `json:"timestamp"`
	TimestampUnix int64   `json:"timestampUnix"`
	CPUCount      int     `json:"cpuCount"`
	CPUUsedPct    float64 `json:"cpuUsedPct"`
	MemTotal      uint64  `json:"memTotal"`
	MemUsed       uint64  `json:"memUsed"`
	MemCache      uint64  `json:"memCache"`
	DiskTotal     uint64  `json:"diskTotal"`
	DiskUsed      uint64  `json:"diskUsed"`
}

type BatchSandboxMetricsConfig struct {
	Timeout            time.Duration
	PerSandboxTimeout  time.Duration
	PerNodeConcurrency int
	MaxNodeConcurrency int
}

// BatchSandboxMetricsResult distinguishes inactive sandboxes (empty arrays)
// from unreachable ones (only present in Errors). Only Metrics goes on the wire.
type BatchSandboxMetricsResult struct {
	Metrics map[string][]SandboxMetric
	Errors  map[string]error
}

type BatchSandboxMetricsAggregator struct {
	router *executionRouter
	cfg    BatchSandboxMetricsConfig
}

func NewBatchSandboxMetricsAggregator(router *executionRouter, cfg BatchSandboxMetricsConfig) *BatchSandboxMetricsAggregator {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultBatchMetricsTimeout
	}
	if cfg.PerSandboxTimeout <= 0 {
		cfg.PerSandboxTimeout = 2 * time.Second
	}
	cfg.PerSandboxTimeout = min(cfg.PerSandboxTimeout, cfg.Timeout)
	if cfg.PerNodeConcurrency <= 0 {
		cfg.PerNodeConcurrency = DefaultBatchMetricsPerNodeConcurrency
	}
	if cfg.MaxNodeConcurrency <= 0 {
		cfg.MaxNodeConcurrency = DefaultBatchMetricsMaxNodeWorkers
	}
	return &BatchSandboxMetricsAggregator{router: router, cfg: cfg}
}

// Collect uses a single deadline for the batch, including time queued behind
// other owners. Individual failures are results, not group cancellation signals.
func (a *BatchSandboxMetricsAggregator) Collect(ctx context.Context, sandboxIDs []string) BatchSandboxMetricsResult {
	result := BatchSandboxMetricsResult{Metrics: make(map[string][]SandboxMetric), Errors: make(map[string]error)}
	if len(sandboxIDs) > MaxBatchMetricsSandboxIDs {
		for _, id := range sandboxIDs {
			result.Errors[id] = errBatchMetricsLimit
		}
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	type ownerBatch struct {
		node *executionNode
		ids  []string
	}
	owners := make(map[string]*ownerBatch)
	seen := make(map[string]bool, len(sandboxIDs))
	for _, id := range sandboxIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		if err := validateBatchMetricsID(id); err != nil {
			result.Errors[id] = err
			continue
		}
		node, err := a.router.resolve(id)
		if err != nil {
			result.Errors[id] = err
			continue
		}
		batch := owners[node.config.ID]
		if batch == nil {
			batch = &ownerBatch{node: node}
			owners[node.config.ID] = batch
		}
		batch.ids = append(batch.ids, id)
	}

	if len(owners) == 0 {
		return result
	}
	var mu sync.Mutex
	var nodes errgroup.Group
	nodes.SetLimit(min(a.cfg.MaxNodeConcurrency, len(owners)))
	for _, name := range slices.Sorted(maps.Keys(owners)) {
		batch := owners[name]
		slices.Sort(batch.ids)
		nodes.Go(func() error {
			var sandboxes errgroup.Group
			sandboxes.SetLimit(min(a.cfg.PerNodeConcurrency, len(batch.ids)))
			for _, id := range batch.ids {
				sandboxes.Go(func() error {
					metrics, err := a.collectSandbox(ctx, batch.node, id)
					mu.Lock()
					if err != nil {
						result.Errors[id] = err
					} else if metrics != nil {
						result.Metrics[id] = metrics
					}
					mu.Unlock()
					return nil
				})
			}
			return sandboxes.Wait()
		})
	}
	_ = nodes.Wait()
	return result
}

func (a *BatchSandboxMetricsAggregator) collectSandbox(ctx context.Context, node *executionNode, id string) ([]SandboxMetric, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.PerSandboxTimeout)
	defer cancel()
	instance, err := node.service.Instance(ctx, id)
	if sandboxFailureCode(instance, err) != "" {
		return nil, nil // Terminal sandboxes have no live metrics.
	}
	if err != nil {
		return nil, err
	}
	if instance.State != "running" {
		return []SandboxMetric{}, nil
	}
	target, transport, err := node.service.DataTarget(ctx, instance.ID, instance.AccessToken, core.EnvdPort)
	if err != nil {
		return nil, err
	}
	target.Path = strings.TrimRight(target.Path, "/") + "/metrics"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("E2b-Sandbox-Id", instance.ID)
	req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
	req.Header.Set("X-Access-Token", instance.AccessToken)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sandbox metrics unavailable: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	var raw struct {
		TS         int64   `json:"ts"`
		CPUCount   int     `json:"cpu_count"`
		CPUUsedPct float64 `json:"cpu_used_pct"`
		MemTotal   uint64  `json:"mem_total"`
		MemUsed    uint64  `json:"mem_used"`
		MemCache   uint64  `json:"mem_cache"`
		DiskTotal  uint64  `json:"disk_total"`
		DiskUsed   uint64  `json:"disk_used"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("invalid sandbox metrics: %w", err)
	}
	if raw.TS == 0 {
		raw.TS = time.Now().UTC().Unix()
	}
	return []SandboxMetric{{
		Timestamp:     time.Unix(raw.TS, 0).UTC().Format(time.RFC3339),
		TimestampUnix: raw.TS,
		CPUCount:      raw.CPUCount,
		CPUUsedPct:    raw.CPUUsedPct,
		MemTotal:      raw.MemTotal,
		MemUsed:       raw.MemUsed,
		MemCache:      raw.MemCache,
		DiskTotal:     raw.DiskTotal,
		DiskUsed:      raw.DiskUsed,
	}}, nil
}

// e2bBatchMetrics implements E2B v2.55.0 GET /sandboxes/metrics.
func (s *sandboxGateway) e2bBatchMetrics(w http.ResponseWriter, r *http.Request) {
	ids, err := ParseBatchMetricsSandboxIDs(r.URL.Query())
	if err != nil {
		reject(w, http.StatusBadRequest, err.Error())
		return
	}
	result := NewBatchSandboxMetricsAggregator(s.router, BatchSandboxMetricsConfig{}).Collect(r.Context(), ids)
	writeJSON(w, http.StatusOK, result.Metrics)
}

//go:build !linux

package observability

import (
	"context"
	"errors"
)

type sandboxMetricsJSONL struct{}

func openSandboxMetricsJSONL(string, int64, int) (*sandboxMetricsJSONL, error) {
	return nil, errors.New("sandbox metrics JSONL requires Linux")
}

func (*sandboxMetricsJSONL) write(context.Context, []SandboxMetricsSample) error {
	return errors.New("sandbox metrics JSONL requires Linux")
}

func (*sandboxMetricsJSONL) close() error { return nil }

func (*sandboxMetricsJSONL) prepareReload(int64, int) (func(), func(), error) {
	return nil, nil, errors.New("sandbox metrics JSONL requires Linux")
}

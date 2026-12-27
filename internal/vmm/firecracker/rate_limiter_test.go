package firecracker

import (
	"encoding/json"
	"testing"
)

func assertLimiterPayload(t *testing.T, got map[string]any, want string) {
	t.Helper()
	payload, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != want {
		t.Errorf("payload = %s; want %s", payload, want)
	}
}

func TestTokenBucketPayloadPacing(t *testing.T) {
	for _, tt := range []struct {
		name string
		b    TokenBucketLimit
		want string
	}{
		{
			name: "below fast-refill threshold",
			b:    TokenBucketLimit{BytesPerSec: (10 << 20) - 1, OpsPerSec: 99},
			want: `{"bandwidth":{"refill_time":1000,"size":10485759},"ops":{"refill_time":1000,"size":99}}`,
		},
		{
			name: "at fast-refill threshold",
			b:    TokenBucketLimit{BytesPerSec: 10 << 20, OpsPerSec: 100},
			want: `{"bandwidth":{"refill_time":100,"size":1048576},"ops":{"refill_time":100,"size":10}}`,
		},
		{
			name: "round down and preserve one-time bursts",
			b:    TokenBucketLimit{BytesPerSec: (10 << 20) + 9, BurstBytes: 1 << 30, OpsPerSec: 109, OpsBurst: 200},
			want: `{"bandwidth":{"one_time_burst":1073741824,"refill_time":100,"size":1048576},"ops":{"one_time_burst":200,"refill_time":100,"size":10}}`,
		},
		{
			name: "maximum rates",
			b:    TokenBucketLimit{BytesPerSec: 100 << 30, OpsPerSec: 10_000_000},
			want: `{"bandwidth":{"refill_time":100,"size":10737418240},"ops":{"refill_time":100,"size":1000000}}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertLimiterPayload(t, tt.b.PUTPayload(), tt.want)
			assertLimiterPayload(t, tt.b.PATCHPayload(), tt.want)
		})
	}
}

const (
	bandwidthLimitJSON = `"bandwidth":{"one_time_burst":512,"refill_time":1000,"size":1048576}`
	opsLimitJSON       = `"ops":{"one_time_burst":2,"refill_time":100,"size":10}`
	bandwidthResetJSON = `"bandwidth":{"refill_time":0,"size":0}`
	opsResetJSON       = `"ops":{"refill_time":0,"size":0}`
)

func TestTokenBucketPATCHResetsOmittedSubBuckets(t *testing.T) {
	bandwidth := TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 512}
	assertLimiterPayload(t, bandwidth.PUTPayload(), `{`+bandwidthLimitJSON+`}`)
	assertLimiterPayload(t, bandwidth.PATCHPayload(), `{`+bandwidthLimitJSON+`,`+opsResetJSON+`}`)
	ops := TokenBucketLimit{OpsPerSec: 100, OpsBurst: 2}
	assertLimiterPayload(t, ops.PUTPayload(), `{`+opsLimitJSON+`}`)
	assertLimiterPayload(t, ops.PATCHPayload(), `{`+bandwidthResetJSON+`,`+opsLimitJSON+`}`)
}

func TestNetworkRateLimitPayloadReplacement(t *testing.T) {
	bandwidth := TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 512}
	ops := TokenBucketLimit{OpsPerSec: 100, OpsBurst: 2}
	const (
		interfaceID    = `"iface_id":"eth0"`
		rx             = `,"rx_rate_limiter":{`
		tx             = `,"tx_rate_limiter":{`
		disabled       = bandwidthResetJSON + `,` + opsResetJSON + `}`
		bandwidthPatch = bandwidthLimitJSON + `,` + opsResetJSON + `}`
		opsPatch       = bandwidthResetJSON + `,` + opsLimitJSON + `}`
	)
	for _, tt := range []struct {
		name  string
		limit NetworkRateLimitConfig
		put   string
		patch string
	}{
		{
			name:  "ingress only",
			limit: NetworkRateLimitConfig{RX: &bandwidth},
			put:   `{` + interfaceID + rx + bandwidthLimitJSON + `}}`,
			patch: `{` + interfaceID + rx + bandwidthPatch + tx + disabled + `}`,
		},
		{
			name:  "egress only",
			limit: NetworkRateLimitConfig{TX: &ops},
			put:   `{` + interfaceID + tx + opsLimitJSON + `}}`,
			patch: `{` + interfaceID + rx + disabled + tx + opsPatch + `}`,
		},
		{
			name:  "both directions",
			limit: NetworkRateLimitConfig{RX: &bandwidth, TX: &ops},
			put:   `{` + interfaceID + rx + bandwidthLimitJSON + `}` + tx + opsLimitJSON + `}}`,
			patch: `{` + interfaceID + rx + bandwidthPatch + tx + opsPatch + `}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			put := map[string]any{"iface_id": "eth0"}
			tt.limit.ApplyPUT(put)
			assertLimiterPayload(t, put, tt.put)

			patch := map[string]any{"iface_id": "eth0"}
			tt.limit.ApplyPATCH(patch)
			assertLimiterPayload(t, patch, tt.patch)
		})
	}
}

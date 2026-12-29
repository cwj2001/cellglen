package qos

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
)

func TestStrictWorkloadOverride(t *testing.T) {
	for _, raw := range []string{
		`null`, `{"unknown":{}}`, `{"driveRateLimit":null}`, `{"NetworkRateLimit":{}}`,
		`{"networkRateLimit":{"tx":null}}`, `{"driveRateLimit":{},"driveRateLimit":{}}`,
		`{"networkRateLimit":{"rx":{"bytesPerSec":1048576,"bytesPerSec":2097152}}}`,
		`{"driveRateLimit":{"opsPerSec":10,"fastRefillOps":true}}`, `{"driveRateLimit":{"opsBurst":1}}`,
		`{"networkRateLimit":{"rx":{"opsPerSec":10,"burstBytes":1}}}`,
		`{"networkConnLimit":{"newConnsBurst":1}}`, `{"networkConnLimit":{"newConnsPerSecond":10001}}`,
		`{"networkConnLimit":{"maxConcurrentConns":16,"maxConcurrentConns":17}}`,
		`{"networkConnLimit":{"newConnsPerSecond":1,"newConnsBurst":null}}`,
	} {
		var q WorkloadQoS
		if err := json.Unmarshal([]byte(raw), &q); err == nil {
			t.Errorf("invalid QoS accepted: %s", raw)
		}
	}
	var zero WorkloadQoS
	if err := json.Unmarshal([]byte(`{"driveRateLimit":{"opsPerSec":0},"networkRateLimit":{"tx":{"bytesPerSec":0}},"networkConnLimit":{"newConnsPerSecond":0}}`), &zero); err != nil {
		t.Fatal(err)
	}
	if zero.Validate() == nil || Clamp(WorkloadQoS{}, zero) != (WorkloadQoS{}) {
		t.Fatal("zero overrides must inherit, not define a template or install an empty limiter")
	}
}

func TestTighteningAndRestoreIntersection(t *testing.T) {
	parent := WorkloadQoS{
		DriveRateLimit:   &TokenBucketLimit{BytesPerSec: 8 << 20, BurstBytes: 128, OpsPerSec: 50},
		NetworkRateLimit: &NetworkRateLimitConfig{RX: &TokenBucketLimit{OpsPerSec: 80, OpsBurst: 2}},
		NetworkConnLimit: &egress.ConnLimit{MaxConcurrentConns: 64, NewConnsPerSecond: 20, NewConnsBurst: 3},
	}
	for _, tc := range []struct {
		name, raw string
		exceeds   bool
		want      TokenBucketLimit
	}{
		{"all inherited", `{}`, false, *parent.DriveRateLimit},
		{"inherit bytes, widen ops", `{"opsPerSec":51}`, true, *parent.DriveRateLimit},
		{"no burst allowed", `{"opsPerSec":20,"opsBurst":1}`, true, TokenBucketLimit{BytesPerSec: 8 << 20, BurstBytes: 128, OpsPerSec: 20}},
		{"omit enabled burst", `{"bytesPerSec":4194304}`, false, TokenBucketLimit{BytesPerSec: 4 << 20, OpsPerSec: 50}},
		{"tighten burst", `{"bytesPerSec":4194304,"burstBytes":80}`, false, TokenBucketLimit{BytesPerSec: 4 << 20, BurstBytes: 80, OpsPerSec: 50}},
		{"widen burst", `{"bytesPerSec":4194304,"burstBytes":129}`, true, TokenBucketLimit{BytesPerSec: 4 << 20, BurstBytes: 128, OpsPerSec: 50}},
		{"widen bytes", `{"bytesPerSec":8388609,"burstBytes":128}`, true, *parent.DriveRateLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r WorkloadQoS
			if err := json.Unmarshal([]byte(`{"driveRateLimit":`+tc.raw+`}`), &r); err != nil {
				t.Fatal(err)
			}
			if r.Exceeds(parent) != tc.exceeds {
				t.Fatalf("admission of %s: want exceeds=%t", tc.raw, tc.exceeds)
			}
			want := parent.Clone()
			want.DriveRateLimit = &tc.want
			if got := Clamp(parent, r); !reflect.DeepEqual(got, want) {
				t.Fatalf("restore: drive=%+v (want %+v) NIC=%+v conn=%+v", got.DriveRateLimit, tc.want, got.NetworkRateLimit, got.NetworkConnLimit)
			}
		})
	}
	for _, raw := range []string{
		`{"networkRateLimit":{"rx":{"opsPerSec":81}}}`, `{"networkRateLimit":{"rx":{"opsPerSec":80,"opsBurst":3}}}`,
		`{"networkConnLimit":{"maxConcurrentConns":65}}`, `{"networkConnLimit":{"newConnsPerSecond":21}}`,
		`{"networkConnLimit":{"newConnsPerSecond":5,"newConnsBurst":4}}`,
	} {
		var r WorkloadQoS
		if err := json.Unmarshal([]byte(raw), &r); err != nil || !r.Exceeds(parent) || r.Exceeds(WorkloadQoS{}) {
			t.Errorf("wrong admission for %s: %v", raw, err)
		}
	}
	r := WorkloadQoS{NetworkRateLimit: &NetworkRateLimitConfig{TX: &TokenBucketLimit{OpsPerSec: 100, OpsBurst: 9}}, NetworkConnLimit: &egress.ConnLimit{NewConnsPerSecond: 8}}
	if r.Exceeds(parent) {
		t.Fatal("uncapped TX or derived burst was refused")
	}
	got := Clamp(parent, r)
	if *got.NetworkRateLimit.TX != *r.NetworkRateLimit.TX || *got.NetworkRateLimit.RX != *parent.NetworkRateLimit.RX || got.NetworkConnLimit.NewConnsBurst != 3 || r.NetworkConnLimit.NewConnsBurst != 0 {
		t.Fatalf("lost inherited RX, TX burst or raw connection intent: %+v", got)
	}
}

func TestPacingSurvivesThreeTiers(t *testing.T) {
	fast := &TokenBucketLimit{BytesPerSec: 10 << 20, OpsPerSec: 100, BurstBytes: 16, OpsBurst: 10}
	slow := &TokenBucketLimit{BytesPerSec: 9 << 20, OpsPerSec: 90, BurstBytes: 8, OpsBurst: 5}
	caller := &TokenBucketLimit{BytesPerSec: (1 << 20) + 5, OpsPerSec: 19, BurstBytes: 2}
	for _, layers := range [][2]*TokenBucketLimit{{fast, slow}, {slow, fast}, {nil, fast}, {fast, nil}} {
		launch := ClampBucket(layers[1], caller)
		raw, err := json.Marshal(launch)
		if err != nil {
			t.Fatal(err)
		}
		var reloaded TokenBucketLimit
		if err := json.Unmarshal(raw, &reloaded); err != nil {
			t.Fatal(err)
		}
		got := ClampBucket(layers[0], &reloaded)
		for _, body := range []map[string]any{got.PUTPayload(), got.PATCHPayload()} {
			if body["bandwidth"] != (ResolvedBucket{Size: 104858, RefillTimeMs: 100, OneTimeBurst: 2}) || body["ops"] != (ResolvedBucket{Size: 1, RefillTimeMs: 100}) {
				t.Fatalf("host=%+v launch=%s: %+v", layers[0], raw, body)
			}
		}
	}
	if caller.FastRefillBytes || caller.FastRefillOps || slow.FastRefillOps || slow.FastRefillBytes {
		t.Fatal("resolution mutated a declaration")
	}
}

func TestClampBucketIgnoresFastRefillOnDisabledDimensions(t *testing.T) {
	for _, tc := range []struct {
		name           string
		flagged, other *TokenBucketLimit
		want           TokenBucketLimit
	}{
		{"disabled bandwidth", &TokenBucketLimit{OpsPerSec: 80, FastRefillBytes: true}, nil, TokenBucketLimit{OpsPerSec: 80}},
		{"disabled ops", &TokenBucketLimit{BytesPerSec: 8 << 20, FastRefillOps: true}, nil, TokenBucketLimit{BytesPerSec: 8 << 20}},
		{"disabled bandwidth cannot accelerate peer", &TokenBucketLimit{OpsPerSec: 80, FastRefillBytes: true},
			&TokenBucketLimit{BytesPerSec: 8 << 20}, TokenBucketLimit{OpsPerSec: 80, BytesPerSec: 8 << 20}},
		{"disabled ops cannot accelerate peer", &TokenBucketLimit{BytesPerSec: 8 << 20, FastRefillOps: true},
			&TokenBucketLimit{OpsPerSec: 80}, TokenBucketLimit{OpsPerSec: 80, BytesPerSec: 8 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, limits := range [][2]*TokenBucketLimit{{tc.flagged, tc.other}, {tc.other, tc.flagged}} {
				got := ClampBucket(limits[0], limits[1])
				if got == nil || *got != tc.want {
					t.Fatalf("clamped limiter = %+v, want %+v", got, tc.want)
				}
			}
		})
	}
}

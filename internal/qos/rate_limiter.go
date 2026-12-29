// Package qos resolves per-workload device and connection ceilings. It has no
// dependency on the host OS or the process that applies the limits.
package qos

import (
	"errors"

	"github.com/cwj2001/cellglen/internal/configjson"
)

const (
	fastBytes = 10 << 20
	fastOps   = 100
)

// TokenBucketLimit caps bytes, operations, or both on one device.
type TokenBucketLimit struct {
	BytesPerSec uint64 `json:"bytesPerSec,omitempty"`
	BurstBytes  uint64 `json:"burstBytes,omitempty"`
	OpsPerSec   uint64 `json:"opsPerSec,omitempty"`
	OpsBurst    uint64 `json:"opsBurst,omitempty"`

	// Launch/slot records only. A smaller rate must not enlarge the bucket
	// by reverting to a full second of tokens at the next policy boundary.
	FastRefillBytes bool `json:"fastRefillBytes,omitempty"`
	FastRefillOps   bool `json:"fastRefillOps,omitempty"`
}

type NetworkRateLimitConfig struct {
	RX *TokenBucketLimit `json:"rx,omitempty"` // Guest ingress (host -> guest).
	TX *TokenBucketLimit `json:"tx,omitempty"` // Guest egress (guest -> host).
}

func (b *TokenBucketLimit) UnmarshalJSON(data []byte) error {
	var v TokenBucketLimit
	var bytes, ops *bool
	if err := configjson.DecodeFields(data, map[string]any{
		"bytesPerSec": &v.BytesPerSec, "burstBytes": &v.BurstBytes,
		"opsPerSec": &v.OpsPerSec, "opsBurst": &v.OpsBurst,
		"fastRefillBytes": &bytes, "fastRefillOps": &ops,
	}); err != nil {
		return err
	}
	if bytes != nil && !*bytes || ops != nil && !*ops {
		return errors.New("refill constraints must be true when present")
	}
	v.FastRefillBytes, v.FastRefillOps = bytes != nil, ops != nil
	*b = v
	return nil
}

func (n *NetworkRateLimitConfig) UnmarshalJSON(data []byte) error {
	var v NetworkRateLimitConfig
	if err := configjson.DecodeFields(data, map[string]any{"rx": &v.RX, "tx": &v.TX}); err != nil {
		return err
	}
	*n = v
	return nil
}

func (b TokenBucketLimit) Validate() error {
	if b.FastRefillBytes || b.FastRefillOps {
		return errors.New("refill constraints are private to resolved limits")
	}
	return b.ValidateResolved()
}

func (b TokenBucketLimit) ValidateResolved() error {
	switch {
	case b.BytesPerSec != 0 && (b.BytesPerSec < 1<<20 || b.BytesPerSec > 100<<30):
		return errors.New("bytesPerSec must be zero or between 1 MiB/s and 100 GiB/s")
	case b.OpsPerSec != 0 && (b.OpsPerSec < 10 || b.OpsPerSec > 10_000_000):
		return errors.New("opsPerSec must be zero or between 10 and 10000000")
	case b.BurstBytes > 1<<30 || (b.BurstBytes != 0 && b.BytesPerSec == 0):
		return errors.New("burstBytes must not exceed 1 GiB and requires bytesPerSec")
	case b.OpsBurst > 1_000_000 || (b.OpsBurst != 0 && b.OpsPerSec == 0):
		return errors.New("opsBurst must not exceed 1000000 and requires opsPerSec")
	case b.FastRefillBytes && b.BytesPerSec == 0 || b.FastRefillOps && b.OpsPerSec == 0:
		return errors.New("refill constraint requires a rate")
	case b.BytesPerSec == 0 && b.OpsPerSec == 0:
		return errors.New("rate limiter requires bytesPerSec or opsPerSec")
	}
	return nil
}

func (n NetworkRateLimitConfig) Validate() error {
	return n.validate(TokenBucketLimit.Validate)
}

func (n NetworkRateLimitConfig) ValidateResolved() error {
	return n.validate(TokenBucketLimit.ValidateResolved)
}

func (n NetworkRateLimitConfig) validate(check func(TokenBucketLimit) error) error {
	if n.RX == nil && n.TX == nil {
		return errors.New("networkRateLimit requires rx or tx")
	}
	if n.RX != nil {
		if err := check(*n.RX); err != nil {
			return err
		}
	}
	if n.TX != nil {
		return check(*n.TX)
	}
	return nil
}

// An omitted rate inherits the whole dimension. For two enabled buckets,
// zero burst is a real bound: it forbids a one-time allowance.
func intersect(rate, burst, parentRate, parentBurst uint64) (uint64, uint64) {
	if rate == 0 {
		return parentRate, parentBurst
	}
	if parentRate == 0 {
		return rate, burst
	}
	return min(rate, parentRate), min(burst, parentBurst)
}

func ClampBucket(ceiling, requested *TokenBucketLimit) *TokenBucketLimit {
	p, r := value(ceiling), value(requested)
	if r == (TokenBucketLimit{}) && p == (TokenBucketLimit{}) {
		return nil
	}
	var b TokenBucketLimit
	b.BytesPerSec, b.BurstBytes = intersect(r.BytesPerSec, r.BurstBytes, p.BytesPerSec, p.BurstBytes)
	b.OpsPerSec, b.OpsBurst = intersect(r.OpsPerSec, r.OpsBurst, p.OpsPerSec, p.OpsBurst)
	b.FastRefillBytes = b.BytesPerSec != 0 && b.BytesPerSec < fastBytes && (p.fastBytes() || r.fastBytes())
	b.FastRefillOps = b.OpsPerSec != 0 && b.OpsPerSec < fastOps && (p.fastOps() || r.fastOps())
	return &b
}

// FastRefill reports which enabled dimensions require a short refill interval.
func (b *TokenBucketLimit) FastRefill() (bytes, ops bool) {
	if b == nil {
		return false, false
	}
	return b.fastBytes(), b.fastOps()
}

func (b TokenBucketLimit) fastBytes() bool {
	return b.BytesPerSec != 0 && (b.FastRefillBytes || b.BytesPerSec >= fastBytes)
}

func (b TokenBucketLimit) fastOps() bool {
	return b.OpsPerSec != 0 && (b.FastRefillOps || b.OpsPerSec >= fastOps)
}

func ClampNetwork(ceiling, requested *NetworkRateLimitConfig) *NetworkRateLimitConfig {
	p, r := value(ceiling), value(requested)
	rx, tx := ClampBucket(p.RX, r.RX), ClampBucket(p.TX, r.TX)
	if rx == nil && tx == nil {
		return nil
	}
	return &NetworkRateLimitConfig{RX: rx, TX: tx}
}

// ResolvedBucket is Firecracker's device-ready token bucket. A zero bucket
// explicitly clears a captured limiter on PATCH.
type ResolvedBucket struct {
	OneTimeBurst int64 `json:"one_time_burst,omitempty"`
	RefillTimeMs int64 `json:"refill_time"`
	Size         int64 `json:"size"`
}

func resolve(rate, burst uint64, fast bool) ResolvedBucket {
	if rate == 0 {
		return ResolvedBucket{}
	}
	b := ResolvedBucket{Size: int64(rate), RefillTimeMs: 1000, OneTimeBurst: int64(burst)}
	if fast {
		b.Size, b.RefillTimeMs = max(1, b.Size/10), 100
	}
	return b
}

// PUT omits disabled dimensions; PATCH replaces both, including resets.
func (b TokenBucketLimit) PUTPayload() map[string]any   { return b.payload(false) }
func (b TokenBucketLimit) PATCHPayload() map[string]any { return b.payload(true) }

func (b TokenBucketLimit) payload(replace bool) map[string]any {
	out := make(map[string]any, 2)
	if b.BytesPerSec != 0 || replace {
		out["bandwidth"] = resolve(b.BytesPerSec, b.BurstBytes, b.fastBytes())
	}
	if b.OpsPerSec != 0 || replace {
		out["ops"] = resolve(b.OpsPerSec, b.OpsBurst, b.fastOps())
	}
	return out
}

func (n NetworkRateLimitConfig) ApplyPUT(body map[string]any) {
	if n.RX != nil {
		body["rx_rate_limiter"] = n.RX.PUTPayload()
	}
	if n.TX != nil {
		body["tx_rate_limiter"] = n.TX.PUTPayload()
	}
}

func (n NetworkRateLimitConfig) ApplyPATCH(body map[string]any) {
	body["rx_rate_limiter"] = value(n.RX).PATCHPayload()
	body["tx_rate_limiter"] = value(n.TX).PATCHPayload()
}

package firecracker

import "errors"

// TokenBucketLimit caps bytes, operations, or both. A zero rate disables that
// dimension; a burst is an optional one-time allowance on its enabled bucket.
type TokenBucketLimit struct {
	BytesPerSec uint64 `json:"bytesPerSec,omitempty"` // 0 or [1 MiB/s, 100 GiB/s]
	BurstBytes  uint64 `json:"burstBytes,omitempty"`  // 0 or [1, 1 GiB]
	OpsPerSec   uint64 `json:"opsPerSec,omitempty"`   // 0 or [10, 10_000_000]
	OpsBurst    uint64 `json:"opsBurst,omitempty"`    // 0 or [1, 1_000_000]
}

type NetworkRateLimitConfig struct {
	RX *TokenBucketLimit `json:"rx,omitempty"` // Guest ingress (host -> guest).
	TX *TokenBucketLimit `json:"tx,omitempty"` // Guest egress (guest -> host).
}

func (b TokenBucketLimit) validateJSON(data []byte) error {
	if _, err := objectFields(data, "bytesPerSec", "burstBytes", "opsPerSec", "opsBurst"); err != nil {
		return err
	}
	switch {
	case b.BytesPerSec != 0 && (b.BytesPerSec < 1<<20 || b.BytesPerSec > 100<<30):
		return errors.New("bytesPerSec must be zero or between 1 MiB/s and 100 GiB/s")
	case b.OpsPerSec != 0 && (b.OpsPerSec < 10 || b.OpsPerSec > 10_000_000):
		return errors.New("opsPerSec must be zero or between 10 and 10000000")
	case b.BurstBytes > 1<<30 || (b.BurstBytes != 0 && b.BytesPerSec == 0):
		return errors.New("burstBytes must not exceed 1 GiB and requires bytesPerSec")
	case b.OpsBurst > 1_000_000 || (b.OpsBurst != 0 && b.OpsPerSec == 0):
		return errors.New("opsBurst must not exceed 1000000 and requires opsPerSec")
	case b.BytesPerSec == 0 && b.OpsPerSec == 0:
		return errors.New("rate limiter requires bytesPerSec or opsPerSec")
	}
	return nil
}

func (n NetworkRateLimitConfig) validateJSON(data []byte) error {
	fields, err := objectFields(data, "rx", "tx")
	if err != nil {
		return err
	}
	if len(fields) == 0 {
		return errors.New("networkRateLimit requires rx or tx")
	}
	if raw, ok := fields["rx"]; ok {
		if err := n.RX.validateJSON(raw); err != nil {
			return err
		}
	}
	if raw, ok := fields["tx"]; ok {
		return n.TX.validateJSON(raw)
	}
	return nil
}

// PUTPayload is the rate_limiter value for a fresh device; unset buckets are
// omitted.
func (b TokenBucketLimit) PUTPayload() map[string]any { return b.payload(false) }

// PATCHPayload is the replacement rate_limiter value; unset buckets are reset
// so the device does not retain limits captured in a snapshot.
func (b TokenBucketLimit) PATCHPayload() map[string]any { return b.payload(true) }

func (b TokenBucketLimit) payload(replace bool) map[string]any {
	out := make(map[string]any)
	if b.BytesPerSec != 0 || replace {
		out["bandwidth"] = tokenBucketPayload(b.BytesPerSec, b.BurstBytes, 10<<20)
	}
	if b.OpsPerSec != 0 || replace {
		out["ops"] = tokenBucketPayload(b.OpsPerSec, b.OpsBurst, 100)
	}
	return out
}

// The 100 ms refill rounds size down when the rate is not a multiple of ten.
// The bucket starts full (size + one_time_burst); measure sustained throughput
// over at least ten seconds, not the initial burst.
func tokenBucketPayload(rate, burst, fastRefillRate uint64) map[string]any {
	var refillTime uint64
	size := rate
	switch {
	case rate >= fastRefillRate:
		refillTime = 100
		size /= 10
	case rate != 0:
		refillTime = 1000
	}
	out := map[string]any{"size": size, "refill_time": refillTime}
	if rate != 0 && burst != 0 {
		out["one_time_burst"] = burst
	}
	return out
}

// ApplyPUT adds the configured ingress and egress limits to a fresh interface.
func (n NetworkRateLimitConfig) ApplyPUT(body map[string]any) { n.apply(body, false) }

// ApplyPATCH replaces both direction limiters, resetting any omitted direction
// or dimension left in the restored interface.
func (n NetworkRateLimitConfig) ApplyPATCH(body map[string]any) { n.apply(body, true) }

func (n NetworkRateLimitConfig) apply(body map[string]any, replace bool) {
	for _, direction := range [...]struct {
		key   string
		limit *TokenBucketLimit
	}{
		{"rx_rate_limiter", n.RX},
		{"tx_rate_limiter", n.TX},
	} {
		if direction.limit != nil {
			body[direction.key] = direction.limit.payload(replace)
		} else if replace {
			body[direction.key] = (TokenBucketLimit{}).PATCHPayload()
		}
	}
}

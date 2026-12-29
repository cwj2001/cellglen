package qos

import (
	"errors"

	"github.com/cwj2001/cellglen/internal/configjson"
	"github.com/cwj2001/cellglen/internal/egress"
)

type WorkloadQoS struct {
	NetworkRateLimit *NetworkRateLimitConfig `json:"networkRateLimit,omitempty"`
	NetworkConnLimit *egress.ConnLimit       `json:"networkConnLimit,omitempty"`
	DriveRateLimit   *TokenBucketLimit       `json:"driveRateLimit,omitempty"`
}

func (q *WorkloadQoS) UnmarshalJSON(data []byte) error {
	var v WorkloadQoS
	if err := configjson.DecodeFields(data, map[string]any{
		"networkRateLimit": &v.NetworkRateLimit, "networkConnLimit": &v.NetworkConnLimit, "driveRateLimit": &v.DriveRateLimit,
	}); err != nil {
		return err
	}
	if err := v.ValidateOverride(); err != nil {
		return err
	}
	*q = v
	return nil
}

// Validate requires a nonempty template declaration, like host policy.
func (q WorkloadQoS) Validate() error {
	if q == (WorkloadQoS{}) {
		return errors.New("empty workload QoS policy")
	}
	if q.NetworkRateLimit != nil {
		if err := q.NetworkRateLimit.Validate(); err != nil {
			return err
		}
	}
	if q.DriveRateLimit != nil {
		if err := q.DriveRateLimit.Validate(); err != nil {
			return err
		}
	}
	if q.NetworkConnLimit != nil {
		return q.NetworkConnLimit.Validate()
	}
	return nil
}

// ValidateOverride permits explicit zeros (inherit) without normalizing away
// caller intent. Bursts still require a rate in the same declaration.
func (q WorkloadQoS) ValidateOverride() error {
	n := value(q.NetworkRateLimit)
	for _, b := range [...]*TokenBucketLimit{q.DriveRateLimit, n.RX, n.TX} {
		if b != nil && *b != (TokenBucketLimit{}) {
			if err := b.Validate(); err != nil {
				return err
			}
		}
	}
	if c := q.NetworkConnLimit; c != nil && *c != (egress.ConnLimit{}) {
		return c.Validate()
	}
	return nil
}

func value[T any](v *T) (zero T) {
	if v != nil {
		return *v
	}
	return zero
}

func clone[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}

func (q WorkloadQoS) Clone() WorkloadQoS {
	if n := q.NetworkRateLimit; n != nil {
		q.NetworkRateLimit = &NetworkRateLimitConfig{RX: clone(n.RX), TX: clone(n.TX)}
	}
	q.DriveRateLimit = clone(q.DriveRateLimit)
	q.NetworkConnLimit = clone(q.NetworkConnLimit)
	return q
}

// Exceeds checks only explicit dimensions of a validated fresh request. An
// implicit connection burst is derived and clamped at launch, never refused.
func (q WorkloadQoS) Exceeds(parent WorkloadQoS) bool {
	n, p := value(q.NetworkRateLimit), value(parent.NetworkRateLimit)
	if exceeds(q.DriveRateLimit, parent.DriveRateLimit) || exceeds(n.RX, p.RX) || exceeds(n.TX, p.TX) {
		return true
	}
	c, limit := q.NetworkConnLimit, parent.NetworkConnLimit.Normalize()
	return c != nil && limit != nil && (limit.MaxConcurrentConns != 0 && c.MaxConcurrentConns > limit.MaxConcurrentConns ||
		limit.NewConnsPerSecond != 0 && (c.NewConnsPerSecond > limit.NewConnsPerSecond || c.NewConnsBurst > limit.NewConnsBurst))
}

func exceeds(b, p *TokenBucketLimit) bool {
	return b != nil && p != nil && (p.BytesPerSec != 0 && (b.BytesPerSec > p.BytesPerSec || b.BurstBytes > p.BurstBytes) ||
		p.OpsPerSec != 0 && (b.OpsPerSec > p.OpsPerSec || b.OpsBurst > p.OpsBurst))
}

// Clamp intersects two validated declarations without modifying either one.
func Clamp(parent, request WorkloadQoS) WorkloadQoS {
	return WorkloadQoS{
		DriveRateLimit:   ClampBucket(parent.DriveRateLimit, request.DriveRateLimit),
		NetworkRateLimit: ClampNetwork(parent.NetworkRateLimit, request.NetworkRateLimit),
		NetworkConnLimit: egress.ClampConnLimit(parent.NetworkConnLimit, request.NetworkConnLimit),
	}
}

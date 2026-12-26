package worker

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// A snapshot has no authority: it only changes the order of the allocator's
// normal lease attempts. Never merge generations or carry a stale list over
// a failed refresh. The daemon itself consumes a blank entry at most once.
type fcPreparedSnapshot struct {
	Generation uint64 `json:"generation"`
	Slots      []int  `json:"slots"`
	expires    time.Time
}

type fcPreparedCache struct {
	mu      sync.Mutex
	current fcPreparedSnapshot
}

func (p *fcPreparedCache) snapshot(cfg Config) fcPreparedSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.current.expires) {
		return p.current
	}
	// One small, bounded read per burst. Never launch a CLI helper just for
	// hints; an old or unavailable daemon falls back to ordinary rotation.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	res, used, err := firecracker.CallHelperDaemon(cfg.HelperContext(ctx), cfg.Helper, "net-prepared", nil, nil)
	p.current = fcPreparedSnapshot{}
	if res.FD != nil {
		res.FD.Close()
	} else if used && err == nil {
		p.current = decodePreparedSlots(res.Output)
	}
	p.current.expires = time.Now().Add(25 * time.Millisecond)
	return p.current
}

func decodePreparedSlots(data []byte) fcPreparedSnapshot {
	var s fcPreparedSnapshot
	if len(data) > 128<<10 || json.Unmarshal(data, &s) != nil || s.Generation == 0 || len(s.Slots) > 32767/2 {
		return fcPreparedSnapshot{}
	}
	for i, slot := range s.Slots {
		if slot < 1 || slot > 32767/2 || i > 0 && slot <= s.Slots[i-1] {
			return fcPreparedSnapshot{}
		}
	}
	return s
}

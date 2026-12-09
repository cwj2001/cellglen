package egressaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const QueueSize = 4096
const DedupSize = 16384
const NamespaceShare = 256

type Binding func(slot int, birth string) (sandboxID, policyDigest string, ok bool)
type observation struct {
	slot    int
	message firecracker.AuditMessage
}
type Collector struct {
	store     *Store
	owner     string
	binding   Binding
	queue     chan observation
	done      chan struct{}
	cancel    context.CancelFunc
	mu        sync.Mutex
	shares    map[int]int
	closeOnce sync.Once
}
type cached struct {
	record  Record
	touched time.Time
}

func NewCollector(parent context.Context, store *Store, owner string, binding Binding) *Collector {
	ctx, cancel := context.WithCancel(parent)
	c := &Collector{store: store, owner: owner, binding: binding, queue: make(chan observation, QueueSize), done: make(chan struct{}), cancel: cancel, shares: make(map[int]int)}
	go c.run(ctx)
	return c
}

// Offer never blocks the helper reader on storage or another sandbox's traffic.
func (c *Collector) Offer(slot int, m firecracker.AuditMessage) bool {
	if m.Kind != "packet" {
		switch m.Kind {
		case "heartbeat":
			return true
		case "attached":
			c.store.Loss("attach", 0, m.ReceivedAt)
		case "loss":
			reason := m.Reason
			if !m.LostCountKnown {
				reason = "unknown"
			}
			c.store.Loss(reason, m.Count, m.ReceivedAt)
		default:
			c.store.Loss("decode", 1, m.ReceivedAt)
		}
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shares[slot] >= NamespaceShare {
		c.store.Loss("collector_queue", 1, time.Now())
		return false
	}
	select {
	case c.queue <- observation{slot, m}:
		c.shares[slot]++
		return true
	default:
		c.store.Loss("collector_queue", 1, time.Now())
		return false
	}
}
func (c *Collector) Close() { c.closeOnce.Do(func() { c.cancel(); <-c.done }) }
func (c *Collector) Consume(ctx context.Context, slot int, stream *firecracker.AuditStream) error {
	defer stream.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := stream.Next()
		if err != nil {
			c.store.Loss("detach", 0, time.Now())
			return err
		}
		c.Offer(slot, m)
	}
}
func (c *Collector) run(ctx context.Context) {
	defer close(c.done)
	cache := make(map[string]cached, DedupSize)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case o := <-c.queue:
					c.process(ctx, o, cache)
				default:
					return
				}
			}
		case now := <-tick.C:
			maintenance, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			_ = c.store.Maintain(maintenance)
			cancel()
			for k, v := range cache {
				if v.record.Verdict == "deny" && now.Sub(v.touched) >= 30*time.Second {
					delete(cache, k)
				}
			}
		case o := <-c.queue:
			c.process(ctx, o, cache)
		}
	}
}
func (c *Collector) process(ctx context.Context, o observation, cache map[string]cached) {
	c.mu.Lock()
	c.shares[o.slot]--
	if c.shares[o.slot] == 0 {
		delete(c.shares, o.slot)
	}
	c.mu.Unlock()
	m := o.message
	sid, digest, ok := c.binding(o.slot, m.Birth)
	if !ok || sid != m.SandboxID || digest != m.PolicyDigest {
		c.store.Loss("decode", 1, time.Now())
		return
	}
	switch m.Kind {
	case "attached":
		c.store.Loss("attach", 0, m.ReceivedAt)
		return
	case "heartbeat":
		return
	case "loss":
		reason := m.Reason
		if !m.LostCountKnown {
			reason = "unknown"
		}
		c.store.Loss(reason, m.Count, m.ReceivedAt)
		return
	case "packet":
	default:
		c.store.Loss("decode", 1, time.Now())
		return
	}
	if m.Packet == nil || (m.Verdict != "allow" && m.Verdict != "deny") {
		c.store.Loss("decode", 1, time.Now())
		return
	}
	r := Record{SandboxID: sid, Owner: c.owner, Slot: o.slot, Birth: m.Birth, BootID: m.BootID, PolicyDigest: digest, Generation: m.Generation, Kind: "allowed_flow", Packet: *m.Packet, Verdict: m.Verdict, RuleID: m.RuleID, Class: m.Class, First: m.ReceivedAt, Last: m.ReceivedAt, Count: 1, Epoch: c.store.Epoch()}
	if r.First.IsZero() {
		r.First = time.Now().UTC()
		r.Last = r.First
	}
	if m.Verdict == "deny" {
		r.Kind = "denied_attempt_window"
	}
	// Sequence and timestamps describe notifications, not flow identity.
	p := r.Packet
	p.Sequence = 0
	p.HasSequence = false
	p.KernelAt = nil
	b, _ := json.Marshal(p)
	key := fmt.Sprintf("%s/%s/%s/%d/%s/%s/%s", sid, m.BootID, m.Birth, m.Generation, m.Verdict, m.RuleID, b)
	if m.Verdict == "allow" {
		if m.Packet.HasSequence {
			key += fmt.Sprintf("/sequence/%d", m.Packet.Sequence)
		} else if m.Packet.KernelAt != nil {
			key += "/kernel/" + m.Packet.KernelAt.UTC().Format(time.RFC3339Nano)
		} else {
			key += "/received/" + m.ReceivedAt.UTC().Format(time.RFC3339Nano)
		}
	}
	if v, found := cache[key]; found && (m.Verdict == "allow" || r.Last.Sub(v.touched) < 30*time.Second) {
		r = v.record
		r.Last = m.ReceivedAt
		r.Count++
		c.store.Loss("dedup", 1, r.Last)
	}
	// One writer, bounded state; eviction is explicit observational degradation.
	if len(cache) >= DedupSize {
		var oldest string
		var at time.Time
		for k, v := range cache {
			if oldest == "" || v.touched.Before(at) {
				oldest = k
				at = v.touched
			}
		}
		delete(cache, oldest)
		c.store.Loss("dedup_eviction", 1, r.Last)
		c.store.Loss("dedup_uncertain", 0, r.Last)
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
	id, err := c.store.Put(writeCtx, r)
	cancel()
	if err != nil {
		c.store.Loss("store", 1, r.Last)
		return
	}
	r.ID = id
	cache[key] = cached{r, r.Last}
}

package server

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/observability"
)

func (s *Server) observeNodes(ctx context.Context) {
	defer close(s.observeDone)
	d := s.router
	interval := time.Duration(s.cfg.NodeLeaseSeconds) * time.Second / 3
	delay := func() time.Duration { return interval - interval/10 + rand.N(interval/5+1) }
	var workers sync.WaitGroup
	// Installation and route revocation are serialized by d.mu. Tie each
	// observer to that exact owner so replacement also cancels in-flight RPCs.
	start := func(n *executionNode, first time.Duration) {
		nodeCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(n.routeCtx, cancel)
		workers.Go(func() {
			defer cancel()
			defer stop()
			timer := time.NewTimer(first)
			defer timer.Stop()
			for {
				select {
				case <-nodeCtx.Done():
					return
				case <-timer.C:
					timer.Reset(delay())
					s.observeNode(nodeCtx, n)
				}
			}
		})
	}
	d.mu.Lock()
	d.onInstall = func(n *executionNode) { start(n, 0) }
	for _, n := range d.byID {
		if n.registered {
			start(n, 0)
		} else {
			start(n, delay()) // Static owners were probed during startup.
		}
	}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.onInstall = nil
		d.mu.Unlock()
		workers.Wait()
	}()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if tracker := d.burstTracker(""); tracker != nil {
				tracker.EvictIdle(now)
			}
		}
	}
}

func (s *Server) observeNode(ctx context.Context, n *executionNode) {
	if ctx.Err() != nil {
		return
	}
	start, installed := s.router.beginObservation(n)
	service := n.service
	if !installed {
		return
	}
	ctx = observability.WithUnsampledTrace(ctx)
	readCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	info, err := service.Info(readCtx)
	cancel()
	if err != nil || ctx.Err() != nil {
		s.router.observationFailed(n, start)
		return
	}
	if s.router.recordObservation(n, info, s.cfg.ClusterID, start) {
		// Identity validity is separate from admission compatibility: an old or
		// superseded response must not prevent stored policy convergence.
		s.applyPendingPolicy(ctx, n.config.ID)
	}
}

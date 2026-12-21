package server

import (
	"context"
	"sync"
	"time"
)

const nodeObservationWorkers = 8

func (s *Server) observeNodes(ctx context.Context) {
	defer close(s.observeDone)
	// Reuse the sorted directory for static deployments. A registry can
	// start empty and grow, so keep the bounded worker pool ready for it.
	var nodes []*executionNode
	count := nodeObservationWorkers
	if s.directory == nil {
		nodes = s.router.nodes()
		count = min(count, len(nodes))
	}
	jobs := make(chan *executionNode)
	var workers, sweep sync.WaitGroup
	for range count {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for n := range jobs {
				s.observeNode(ctx, n)
				sweep.Done()
			}
		}()
	}
	defer func() {
		close(jobs)
		workers.Wait()
	}()
	tick := time.NewTicker(time.Duration(s.cfg.NodeLeaseSeconds) * time.Second / 3)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			// Join every sweep before the next tick: no owner overlaps itself.
			// The bound limits fanout, not latency; enough slow owners can
			// outlast a lease, and missed ticks do not spawn extra work.
			if s.directory != nil {
				nodes = s.router.nodes()
			}
			for _, n := range nodes {
				sweep.Add(1)
				select {
				case jobs <- n:
				case <-ctx.Done():
					sweep.Done()
					return
				}
			}
			sweep.Wait()
			if s.router.burst != nil {
				s.router.burst.EvictIdle(time.Now())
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

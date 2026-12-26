package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type templateNodeWorkStore interface {
	TemplateInstallHistory(context.Context, string) (map[string]string, error)
	RecordTemplateInstall(context.Context, templatebuild.BuildRecord, string) error
	RecordTemplateRemovals(context.Context, templatebuild.BuildRecord, map[string]bool, []string) ([]string, error)
	PendingTemplateRemovals(context.Context, string) ([]templatebuild.TemplateRemoval, error)
	AcknowledgeTemplateRemoval(context.Context, string, templatebuild.TemplateRemoval) error
}

type templateCatchupState struct {
	generation   uint64
	due          time.Time
	backoff      time.Duration
	disconnected bool
	replay       bool
	// Under the node's templateMutation gate. Retry transient failures of
	// this pass, not every old installation absent from the current LRU.
	retry map[string]string
}

func (s *Server) startManagedTemplateCatchup(ctx context.Context) {
	metadata, ok := s.templateMetadata.(templateNodeWorkStore)
	if !ok {
		return
	}
	var pending map[string]bool
	if s.policy != nil {
		// On failure, keep the gate closed until the normal replay query
		// proves there is no work. Active downloads are never on this path.
		pending, _ = s.policy.db.PendingTemplateNodes(ctx)
	}
	d := s.router
	d.mu.Lock()
	d.templateCatchupWake = make(chan struct{}, 1)
	d.templateSyncWake = make(chan struct{}, 1)
	for _, n := range d.byID {
		d.scheduleTemplateCatchup(n, pending == nil || pending[n.config.ID])
		d.updateEligible(n)
	}
	d.mu.Unlock()
	s.background.Go(func() { s.runTemplateCatchup(ctx, metadata, d.templateCatchupWake, true) })
	s.background.Go(func() { s.runTemplateCatchup(ctx, metadata, d.templateSyncWake, false) })
}

func (s *Server) runTemplateCatchup(ctx context.Context, metadata templateNodeWorkStore, wake <-chan struct{}, replay bool) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-ticker.C:
		}
		s.catchUpManagedTemplates(ctx, metadata, replay)
	}
}

// Called while holding the router lock, before publishing scheduling evidence.
func (d *executionRouter) queueManagedTemplates(n *executionNode) {
	d.scheduleTemplateCatchup(n, true)
}

func (d *executionRouter) scheduleTemplateCatchup(n *executionNode, replay bool) {
	if d.templateCatchupWake == nil {
		return
	}
	state := &n.templateCatchup
	state.generation++
	state.due = time.Now()
	state.backoff = 0
	state.disconnected = false
	state.replay = replay
	wake := d.templateSyncWake
	if replay {
		wake = d.templateCatchupWake
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (d *executionRouter) templateObserved(n *executionNode, now time.Time) {
	if !n.capabilityObserved || n.seen.IsZero() || now.Sub(n.seen) >= d.lease {
		d.queueManagedTemplates(n)
	} else if n.templateCatchup.disconnected {
		// A failed Info probe invalidates the capacity sample, not the
		// incarnation. A current heartbeat lease still proves continuity.
		// Resume the interrupted phase without inventing a deletion gate;
		// installation and an explicit unfence always require replay.
		d.scheduleTemplateCatchup(n, n.templateCatchup.replay)
	}
}

type templateCatchupJob struct {
	node       *executionNode
	generation uint64
}

func (s *Server) catchUpManagedTemplates(ctx context.Context, metadata templateNodeWorkStore, replay bool) {
	d := s.router
	now := time.Now()
	d.mu.RLock()
	var jobs []templateCatchupJob
	for _, n := range d.byID {
		state := &n.templateCatchup
		if state.replay == replay && n.capabilityObserved && !n.seen.IsZero() && now.Sub(n.seen) < d.lease &&
			!s.skipTemplateNode(n) && !state.disconnected && !state.due.IsZero() && !now.Before(state.due) {
			jobs = append(jobs, templateCatchupJob{node: n, generation: state.generation})
		}
	}
	d.mu.RUnlock()
	startup.For(len(jobs), 4, func(i int) {
		job := jobs[i]
		err := s.catchUpTemplateNode(ctx, metadata, job, replay)
		d.mu.Lock()
		defer d.mu.Unlock()
		n := job.node
		state := &n.templateCatchup
		if d.byID[n.config.ID] != n || state.generation != job.generation || state.replay != replay {
			return
		}
		if err == nil {
			state.due = time.Time{}
			state.backoff = 0
		} else {
			if state.backoff == 0 && ctx.Err() == nil {
				slog.Warn("managed template catch-up deferred", "node", n.config.ID, "error", err)
			}
			state.backoff = min(time.Minute, max(time.Second, 2*state.backoff))
			state.due = time.Now().Add(state.backoff)
		}
	})
}

// Every RPC is pinned to this installed owner and cannot outlive its route.
// This same gate also serializes explicit build and delete RPCs on this server.
func (d *executionRouter) lockTemplateNode(ctx context.Context, n *executionNode) (context.Context, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(n.routeCtx, cancel)
	select {
	case n.templateMutation <- struct{}{}:
	case <-ctx.Done():
		stop()
		cancel()
		return nil, nil, ctx.Err()
	}
	unlock := func() {
		<-n.templateMutation
		stop()
		cancel()
	}
	if err := d.templateNodeAvailable(n); err != nil {
		unlock()
		return nil, nil, err
	}
	return ctx, unlock, nil
}

func (d *executionRouter) templateNodeAvailable(n *executionNode) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.byID[n.config.ID] != n || !n.registryFencedAt.IsZero() {
		return nodeagent.ErrConflict
	}
	return nil
}

func (s *sandboxGateway) catchUpTemplateNode(ctx context.Context, metadata templateNodeWorkStore, job templateCatchupJob, replay bool) error {
	if replay {
		// Do not leave a replay worker waiting behind a slow download from a
		// previous connection. Other newly observed owners still need checks.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, observationTimeout)
		defer cancel()
	}
	ctx, unlock, err := s.router.lockTemplateNode(ctx, job.node)
	if err != nil {
		return err
	}
	defer unlock()
	s.router.mu.RLock()
	current := job.node.templateCatchup.generation == job.generation && job.node.templateCatchup.replay == replay
	s.router.mu.RUnlock()
	if !current {
		return nil
	}
	if replay {
		return s.replayManagedTemplateRemovals(ctx, metadata, job)
	}
	return s.syncManagedTemplatesToNode(ctx, metadata, job)
}

func (s *sandboxGateway) syncManagedTemplatesToNode(ctx context.Context, metadata templateNodeWorkStore, job templateCatchupJob) error {
	n := job.node
	if cfg := s.cfg.TemplateBuild; cfg != nil && cfg.AutoSyncNodes != nil && !*cfg.AutoSyncNodes {
		return nil
	}
	service, ok := n.service.(nodeagent.TemplateSyncService)
	if !ok {
		return nil
	}
	readCtx, cancel := context.WithTimeout(ctx, observationTimeout)
	records, err := s.templateMetadata.ListManagedTemplates(readCtx)
	if err != nil || len(records) == 0 {
		cancel()
		return err
	}
	history, err := metadata.TemplateInstallHistory(readCtx, n.config.ID)
	cancel()
	if err != nil {
		return err
	}
	// A successful heartbeat can follow a disconnect without carrying the
	// authoritative manifest catalog; never skip a pull on that stale view.
	if err := s.refreshNodeCatalog(ctx, n, nil); err != nil {
		return err
	}
	var syncErr error
	var retry map[string]string
	for _, rec := range records {
		id := rec.Spec.TemplateID
		if rec.Status != templatebuild.StatusReady || history[id] == rec.BuildID && n.templateCatchup.retry[id] != rec.BuildID {
			continue
		}
		s.router.mu.RLock()
		t, ok := n.templateFor(rec.Spec.TemplateID)
		installed := ok && t.ManifestSHA256 == rec.ManifestSHA256
		s.router.mu.RUnlock()
		if installed {
			continue
		}
		if err := s.router.templateNodeAvailable(n); err != nil {
			return err
		}
		// A failure on one template shouldn't keep other templates unavailable.
		callCtx, cancel := context.WithTimeout(ctx, templateSyncTimeout)
		code := s.syncTemplateOnNode(callCtx, n, service, rec)
		cancel()
		// Capacity is a settled eager attempt. Lazy admission will fetch the
		// exact generation if a later request actually needs it.
		if code == "" || code == "node_capacity" {
			continue
		}
		if retry == nil {
			retry = make(map[string]string)
			syncErr = errors.New(code)
		}
		retry[id] = rec.BuildID
	}
	n.templateCatchup.retry = retry
	return syncErr
}

const templateSyncTimeout = 10 * time.Minute

// Clear the node-wide gate only after durable replay and a fresh catalog.
// Syncs of active templates run after the gate opens, so a large transfer or
// a broken bundle cannot block placement of unrelated, already ready templates.
func (s *sandboxGateway) replayManagedTemplateRemovals(ctx context.Context, metadata templateNodeWorkStore, job templateCatchupJob) error {
	n := job.node
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	pending, err := metadata.PendingTemplateRemovals(ctx, n.config.ID)
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		service, ok := n.service.(nodeagent.TemplateBuildRemovalService)
		if !ok {
			return errors.New("node does not support safe template removal replay")
		}
		for _, item := range pending {
			if err := s.router.templateNodeAvailable(n); err != nil {
				return err
			}
			if err := service.RemoveTemplateBuild(ctx, item.TemplateID, item.BuildID); err != nil {
				return err
			}
		}
		if err := s.refreshNodeCatalog(ctx, n, nil); err != nil {
			return err
		}
		if err := s.router.templateNodeAvailable(n); err != nil {
			return err
		}
		for _, item := range pending {
			if err := metadata.AcknowledgeTemplateRemoval(ctx, n.config.ID, item); err != nil {
				return err
			}
		}
	}
	d := s.router
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byID[n.config.ID] != n || !n.registryFencedAt.IsZero() || n.templateCatchup.generation != job.generation {
		return nodeagent.ErrConflict
	}
	n.templateCatchup.replay = false
	n.templateCatchup.due = time.Now()
	n.templateCatchup.backoff = 0
	d.updateEligible(n)
	select {
	case d.templateSyncWake <- struct{}{}:
	default:
	}
	return nil
}

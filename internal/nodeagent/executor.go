package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

func (a *Agent) loadAuthority(ctx context.Context) (map[string]bool, error) {
	a.policy = NodePolicy{MaxInstances: a.cfg.MaxInstances, MaxSnapshots: a.cfg.MaxSnapshots}
	var b []byte
	err := a.journal.db.QueryRow("SELECT value FROM authority WHERE key='policy'").Scan(&b)
	if err == nil {
		if json.Unmarshal(b, &a.policy) != nil || a.policy.ClearTieredDemotion {
			return nil, errors.New("invalid node policy")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("node policy unavailable")
	}
	if p := a.policy.HTTPPortPolicy; p != nil && (a.directPeer == nil || p.Validate() != nil) {
		return nil, errors.New("invalid persisted HTTP port policy")
	}
	if err := a.settlePortCustody(); err != nil {
		return nil, err
	}
	demoter, err := a.newDemoter(a.effectiveTieredDemotion(a.policy))
	if err != nil {
		return nil, err
	}
	if override := a.policy.TieredDemotion; override != nil && !reflect.DeepEqual(override, a.cfg.TieredDemotion) {
		slog.WarnContext(ctx, "persisted SQLite node policy shadows node-agent.json tieredDemotion; set tieredDemotion to null in the node policy to restore file settings",
			"nodeID", a.cfg.ID, "policyVersion", a.policy.Version, "tieredDemotionSource", TieredDemotionPersisted)
	}
	a.demoter.Store(demoter)
	if err = a.validatePrivateVersionFormats(ctx); err != nil {
		return nil, err
	}
	if err = a.migrateBindings(ctx); err != nil {
		return nil, err
	}
	if err = a.loadAdmission(ctx, a.resources.RebootRetiredUnknownCustody); err != nil {
		return nil, err
	}
	protected, err := a.recoverStartupNativeRuns(ctx)
	if err != nil {
		return nil, err
	}
	protected, err = a.protectPendingRewinds(ctx, protected)
	if err != nil {
		return nil, err
	}
	if !a.rebootDetected {
		if err = a.validateStartupOwnership(ctx); err != nil {
			return nil, err
		}
		if err = a.recoverQueued(ctx); err != nil {
			return nil, err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return protected, a.loadEgressCustody(ctx)
}
func (a *Agent) validateStartupOwnership(parent context.Context) error {
	if err := parent.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	if err := a.validateCheckpointImportOwnership(ctx); err != nil {
		return err
	}
	if err := a.validateRemoteImportOwnership(ctx); err != nil {
		return err
	}
	if err := a.validateSuspensionBackingOwnership(ctx); err != nil {
		return err
	}
	ids, err := a.engine.RunningIDs(ctx)
	if err != nil {
		return errors.New("native startup ownership unavailable")
	}
	standbys, _ := a.engine.(interface {
		FencedStandby(context.Context, string) (bool, error)
	})
	for id := range ids {
		_, phase, err := a.journal.instanceContext(ctx, id)
		if errors.Is(err, sql.ErrNoRows) && standbys != nil {
			retained, err := standbys.FencedStandby(ctx, id)
			if err != nil {
				return errors.New("native startup ownership unavailable")
			}
			if retained {
				continue
			}
		}
		if err != nil || phase == "queued" || bindingTerminal(phase) {
			return errors.New("untracked native execution requires controlled import")
		}
	}
	if proof, ok := a.engine.(interface {
		SnapshotRefs(context.Context) ([]string, error)
	}); ok {
		refs, err := proof.SnapshotRefs(ctx)
		if err != nil {
			return errors.New("native snapshot ownership unavailable")
		}
		for _, ref := range refs {
			var count int
			if (a.journal.db.QueryRow("SELECT COUNT(*) FROM bindings WHERE kind='snapshot' AND phase NOT IN ('removed','cancelled') AND ('platform-'||id||':capture')=?", ref).Scan(&count) != nil || count != 1) && !a.ownsCheckpointNativeRef(ref) && !a.ownsRemoteCheckpointNativeRef(ref) && !a.ownsSuspensionBackingNativeRef(ref) && !a.ownsStepSnapshot(ref) {
				return errors.New("untracked native artifact requires controlled import")
			}
		}
	}
	return nil
}
func (a *Agent) acceptsID(id string, snapshot bool) bool {
	tag, ok := core.ExecutionIDTag(id)
	return ok && tag == a.routeTag && ((id[0] == 'p') == snapshot)
}
func (a *Agent) newID(snapshot bool) (string, error) {
	return core.NewExecutionID(a.routeTag, snapshot)
}

// A different operation can address the same not-yet-visible binding (notably
// Remove). Wait for that admission as well as for exact idempotency replays.
// The caller holds a.mu on entry and return.
func (a *Agent) waitAdmissionLocked(ctx context.Context, q command) string {
	for {
		if a.closed {
			return "closed"
		}
		if ctx.Err() != nil {
			return "request_cancelled"
		}
		ch := a.journal.admittingKeys[q.Key].done
		if ch == nil {
			ch = a.journal.admittingIDs[q.ID]
		}
		if ch == nil && q.Create != nil {
			ch = a.journal.admittingIDs[q.Create.ID]
		}
		if ch == nil {
			return ""
		}
		a.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
		a.mu.Lock()
	}
}

// The checkpoint validators also serve recovery, where they use the original
// journal connection. Give those read-only checks a WAL view of the current
// immutable catalog and custody, never a copy of Agent's locks or live caches.
func (a *Agent) admissionChecksLocked() *Agent {
	checks := &Agent{
		cfg: a.cfg, engine: a.engine, directPeer: a.directPeer, storageBindings: a.storageBindings,
		journal: &journal{
			db:              a.journal.reader(),
			incarnation:     a.Incarnation(),
			importsMayExist: a.journal.importsMayExist,
		},
	}
	checks.catalogSnap.Store(a.catalogSnap.Load())
	return checks
}

// The planning pass reads the committed WAL snapshot and fetches host evidence
// only for a transition. Never use that evidence to undo a newer transition.
func (a *Agent) checkAdmissionCeilingLocked(ctx context.Context, digest string, gen uint64, saved egressCustody, evidence *egressPolicyEvidence) error {
	a.egressCustodyGen++
	if reason := a.effectiveAdmissionFenceLocked(); reason != "" && !isRecoverableEgressFence(reason) {
		return errors.New(reason)
	}
	if gen != a.egressCeilingGen {
		if a.egressAdmissionFence != "" {
			return errors.New("egress ceiling change during admission")
		}
		readCtx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
		var err error
		saved, err = readEgressCustody(readCtx, a.journal.reader())
		cancel()
		if err != nil {
			return err
		}
	}
	if saved.matches(digest) {
		a.setEgressAdmissionFenceLocked("")
		return nil
	}
	if gen != a.egressCeilingGen || len(a.journal.admittingKeys) != 0 {
		return errors.New("egress ceiling change during admission")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	return a.acceptEgressCeilingWithEvidenceLocked(ctx, digest, evidence)
}

// The demoter reads the count atomically. Changes also invalidate custody
// snapshots, even if planning fails before reaching journal admission.
func (a *Agent) addForegroundCreateLocked(delta int64) {
	a.egressCustodyGen++
	a.foregroundCreates.Add(delta)
}

func (a *Agent) finishForegroundCreate() {
	a.mu.Lock()
	a.addForegroundCreateLocked(-1)
	a.mu.Unlock()
}

func (a *Agent) clearActiveLocked(sid, related string, restore bool) {
	delete(a.active, sid)
	if related == "" {
		return
	}
	if !restore {
		delete(a.active, related)
	} else if a.restoreRefs[related] <= 1 {
		delete(a.restoreRefs, related)
	} else {
		a.restoreRefs[related]--
	}
}

// Exact replays of a committed removal join its outcome. A different operation
// on an active binding still needs the durable cancellation path.
type removalWait struct {
	done          chan struct{}
	result        response
	payloadSHA256 string // Pinned by the leader before publishing success.
	// An emergency removal may not yet have a durable intent to authenticate replays.
	digest string
}

// Return with mu released. An already-terminal lookup supplies its binding;
// a completed operation replay must pin the same execution before unlocking.
func (a *Agent) dismissReplayLocked(ctx context.Context, id string, payload []byte, out response) response {
	if payload == nil {
		err := a.journal.reader().QueryRowContext(ctx, `SELECT payload FROM bindings
			WHERE id=? AND kind='instance' AND phase='removed'`, id).Scan(&payload)
		if err != nil {
			a.mu.Unlock()
			if errors.Is(err, sql.ErrNoRows) {
				return out
			}
			return pending()
		}
	}
	expected := digestPayload(payload)
	a.mu.Unlock()
	if err := a.dismissTerminalFailure(ctx, id, expected); err != nil {
		return pending()
	}
	return out
}

func (a *Agent) observeOperation(op observability.Operation, start time.Time, out *response) {
	if m := a.redMetrics.Load(); m != nil {
		m.ObserveOperation(op, time.Since(start), out.Code == "" && !out.Pending)
		if (op == observability.OpCreate || op == observability.OpRestore) && out.Code == "node_capacity" {
			m.IncRejection("capacity")
		}
	}
}

// The checkpoint command owns the entire import and its nested restore.
type checkpointRestoreMetricKey struct{}

type forkEventSinkKey struct{}

// WithForkEventSink identifies the gateway that will publish the surviving
// children of a fork. It is process-local and never part of the wire intent.
func WithForkEventSink(ctx context.Context, sink *observability.AsyncEventSink) context.Context {
	return context.WithValue(ctx, forkEventSinkKey{}, sink)
}

func (a *Agent) execute(ctx context.Context, q command) response {
	return a.executeCommand(ctx, q, executionOptions{})
}

func (a *Agent) executeCommand(ctx context.Context, q command, opts executionOptions) (out response) {
	// Expiry work starts its timer only after rechecking the deadline.
	if !q.expiry {
		switch q.Operation {
		case "create":
			defer a.observeOperation(observability.OpCreate, time.Now(), &out)
		case "checkpointRestore":
			ctx = context.WithValue(ctx, checkpointRestoreMetricKey{}, true)
			defer a.observeOperation(observability.OpRestore, time.Now(), &out)
		case "restore", "resume":
			if ctx.Value(checkpointRestoreMetricKey{}) == nil {
				defer a.observeOperation(observability.OpRestore, time.Now(), &out)
			}
		case "hibernate", "remoteHibernate":
			defer a.observeOperation(observability.OpHibernate, time.Now(), &out)
		case "remove":
			defer a.observeOperation(observability.OpDelete, time.Now(), &out)
		}
	}
	return a.executeWithOptions(ctx, q, opts)
}

// Check after resolving inherited storage. A nested mount could hide an
// existing workspace or make one grant's contents part of another mount.
func (req *CreateRequest) sharedMountPathsAvailable() bool {
	if len(req.SharedDirs) == 0 {
		return true
	}
	if req.StorageBindingID != "" && worker.SharedDirOverlaps(req.SharedDirs, "/dataset") {
		return false
	}
	for _, v := range req.Volumes {
		path := v.MountPath
		if path == "" {
			path = volumes.DefaultMountPath
		}
		if worker.SharedDirOverlaps(req.SharedDirs, path) {
			return false
		}
	}
	return true
}

// Process-local inputs are never part of the wire command or intent digest.
type executionOptions struct {
	userRemove    bool
	step          *stepRestore
	exitInspector worker.UnexpectedExitInspector
	exitRetry     *worker.UnexpectedExitObservation
}

func (a *Agent) executeWithOptions(ctx context.Context, q command, opts executionOptions) (result response) {
	step := opts.step
	defer scrubCommandSecrets(&q)
	if q.Operation == "checkpointRestore" && q.Create != nil && q.Create.AdoptVolumeLeases {
		defer func() {
			result = a.adoptionDisposition(q, result)
		}()
	}
	if exporter := a.runtimePolicy.otlp.Load(); exporter != nil {
		var span observability.Span
		ctx, span = traceCommand(exporter, ctx, q.Operation)
		defer func() { span.End(result.Code == "" && !result.Pending) }()
	}
	switch q.Operation {
	case "create":
		defer phasetrace.StartFromContext(ctx, phasetrace.CategoryCreate, "nodeagent").End()
	case "restore":
		defer phasetrace.StartFromContext(ctx, phasetrace.CategoryRestore, "nodeagent").End()
	case "checkpointRestore":
		defer phasetrace.StartFromContext(ctx, phasetrace.CategoryRestore, "nodeagent_checkpoint").End()
	case "resume":
		defer phasetrace.StartFromContext(ctx, phasetrace.CategoryRestore, "nodeagent_resume").End()
	case "hibernate", "remoteHibernate":
		defer phasetrace.StartFromContext(ctx, phasetrace.CategoryHibernate, "nodeagent").End()
	}
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	// A distinct wire operation makes older agents fail closed rather than
	// interpreting a conditional drain cancellation as unconditional Remove.
	startupOnly := q.Operation == "cancelStartup"
	if startupOnly {
		if q.RequiredDrainPolicyVersion == 0 || q.Key != "remove:"+q.ID {
			return refused("invalid_request")
		}
		q.Operation = "remove"
	}
	if q.Create != nil {
		// Validate incoming commands, not the decoders for retained history.
		if (q.Operation == "create" || q.Operation == "restore") && !q.Create.Deterministic.Valid() {
			return refused("invalid_request")
		}
		req, err := q.Create.withSharedDirIDs()
		if err != nil {
			return refused("invalid_request")
		}
		if req.QoS != nil {
			override := req.QoS.Clone()
			owned := *req
			owned.QoS = &override
			req = &owned
		}
		q.Create = req
	}
	if r := q.Create; q.Operation == "checkpointRestore" && r != nil && r.AdoptVolumeLeases && (r.RestoreFidelity != "" || r.MinFidelity != "") {
		return refused("checkpoint_incompatible")
	}
	if !validCommand(q) {
		return refused("invalid_request")
	}
	switch q.Operation {
	case "create", "restore", "checkpointRestore", "resume", "updateNetwork",
		"capture", "refresh", "checkpointPublish", "lifetimeSet", "pause", "hibernate", "remoteHibernate", "templateSync":
		if a.selfFenced.Load() {
			return refused(AdmissionFenceNodeFenced)
		}
	}
	async := q.Create != nil && q.Create.Async
	if out, fenced := a.integrityExecutionFence(q); fenced {
		return out
	}
	if q.Operation == "info" {
		return a.routineInfo(ctx)
	}
	if q.Operation == "templateSync" {
		return a.syncTemplate(ctx, *q.TemplateSync)
	}
	if q.Operation == "templateRemove" {
		return a.removeTemplate(ctx, q.ID, "")
	}
	if q.Operation == "templateRemoveBuild" {
		return a.removeTemplate(ctx, q.ID, q.Key)
	}
	if q.Operation == "lifetimeSet" {
		out := a.executeLifetime(ctx, q)
		if out.Instance != nil {
			a.mu.Lock()
			published := *out.Instance
			published.EnvdObservation = core.EnvdObservation{}
			current, phase, err := a.journal.instance(q.ID)
			historical := out.Instance.core()
			historical.EnvdObservation = current.EnvdObservation
			if egress.ValidateCaptured(current.Egress) == nil {
				historical.Egress = current.Egress
			}
			if err == nil && phase == "ready" && sameInstanceIdentity(historical, current) && historical.CreatedAt.Equal(current.CreatedAt) {
				published.EnvdObservation = a.descriptorInstance(current).EnvdObservation
			}
			out.Instance = &published
			a.mu.Unlock()
		}
		return out
	}

	// The pin gates admission only. It must not change the durable intent
	// digest, notably for Remove replays shared with expiry and user kills.
	required := q.RequiredDrainPolicyVersion
	q.RequiredDrainPolicyVersion = 0
	if q.Operation == "pause" || hibernateSuspensionOperation(q.Operation) || q.Operation == "resume" {
		if required != 0 {
			a.mu.Lock()
			allowed := a.policy.Draining && a.policy.Version == required
			a.mu.Unlock()
			if !allowed {
				return refused("policy_version_conflict")
			}
		}
		// suspensionCommand acquires its own node-fenced operation.
		return a.suspensionCommand(ctx, q)
	}
	if q.Operation == "updateNetwork" {
		return a.executeUpdateNetwork(ctx, q)
	}
	// Extract RAM-only dynamic credentials BEFORE marshaling q into SQLite
	// intents/operations so secret bytes can never touch worker disk.
	var createDynamicCreds []egressbroker.DynamicRoute
	if q.Create != nil && len(q.Create.DynamicCredentials) > 0 {
		createDynamicCreds = q.Create.DynamicCredentials
		defer egressbroker.ClearDynamicRoutes(createDynamicCreds)
		scrubbed := *q.Create
		scrubbed.DynamicCredentials = nil
		q.Create = &scrubbed
	}
	if q.Operation == "create" {
		q.Create = q.Create.withRollout(nil)
	}
	var lazyTemplateSync *TemplateSyncRequest
	if (q.Operation == "create" || q.Operation == "restore") && q.Create != nil {
		lazyTemplateSync = q.Create.LazyTemplateSync
		q.Create = q.Create.withoutLazyTemplateSync()
	}
	encodedCommand, err := json.Marshal(q)
	if err != nil || len(encodedCommand) > 1<<20 {
		return refused("invalid_request")
	}
	var dg string
	if q.Operation == "create" || q.Operation == "restore" {
		dg = digestPayload(encodedCommand)
	}
	var volumeErr error
	if q.Create != nil && len(q.Create.Volumes) > 0 {
		_, volumeErr = ValidateVolumeMounts(q.Create.Volumes)
	}
	if q.Operation == "policy" {
		// Serialize legacy policy writes with preparation of an effective
		// stream/SIGHUP policy that might inherit this durable override.
		a.streams.policyMu.Lock()
		defer a.streams.policyMu.Unlock()
	}
	var earlyHostQoSChecked bool
	var earlyHostQoSRefusal string
recheckAdmission:
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return refused("closed")
	}
	if q.Create != nil && !allowsSharedDirs(a.sharedFSExports, q.Create.SharedDirs) {
		a.mu.Unlock()
		return refused("shared_dirs_unavailable")
	}
	if q.Create != nil && len(q.Create.Volumes) > 0 {
		if a.volumeMgr == nil {
			a.mu.Unlock()
			return refused("volumes_unavailable")
		}
		if volumeErr != nil {
			a.mu.Unlock()
			return refused("invalid_request")
		}
	}
	switch q.Operation {
	case "createResult":
		lookup := *q.CreateResult
		// A queued settlement commits off-lock. Wait for both its journal
		// outcome and the corresponding release of active/port reservations.
		if code := a.waitAdmissionLocked(ctx, command{ID: lookup.ID}); code != "" {
			a.mu.Unlock()
			return refused(code)
		}
		expected, err := lookup.Expected.withSharedDirIDs()
		if err != nil {
			a.mu.Unlock()
			return refused("invalid_request")
		}
		lookup.Expected = expected.withRollout(nil)
		out := a.createResultLocked(lookup)
		a.mu.Unlock()
		return out
	case "checkpointPublish", "checkpointInfo", "checkpointPlan", "checkpointRestore":
		a.mu.Unlock()
		return a.checkpointCommand(ctx, q)
	case "proof":
		a.mu.Unlock()
		return a.describe(ctx, true)
	case "reconcile":
		a.mu.Unlock()
		report, err := a.reconcile(ctx, q.Key)
		if err != nil {
			return response{Code: "reconciliation_unavailable", Pending: true, Reconcile: &report}
		}
		return response{Reconcile: &report}
	case "instance", "snapshot", "instances", "snapshots":
		out := a.readLocked(ctx, q)
		if q.Operation == "instances" && q.Catalog != nil && q.Catalog.Drain {
			for n := range out.Instances {
				i := &out.Instances[n]
				if i.State == "starting" && a.cancellableStartupLocked(i.ID) {
					i.State = DrainAsyncStarting
				}
			}
		}
		a.mu.Unlock()
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		return out
	case "policy":
		previous := a.tieredDemoter()
		draining := a.policy.Draining
		out := a.policyLocked(ctx, q.Policy)
		replaced := previous != nil && previous != a.tieredDemoter()
		pool := a.standbyPool
		drain := pool != nil && (draining != a.policy.Draining || out.Code == "" && a.policy.Draining)
		if drain {
			pool.pause()
		}
		a.mu.Unlock()
		if drain && a.drainStandbys() != nil && out.Code == "" {
			out = pending()
		}
		if replaced {
			previous.Stop() // A draining sweep may itself be waiting for a.mu.
		}
		return out
	}
	if len(q.Key) < 1 || len(q.Key) > 256 || strings.ContainsAny(q.Key, "\r\n\x00") {
		a.mu.Unlock()
		return refused("invalid_request")
	}
	if opts.exitInspector != nil && (a.journal.admittingIDs[q.ID] != nil || a.journal.admittingKeys[q.Key].done != nil || a.active[q.ID] || a.selfFenced.Load()) {
		a.mu.Unlock()
		return response{}
	}
	if code := a.waitAdmissionLocked(ctx, q); code != "" {
		a.mu.Unlock()
		return refused(code)
	}
	// Waiting for a batched admission may have released a.mu.
	if opts.exitRetry != nil && a.pendingExits[q.ID] != opts.exitRetry {
		// An exact DELETE already took the retry through durable admission.
		a.mu.Unlock()
		return response{}
	}
	if required != 0 && (!a.policy.Draining || a.policy.Version != required) {
		a.mu.Unlock()
		return refused("policy_version_conflict")
	}
	wasCustodyUnknown := false
	if (q.Operation == "remove" || q.Operation == "refresh" || q.Operation == "capture") && a.hasUnknownCustodyLocked(q.ID) {
		if _, ok := a.engine.(worker.FencedRemover); q.Operation != "remove" || !ok {
			a.mu.Unlock()
			return custodyPending()
		}
		wasCustodyUnknown = true
	}
	if q.Operation == "remove" && !wasCustodyUnknown && !q.startupCleanup {
		if start := a.starts.byID[q.ID]; start != nil && start.cancelled {
			a.mu.Unlock()
			return start.waitRemoval(ctx)
		}
	}
	if dg == "" {
		dg = digestPayload(encodedCommand)
	}
	removing := q.Operation == "remove" || q.Operation == "removeSnapshot"
	if wait := a.removals[q.Key]; wait != nil && wait.digest != "" && dg != wait.digest {
		a.mu.Unlock()
		return refused("operation_conflict")
	}
	var oldDigest, oldPhase string
	var oldResult []byte
	e := a.journal.reader().QueryRow("SELECT digest,phase,result FROM operations WHERE key=?", q.Key).Scan(&oldDigest, &oldPhase, &oldResult)
	if opts.exitInspector != nil && !errors.Is(e, sql.ErrNoRows) {
		// Passive discovery must not replay an earlier operation.
		a.mu.Unlock()
		return response{}
	}
	if e == nil {
		var original []byte
		if a.journal.reader().QueryRow("SELECT payload FROM intents WHERE key=?", q.Key).Scan(&original) == nil {
			accepted, valid := acceptedCommand(original, oldDigest, q)
			if !valid {
				a.mu.Unlock()
				return refused("operation_conflict")
			}
			q, encodedCommand, dg = accepted, original, oldDigest
		} else if dg != oldDigest {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if q.Create != nil && a.hasUnknownCustodyLocked(q.Create.ID) {
			// The operation result may predate a failed finalization.
			a.mu.Unlock()
			return custodyPending()
		}
		if async && q.Create.Async && (oldPhase == "done" || a.starts.byID[q.Create.ID] != nil) {
			// Replay current authority, not a historical post-boot token or
			// a post-admission failure that could be mistaken for spillover.
			out := a.readLocked(ctx, command{Operation: "instance", ID: q.Create.ID})
			a.mu.Unlock()
			return out
		}
		if oldPhase == "done" {
			var out response
			if json.Unmarshal(oldResult, &out) != nil {
				a.mu.Unlock()
				return pending()
			}
			if out.Instance != nil {
				d := a.descriptorInstance(out.Instance.core())
				out.Instance = &d
			}
			if opts.userRemove && q.Operation == "remove" && !out.Pending && out.Code == "execution_failed" {
				// v0.9.7 reboot recovery also failed the cleanup operation of
				// an interrupted async start. Trust only its settled binding;
				// preserve the historical result for internal replays.
				i, phase, payload, err := a.journal.instanceWithPayload(ctx, q.ID)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					a.mu.Unlock()
					return pending()
				}
				if i.ID == q.ID && i.State == "queued" {
					switch phase {
					case "removed":
						return a.dismissReplayLocked(ctx, q.ID, payload, response{})
					case "cancelled":
						a.mu.Unlock()
						return response{} // Already dismissed.
					}
				}
			}
			if out.Code == "" && !out.Pending {
				if q.Operation == "remove" {
					a.releaseAdmission(q.ID, "instance")
					if opts.userRemove {
						return a.dismissReplayLocked(ctx, q.ID, nil, out)
					}
				}
				if q.Operation == "removeSnapshot" {
					a.releaseAdmission(q.ID, "snapshot")
				}
			}
			if out.CleanupConfirmed && q.Create != nil {
				a.releaseAdmission(q.Create.ID, "instance")
			}
			if q.Operation == "capture" && out.Code != "" && out.CleanupConfirmed && !out.NativeStarted && out.Snapshot != nil {
				a.releaseAdmission(out.Snapshot.ID, "snapshot")
			}
			a.mu.Unlock()
			return out
		}
		if q.Operation == "restore" && ctx.Value(volumeAdoptionKey{}) != nil && oldPhase == "pending" {
			a.mu.Unlock()
			return a.resumeAdoptionStart(ctx, q)
		}
		if q.Operation != "remove" && q.Operation != "removeSnapshot" {
			var out response
			if json.Unmarshal(oldResult, &out) != nil {
				out = pending()
			}
			out.Code = "operation_pending"
			out.Pending = true
			out.NativeStarted = true
			a.mu.Unlock()
			return out
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		a.mu.Unlock()
		return pending()
	}
	if removing {
		// The durable intent or the emergency admission above authenticates
		// exact replays; they join even when the first journal write failed.
		if wait, running := a.removals[q.Key]; running {
			if wait == nil {
				wait = &removalWait{}
				a.removals[q.Key] = wait
			}
			if wait.done == nil {
				wait.done = make(chan struct{})
			}
			a.mu.Unlock()
			select {
			case <-wait.done:
				if opts.userRemove && wait.result.Code == "" && !wait.result.Pending {
					if err := a.dismissTerminalFailure(ctx, q.ID, wait.payloadSHA256); err != nil {
						return pending()
					}
				}
				return wait.result
			case <-ctx.Done():
				return pending()
			}
		}
	}
	var i core.Instance
	var s core.Snapshot
	var source core.Instance
	var restoreGuests []int
	var imported *checkpointImport
	var importedPhase string
	var phase string
	var storage core.Storage
	var validatedDynamicCreds []egressbroker.DynamicRoute
	var unexpectedExit *worker.UnexpectedExitObservation
	var exitPersisted bool
	var releaseStartupSlot, releaseTemplatePin func()
	var demand startupDemand
	related := ""
	switch q.Operation {
	case "create", "restore":
		if q.Create == nil || !a.acceptsID(q.Create.ID, false) || q.Create.TimeoutSeconds < 1 || q.Create.TimeoutSeconds > 86400 {
			a.mu.Unlock()
			return refused("invalid_request")
		}
		req := *q.Create
		if a.hasUnknownCustodyLocked(req.ID) {
			a.mu.Unlock()
			return custodyPending()
		}
		if req.ExpiresNoLaterThan.IsZero() != (req.SpawnNetworkCeiling == nil) ||
			req.SpawnNetworkCeiling != nil && (q.Operation != "create" || req.Async || req.AutoPause || req.StorageMode != "none" || len(req.DynamicCredentials) != 0) {
			a.mu.Unlock()
			return refused("invalid_request")
		}
		if req.SpawnNetworkCeiling != nil && !a.wallTime().Before(req.ExpiresNoLaterThan) {
			a.mu.Unlock()
			return refused("expired")
		}
		if a.directPeer == nil && q.Operation == "create" && !a.validLegacyPorts(req) {
			a.mu.Unlock()
			return refused("invalid_request")
		}
		awaitBuild := req.AwaitTemplateBuildID != ""
		if awaitBuild {
			if _, supported := a.engine.(templateBundleEngine); a.templateStore == nil || !supported {
				a.mu.Unlock()
				return refused("template_sync_unsupported")
			}
			if a.staticTemplates[req.TemplateID] {
				a.mu.Unlock()
				return refused("template_static_conflict")
			}
		}
		if _, supported := a.engine.(worker.SuspensionEngine); req.AutoPause && !supported {
			a.mu.Unlock()
			return refused("suspension_unsupported")
		}
		if req.StorageMode != "" && core.ValidateStorageMode(req.StorageMode, req.StorageBindingID) != nil {
			a.mu.Unlock()
			return refused("invalid_request")
		}
		if a.active[req.ID] {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, req.ID)
		}
		checks := a.admissionChecksLocked()
		allowed, targetErr := checks.checkpointTargetAllows(q)
		if targetErr != nil {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, req.ID)
		}
		if !allowed {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if a.ambiguousAdmissions[req.ID] {
			out := pending()
			out.Instance = &instanceDTO{ID: req.ID, Owner: a.owner(1), Ports: a.reservedPorts[req.ID]}
			a.mu.Unlock()
			return out
		}
		if _, p, err := a.journal.instance(req.ID); err == nil {
			a.mu.Unlock()
			if p == "cancelled" || p == "removed" {
				return refused("instance_cancelled")
			}
			return pending()
		} else if !errors.Is(err, sql.ErrNoRows) {
			a.mu.Unlock()
			return pending()
		}
		var hostQoS hostQoSSource
		if req.QoS != nil {
			if req.QoS.Exceeds(a.templateQoS(req.TemplateID)) {
				a.mu.Unlock()
				return refused("qos_exceeds_policy")
			}
			hostQoS, _ = checks.engine.(hostQoSSource)
			if hostQoS != nil && !earlyHostQoSChecked {
				a.mu.Unlock()
				earlyHostQoSRefusal = readHostQoSRefusal(hostQoS, *req.QoS)
				earlyHostQoSChecked = true
				// Check for concurrent acceptance before using the result,
				// even if the node is now full or the host policy is unavailable.
				goto recheckAdmission
			}
			if earlyHostQoSRefusal != "" {
				a.mu.Unlock()
				return refused(earlyHostQoSRefusal)
			}
		}
		if !awaitBuild && lazyTemplateSync == nil && (q.Operation == "create" || req.TemplateID != "") &&
			!a.templateReady(req.TemplateID) && !a.dynamicTemplateDirs[req.TemplateID].Evicted {
			a.mu.Unlock()
			if req.TemplateManifestSHA256 != "" {
				return refused("template_manifest_mismatch")
			}
			return refused("invalid_request")
		}
		if a.policy.Draining {
			a.mu.Unlock()
			return refused("node_draining")
		}
		if reason := a.effectiveAdmissionFenceLocked(); reason != "" {
			a.mu.Unlock()
			return refused(reason)
		}
		if a.instanceCount >= a.maxInstancesLocked() || !a.canAllocatePortsLocked(1) || async && a.starts.queued >= a.maxAsyncQueued() {
			a.mu.Unlock()
			return refused("node_capacity")
		}
		if step != nil {
			source = step.source
			restoreGuests = source.GuestPorts()
		} else if q.Operation == "restore" {
			if checks.suspensionReferences(q.ID) {
				a.mu.Unlock()
				return refused("snapshot_in_use")
			}
			var err error
			s, phase, err = a.journal.snapshot(q.ID)
			if err != nil || phase != "ready" || s.EngineRef == "" {
				a.mu.Unlock()
				return pending()
			}
			if s.Owner.NodeID != a.cfg.ID || s.Owner.Incarnation != a.Incarnation() || s.Owner.Generation == 0 {
				a.mu.Unlock()
				return refused("snapshot_owner_mismatch")
			}
			var raw []byte
			if a.journal.reader().QueryRow("SELECT payload FROM forks WHERE id=?", s.ID).Scan(&raw) != nil {
				a.mu.Unlock()
				return pending()
			}
			var dto forkDTO
			if json.Unmarshal(raw, &dto) != nil || !checks.validCapturedFork(s, dto) {
				a.mu.Unlock()
				return pending()
			}
			source = dto.core()
			restoreGuests = dto.GuestPorts
			if req.TemplateID != "" && source.TemplateID != req.TemplateID {
				a.mu.Unlock()
				return refused("snapshot_binding_mismatch")
			}
			if req.TemplateID == "" {
				req.TemplateID = source.TemplateID
			}
			if !checks.validRestoreSource(s, source) {
				a.mu.Unlock()
				return refused("snapshot_binding_mismatch")
			}
			if record, importPhase, importErr := checks.checkpointImport(s.ID); importErr == nil {
				if importPhase != "verified" {
					a.mu.Unlock()
					return pending()
				}
				imported = &record
			} else if !errors.Is(importErr, sql.ErrNoRows) {
				a.mu.Unlock()
				return pending()
			}
			if !checks.memoryVolumeRestoreAllowed(ctx, s.ID, req.ID, imported) {
				a.mu.Unlock()
				return refused("checkpoint_incompatible")
			}
			if (req.StorageMode != "" && req.StorageMode != source.StorageMode) || (req.StorageBindingID != "" && req.StorageBindingID != source.StorageBindingID) {
				a.mu.Unlock()
				return refused("snapshot_binding_mismatch")
			}
			req.StorageBindingID = source.StorageBindingID
			req.StorageMode = source.StorageMode
			req.EnvVars = source.EnvVars
			req.Metadata = source.Metadata
			related = s.ID
			if a.active[s.ID] {
				a.mu.Unlock()
				return pending()
			}
		}
		placement, compatible := source.Placement.With(req.Placement)
		if !compatible {
			a.mu.Unlock()
			return refused("snapshot_binding_mismatch")
		}
		if !req.sharedMountPathsAvailable() {
			a.mu.Unlock()
			return refused("shared_dirs_unavailable")
		}
		if a.starts.volumesReserved(req.Volumes) {
			a.mu.Unlock()
			return refused("volumes_unavailable")
		}
		var ok bool
		storage, ok = a.selectedStorage(req.StorageMode, req.StorageBindingID)
		acceptedImport := imported != nil && imported.TargetSID == req.ID
		if !ok || !acceptedImport && !a.storageAdmissionAllowed(req.StorageBindingID) {
			a.mu.Unlock()
			return refused("storage_binding_missing")
		}
		count := len(a.cfg.HTTPPorts) + 1
		if q.Operation == "restore" {
			count = len(restoreGuests)
		}
		var restoreGrantRoutes []string
		if q.Operation == "restore" {
			var routeErr error
			restoreGrantRoutes, routeErr = validateRestoreEgressRequest(req.Egress)
			if routeErr != nil {
				a.mu.Unlock()
				return refused("invalid_request")
			}
		}
		if !a.canAllocatePortsLocked(count) {
			a.mu.Unlock()
			return refused("node_capacity")
		}
		defer func() {
			egressbroker.ClearDynamicRoutes(validatedDynamicCreds)
			if releaseStartupSlot != nil {
				releaseStartupSlot()
			}
			if releaseTemplatePin != nil {
				releaseTemplatePin()
			}
		}()
		a.addForegroundCreateLocked(1)
		defer a.finishForegroundCreate()
		ceilingGen := a.egressCeilingGen
		volumeMgr := a.volumeMgr
		direct := a.directPeer != nil
		a.mu.Unlock()

		var tpl TemplateInfo
		if awaitBuild {
			// This geometry is admission-only. The exact built template must
			// prove it before native work can claim this reservation.
			tpl = TemplateInfo{TemplateID: req.TemplateID, Profile: *req.ProfileHint}
		} else {
			var pinErr error
			tpl, releaseTemplatePin, pinErr = a.ensureTemplateResidentAndPin(ctx, req.TemplateID, lazyTemplateSync)
			if pinErr != nil {
				var refusal *Error
				if errors.As(pinErr, &refusal) {
					return refused(refusal.Code)
				}
				return refused("template_unavailable")
			}
			if req.TemplateManifestSHA256 != "" && tpl.ManifestSHA256 != req.TemplateManifestSHA256 {
				return refused("template_manifest_mismatch")
			}
			if !supportsStartupVolumes(a.engine, req.TemplateID, req.Volumes) {
				return refused("volumes_unavailable")
			}
		}
		cpu := a.resources.StartupCPUDemand(tpl.Profile.CPUCount)
		// A build waiter reserves queue budget but never a physical startup
		// slot. Once eligible, it enters the same bounded native pipeline.
		if !awaitBuild && (!async || a.resources.StartupOverflow().Mode == "reject") {
			var slotErr error
			releaseStartupSlot, slotErr = a.resources.AcquireStartupSlot(ctx, cpu)
			if slotErr != nil {
				if ctx.Err() != nil {
					return refused("request_cancelled")
				}
				if errors.Is(slotErr, worker.ErrResourceUnavailable) {
					return refused("node_capacity")
				}
				return refused("closed")
			}
			if code := a.templateStartupRefusal(tpl, req.TemplateManifestSHA256); code != "" {
				return refused(code)
			}
		}
		if async && !availableVolumes(ctx, volumeMgr, req.ID, req.Volumes) {
			return refused("volumes_unavailable")
		}
		if a.checkEgressAuditPersistence(ctx) != nil {
			return refused("egress_audit_persistence_unavailable")
		}
		captured, policyErr := a.resolveEgress(ctx, req.ID, req.Egress, req.StorageMode, storage)
		if policyErr != nil || req.SpawnNetworkCeiling != nil && egress.CheckSpawnCaptured(*req.SpawnNetworkCeiling, captured) != nil {
			return refused("egress_not_permitted")
		}
		ceilingDigest := captured.CeilingDigest
		if q.Operation == "restore" {
			// Fork/restore NEVER implicitly inherits parent credential route grants.
			baseEgress, stripErr := egress.StripCredentialRoutes(source.Egress)
			if stripErr != nil {
				return refused("egress_restore_incompatible")
			}
			if a.checkEgressRestore(ctx, req.ID, baseEgress, req.StorageMode, storage) != nil {
				return refused("egress_restore_incompatible")
			}
			if len(restoreGrantRoutes) > 0 {
				var grantErr error
				captured, grantErr = egress.WithCredentialRoutes(baseEgress, restoreGrantRoutes)
				if grantErr != nil {
					return refused("invalid_request")
				}
				if a.checkEgressRestore(ctx, req.ID, captured, req.StorageMode, storage) != nil {
					return refused("egress_not_permitted")
				}
			} else {
				captured = baseEgress
			}
		}
		if len(createDynamicCreds) > 0 {
			if async && (a.egressBroker == nil || a.egressBroker.broker == nil) {
				return refused("egress_not_permitted")
			}
			var dynErr error
			validatedDynamicCreds, dynErr = egressbroker.ValidateDynamicRoutes(createDynamicCreds)
			if dynErr != nil {
				return refused("invalid_request")
			}
			captured, dynErr = egress.WithBrokerHosts(captured, egressbroker.DynamicRouteHosts(validatedDynamicCreds))
			if dynErr != nil {
				return refused("egress_not_permitted")
			}
			if a.checkEgressRestore(ctx, req.ID, captured, req.StorageMode, storage) != nil {
				return refused("egress_not_permitted")
			}
		}

		captured, q.brokerAdmission, policyErr = a.admitBrokerRoutes(captured, q.brokerAdmission)
		if policyErr != nil || acceptedImport && !slices.Equal(imported.RouteGrants, captured.CredentialRouteGrants) {
			return refused("egress_not_permitted")
		}
		if _, err := admissionBrokerSessionProjection(captured.CredentialRouteGrants, q.brokerAdmission, validatedDynamicCreds); err != nil {
			return refused("egress_not_permitted")
		}

		custodyCtx, cancelCustody := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
		savedCeiling, err := readEgressCustody(custodyCtx, checks.journal.db)
		cancelCustody()
		if err != nil {
			return refused("egress_ceiling_unavailable")
		}
		var evidence *egressPolicyEvidence
		if !savedCeiling.matches(ceilingDigest) {
			policySource, _ := checks.engine.(egressPolicySource)
			evidence = readEgressPolicy(policySource)
		}
		var hostQoSRefusal string
		if hostQoS != nil {
			hostQoSRefusal = readHostQoSRefusal(hostQoS, *req.QoS)
		}

		// Prepare request-only data off-lock. The second pass still rechecks
		// live policy and binding authority before reserving anything.
		if q.Operation == "create" && req.Deterministic == nil {
			req.EnvVars = a.effectiveEnvironment(req.TemplateID, req.EnvVars)
		}
		if q.Operation == "restore" {
			if step == nil {
				req = *req.withRollout(nil)
			}
			// Step forks and snapshot restores both carry parent metadata,
			// but direct TCP ports are selected again at reservation.
			if _, ok := req.Metadata[guestproxy.TCPPortsMetadata]; direct && ok {
				req.Metadata = maps.Clone(req.Metadata)
				delete(req.Metadata, guestproxy.TCPPortsMetadata)
			}
		}
		admissionCommand := q
		admissionCommand.AcceptedEgress = &captured
		admissionPayload, admissionErr := json.Marshal(admissionCommand)
		validAdmissionPayload := admissionErr == nil && len(admissionPayload) <= 1<<20
		var admissionDigest, accessToken string
		if validAdmissionPayload {
			admissionDigest = digestPayload(admissionPayload)
			if step != nil {
				accessToken = step.accessToken
			} else {
				accessToken = randomID()
			}
		}

		// Foreground planning already inhibits new fills. If this one blocks
		// admission, join its retirement off-lock and repeat all checks that
		// can change while we wait, including the idempotency barrier.
		canYieldFill := async && a.standbyPool != nil && a.standbyPool.hasFill()
	recheckPlannedAdmission:
		a.mu.Lock()
		if code := a.waitAdmissionLocked(ctx, q); code != "" {
			a.mu.Unlock()
			return refused(code)
		}
		var racedPhase string
		if raceErr := a.journal.reader().QueryRow("SELECT phase FROM operations WHERE key=?", q.Key).Scan(&racedPhase); raceErr == nil {
			a.mu.Unlock()
			if releaseStartupSlot != nil {
				releaseStartupSlot()
				releaseStartupSlot = nil
			}
			return a.executeWithOptions(ctx, q, opts)
		} else if !errors.Is(raceErr, sql.ErrNoRows) {
			a.mu.Unlock()
			return pending()
		}
		if a.active[req.ID] {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, req.ID)
		}
		allowed, targetErr = checks.checkpointTargetAllows(q)
		if targetErr != nil {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, req.ID)
		}
		if !allowed {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if a.ambiguousAdmissions[req.ID] {
			out := pending()
			out.Instance = &instanceDTO{ID: req.ID, Owner: a.owner(1), Ports: a.reservedPorts[req.ID]}
			a.mu.Unlock()
			return out
		}
		if _, p, err := a.journal.instance(req.ID); err == nil {
			a.mu.Unlock()
			if p == "cancelled" || p == "removed" {
				return refused("instance_cancelled")
			}
			return pending()
		} else if !errors.Is(err, sql.ErrNoRows) {
			a.mu.Unlock()
			return pending()
		}
		// Check current Stream 2 policy and the host evidence collected off-lock
		// only after excluding concurrent acceptance and before reserving capacity.
		if req.QoS != nil && req.QoS.Exceeds(a.templateQoS(req.TemplateID)) {
			a.mu.Unlock()
			return refused("qos_exceeds_policy")
		}
		if hostQoSRefusal != "" {
			a.mu.Unlock()
			return refused(hostQoSRefusal)
		}
		if a.policy.Draining {
			a.mu.Unlock()
			return refused("node_draining")
		}
		if a.instanceCount >= a.maxInstancesLocked() || !a.canAllocatePortsLocked(count) {
			a.mu.Unlock()
			return refused("node_capacity")
		}
		if !acceptedImport && !a.storageAdmissionAllowed(req.StorageBindingID) {
			a.mu.Unlock()
			return refused("storage_binding_missing")
		}
		if async {
			if !awaitBuild && releaseStartupSlot == nil && a.resources.StartupOverflow().Mode == "reject" {
				a.mu.Unlock()
				return refused("node_capacity")
			}
			demand, ok = a.asyncCapacityLocked(ctx, tpl)
			if !ok {
				a.mu.Unlock()
				if canYieldFill && demand.cpu != 0 {
					canYieldFill = false
					a.standbyPool.yieldForAsync(ctx, demand)
					goto recheckPlannedAdmission
				}
				return refused("node_capacity")
			}
			demand.hasSlot = releaseStartupSlot != nil
		} else {
			demand = a.startupDemand(tpl)
		}
		if imported != nil && imported.RestoreRequest.AdoptVolumeLeases {
			r, _ := ctx.Value(volumeAdoptionKey{}).(*volumeAdoptionReservation)
			if r == nil || r.manager != a.volumeMgr || r.id != req.ID {
				a.mu.Unlock()
				return pending()
			}
		}
		if len(req.Volumes) > 0 && (volumeMgr != a.volumeMgr || a.starts.volumesReserved(req.Volumes)) {
			a.mu.Unlock()
			return refused("volumes_unavailable")
		}
		if step != nil {
			current, err := a.rewindInstanceLocked(ctx, source.ID, false)
			same := sameInstanceIdentity(current, source)
			if err != nil || !same {
				a.mu.Unlock()
				var failure *Error
				if same && errors.As(err, &failure) {
					if failure.Pending {
						return pending()
					}
					if errors.Is(err, ErrFailed) {
						return refused(failure.Code)
					}
				}
				return refused("snapshot_binding_mismatch")
			}
			if a.hasVolumesAttached(source.ID) {
				a.mu.Unlock()
				return refused("writable_volumes_attached")
			}
			s = core.Snapshot{ID: q.ID, SourceID: source.ID, EngineRef: step.engineRef,
				AccessToken: source.AccessToken, StorageMode: source.StorageMode, StorageBindingID: source.StorageBindingID,
				Endpoint: storage.Endpoint, Bucket: storage.Bucket, Owner: source.Owner, Egress: captured, State: "ready"}
		} else if q.Operation == "restore" {
			if checks.suspensionReferences(q.ID) {
				a.mu.Unlock()
				return refused("snapshot_in_use")
			}
			if _, curPhase, err := a.journal.snapshot(q.ID); err != nil || curPhase != "ready" {
				a.mu.Unlock()
				return pending()
			}
			if a.active[s.ID] {
				a.mu.Unlock()
				return pending()
			}
		}
		// A pending-build create can skip the resident-generation proof,
		// but may not race an authority commit for that same template ID.
		if a.templatePublication != "" && a.templatePublication == req.TemplateID {
			a.mu.Unlock()
			return refused("template_unavailable")
		}
		// Legacy engines need not expose a physical pin. Do not switch
		// generations between planning and authoritative admission.
		if !awaitBuild {
			if code := a.templateStartupRefusal(tpl, req.TemplateManifestSHA256); code != "" {
				a.mu.Unlock()
				return refused(code)
			}
		}
		ceilingErr := a.checkAdmissionCeilingLocked(ctx, ceilingDigest, ceilingGen, savedCeiling, evidence)
		reason := a.effectiveAdmissionFenceLocked()
		if reason == AdmissionFenceNodeFenced || reason == AdmissionFenceBootVerify {
			a.mu.Unlock()
			return refused(reason)
		}
		if ceilingErr != nil {
			a.mu.Unlock()
			return refused("egress_ceiling_unavailable")
		}
		if reason != "" {
			a.mu.Unlock()
			return refused(reason)
		}
		// Planning dropped mu, so consult the current policy at reservation.
		if a.directPeer != nil {
			var valid bool
			restoreGuests, valid = a.directGuestPortsLocked(req, restoreGuests)
			if !valid {
				a.mu.Unlock()
				return refused("invalid_request")
			}
			count = len(restoreGuests)
		}
		ports := make([]core.PortMapping, count)
		envdIndex := sort.SearchInts(a.cfg.HTTPPorts, core.EnvdPort)
		for index := range ports {
			guest := core.EnvdPort
			if restoreGuests != nil {
				guest = restoreGuests[index]
			} else if index < envdIndex {
				guest = a.cfg.HTTPPorts[index]
			} else if index > envdIndex {
				guest = a.cfg.HTTPPorts[index-1]
			}
			ports[index].GuestPort = guest
			if a.directPeer == nil {
				ports[index].HostPort = a.freePorts[index]
			}
		}
		if q.Operation == "restore" && (source.CPUCount != tpl.Profile.CPUCount || source.MemoryMB != tpl.Profile.MemoryMB || source.DiskSizeMB != tpl.Profile.DiskSizeMB) {
			a.mu.Unlock()
			return refused("snapshot_binding_mismatch")
		}
		i = core.Instance{ID: req.ID, StorageBindingID: req.StorageBindingID, StorageMode: req.StorageMode, TemplateID: req.TemplateID, Ports: ports, CPUCount: tpl.Profile.CPUCount, MemoryMB: tpl.Profile.MemoryMB, DiskSizeMB: tpl.Profile.DiskSizeMB, Metadata: req.Metadata, EnvVars: req.EnvVars, Owner: a.owner(1), State: "starting", QoS: req.QoS}
		if q.Operation == "restore" {
			// Local forks retain the source override. Imported forks have no
			// override in their portable spec; use only the receiver's policy.
			i.QoS = source.QoS
		}
		i.Placement = placement
		if async {
			i.State = "queued"
		}
		i.AccessToken = accessToken
		if req.AutoPause {
			i.AutoPause = true
			i.AutoPauseTimeoutSeconds = req.TimeoutSeconds
			i.DisableAutoResume = req.DisableAutoResume
		}
		i.CreatedAt = time.Now().UTC()
		if req.SpawnNetworkCeiling != nil {
			i.CreatedAt = a.wallTime().UTC()
			if !i.CreatedAt.Before(req.ExpiresNoLaterThan) {
				a.mu.Unlock()
				return refused("expired")
			}
		}
		i.Egress = captured
		i.ExpiresAt = boundedLease(i.CreatedAt, req.TimeoutSeconds, req.ExpiresNoLaterThan)
		if !validAdmissionPayload {
			a.mu.Unlock()
			return refused("invalid_request")
		}
		q, encodedCommand, dg = admissionCommand, admissionPayload, admissionDigest
	case "capture", "refresh", "remove":
		var err error
		var payload []byte
		i, phase, payload, err = a.journal.instanceWithPayload(ctx, q.ID)
		if opts.exitInspector != nil && (err != nil || phase != "ready" && phase != "paused") {
			a.mu.Unlock()
			return response{}
		}
		if errors.Is(err, sql.ErrNoRows) && q.Operation == "remove" && !startupOnly && a.acceptsID(q.ID, false) {
			out := a.cancelNoEffect(q.ID, "instance", q.Key, dg, true)
			a.mu.Unlock()
			return out
		}
		if err != nil {
			a.mu.Unlock()
			if errors.Is(err, sql.ErrNoRows) {
				return refused("not_found")
			}
			return pending()
		}
		if i.Owner.NodeID != a.cfg.ID || i.Owner.Incarnation != a.Incarnation() || i.Owner.Generation == 0 {
			a.mu.Unlock()
			return refused("owner_mismatch")
		}
		if opts.exitInspector != nil {
			unexpectedExit = a.inspectUnexpectedExitLocked(ctx, opts.exitInspector, q, i, phase)
			if unexpectedExit == nil {
				a.mu.Unlock()
				return response{}
			}
			// This resident is already exclusively reserved. Fall
			// directly into the shared admission below, still holding mu.
			defer a.observeOperation(observability.OpDelete, time.Now(), &result)
			break
		}
		if q.Operation == "remove" && bindingTerminal(phase) {
			a.releaseAdmission(i.ID, "instance")
			if opts.userRemove && phase == "removed" {
				return a.dismissReplayLocked(ctx, i.ID, payload, response{})
			}
			a.mu.Unlock()
			return response{}
		}
		if q.Operation != "remove" {
			code, failed, err := a.terminalFailureRefusalCode(ctx, a.journal.reader(), i.ID, phase, i, payload)
			if err != nil {
				a.mu.Unlock()
				return pending()
			}
			if failed {
				a.mu.Unlock()
				return refused(code)
			}
			if bindingTerminal(phase) {
				a.mu.Unlock()
				return refused("not_found")
			}
		}
		if q.Operation == "remove" && q.expiry {
			if !a.instanceExpired(i) || i.AutoPause && phase == "ready" {
				a.mu.Unlock()
				return response{}
			}
			defer a.observeOperation(observability.OpDelete, time.Now(), &result)
		}
		if q.abandonedStart && (phase != "starting" || a.active[i.ID] || a.hasNativeBinding(i.ID)) {
			a.mu.Unlock()
			return pending()
		}
		if q.Operation == "remove" && !wasCustodyUnknown && phase == "queued" {
			code := "instance_cancelled"
			if q.expiry {
				code = "expired"
			}
			out := a.cancelQueuedLocked(i, code, required)
			a.mu.Unlock()
			return out
		}
		if startupOnly && (phase != "starting" || !a.cancellableStartupLocked(i.ID)) {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if q.Operation == "remove" && !wasCustodyUnknown && a.ambiguousAdmissions[i.ID] && !a.active[i.ID] {
			out := a.cancelNoEffect(i.ID, "instance", q.Key, dg, false)
			a.mu.Unlock()
			return out
		}

		if obs := a.pendingExits[i.ID]; obs != nil {
			// Native cleanup may already have consumed the receipts. Only
			// the original removal may inherit its still-held reservation.
			if q.Operation != "remove" || q.Key != "remove:"+i.ID {
				a.mu.Unlock()
				return pending()
			}
			if dg != digest(command{Operation: "remove", ID: i.ID, Key: q.Key}) {
				a.mu.Unlock()
				return refused("operation_conflict")
			}
			unexpectedExit = obs
			break
		}
		if a.active[i.ID] {
			if wasCustodyUnknown {
				a.mu.Unlock()
				return custodyPending()
			}
			if q.Operation == "remove" && !q.expiry {
				if start := a.starts.byID[i.ID]; start != nil && start.cancel != nil && start.job == nil && (phase == "starting" || phase == "ready") {
					cancelled := a.cancelStartingLocked(i, start, startupOnly)
					a.mu.Unlock()
					if !cancelled {
						return pending()
					}
					return start.waitRemoval(ctx)
				}
				a.mu.Unlock()
				a.queueCancellation(i.ID, "instance")
				return pending()
			}
			a.mu.Unlock()
			return pending()
		}
		if q.Operation == "remove" && (wasCustodyUnknown || phase == "removing" || phase == "cancelling") {
			unexpectedExit, err = a.pendingUnexpectedExit(ctx, i.ID)
			if err != nil {
				a.mu.Unlock()
				return pending()
			}
			exitPersisted = unexpectedExit != nil
		}
		if q.Operation != "remove" && (phase != "ready" || a.instanceExpired(i)) {
			a.mu.Unlock()
			return pending()
		}
		if q.Operation == "refresh" && i.StorageMode == "none" {
			a.mu.Unlock()
			return refused("storage_not_applicable")
		}
		storage = a.storageBindings[i.StorageBindingID]
		if q.Operation == "capture" {
			if a.hasVolumesAttached(i.ID) {
				a.mu.Unlock()
				return refused("writable_volumes_attached")
			}
			// A supplied owner-addressed operation ID doubles as the stable artifact ID.
			id := q.Key
			id = strings.TrimPrefix(id, "capture:")
			if !a.acceptsID(id, true) {
				var err error
				id, err = core.ExecutionIDForOperation(a.routeTag, true, q.Key)
				if err != nil {
					a.mu.Unlock()
					return refused("invalid_request")
				}
			}
			if a.active[id] {
				a.mu.Unlock()
				return pending()
			}
			if a.ambiguousAdmissions[id] {
				out := pending()
				out.Snapshot = &snapshotDTO{ID: id, SourceID: i.ID, Owner: a.owner(1)}
				a.mu.Unlock()
				return out
			}
			if _, p, err := a.journal.snapshot(id); err == nil {
				a.mu.Unlock()
				if p == "cancelled" || p == "removed" {
					return refused("snapshot_cancelled")
				}
				return pending()
			} else if !errors.Is(err, sql.ErrNoRows) {
				a.mu.Unlock()
				return pending()
			}
			if a.snapshotCount >= a.policy.MaxSnapshots {
				a.mu.Unlock()
				return refused("snapshot_capacity")
			}
			strippedEgress, stripErr := egress.StripCredentialRoutes(i.Egress)
			if stripErr != nil {
				a.mu.Unlock()
				return refused("egress_not_permitted")
			}
			s = core.Snapshot{ID: id, StorageBindingID: i.StorageBindingID, StorageMode: i.StorageMode, SourceID: i.ID, AccessToken: i.AccessToken, Endpoint: storage.Endpoint, Bucket: storage.Bucket, Owner: a.owner(1), State: "starting"}
			s.Egress = strippedEgress
			source = i
			source.Egress = strippedEgress
			related = s.ID
		}
	case "removeSnapshot":
		checks := a.admissionChecksLocked()
		if checks.suspensionReferences(q.ID) {
			a.mu.Unlock()
			return refused("snapshot_in_use")
		}
		var err error
		s, phase, err = a.journal.snapshot(q.ID)
		if errors.Is(err, sql.ErrNoRows) && a.acceptsID(q.ID, true) {
			out := a.cancelNoEffect(q.ID, "snapshot", q.Key, dg, true)
			a.mu.Unlock()
			return out
		}
		if err != nil {
			a.mu.Unlock()
			if errors.Is(err, sql.ErrNoRows) {
				return refused("not_found")
			}
			return pending()
		}
		if s.Owner.NodeID != a.cfg.ID || s.Owner.Incarnation != a.Incarnation() || s.Owner.Generation == 0 {
			a.mu.Unlock()
			return refused("snapshot_owner_mismatch")
		}
		if phase == "removed" || phase == "cancelled" {
			a.releaseAdmission(s.ID, "snapshot")
			a.mu.Unlock()
			return response{}
		}
		if a.ambiguousAdmissions[s.ID] && !a.active[s.ID] {
			out := a.cancelNoEffect(s.ID, "snapshot", q.Key, dg, false)
			a.mu.Unlock()
			return out
		}
		if a.active[s.ID] || a.restoreRefs[s.ID] > 0 {
			a.mu.Unlock()
			// A concurrent reproof must not turn unknown custody into a
			// cancellation that bypasses the retirement check below.
			if phase != "unknown" {
				a.queueCancellation(s.ID, "snapshot")
			}
			return pending()
		}
		if record, importPhase, importErr := checks.checkpointImport(s.ID); importErr == nil {
			if !a.ownsCheckpointImport(record, s.ID) || (importPhase != "accepted" && importPhase != "effect" && importPhase != "verified" && importPhase != "cancelled") {
				a.mu.Unlock()
				return pending()
			}
			imported = &record
			importedPhase = importPhase
		} else if !errors.Is(importErr, sql.ErrNoRows) {
			a.mu.Unlock()
			return pending()
		}
		if imported != nil {
			if s.EngineRef == "" {
				a.mu.Unlock()
				return pending()
			}
		} else {
			switch phase {
			case "ready", "removing", "cancelling", "starting":
			case "unknown":
				if s.ID != q.ID || !a.proveLostTemplateCaptureLocked(ctx, s, checks) {
					a.mu.Unlock()
					return pending()
				}
			default:
				a.mu.Unlock()
				return pending()
			}
			if s.EngineRef == "" {
				if phase != "starting" && phase != "removing" && phase != "cancelling" {
					a.mu.Unlock()
					return pending()
				}
				s.EngineRef = "platform-" + s.ID + ":capture"
			}
		}
	default:
		a.mu.Unlock()
		return refused("invalid_operation")
	}
	sid := i.ID
	if q.Operation == "removeSnapshot" {
		sid = s.ID
	}
	starting := q.Operation == "create" || q.Operation == "restore"
	accepted := pending()
	operationPhase := "pending"
	if async {
		operationPhase = "queued"
		accepted.NativeStarted = false
	}
	if starting {
		d := instanceWire(i)
		accepted.Instance = &d
	} else if q.Operation == "capture" {
		d := snapshotWire(s)
		accepted.Snapshot = &d
	} else if wasCustodyUnknown {
		a.latchCustodyFenceLocked(sid)
		accepted = custodyPending()
	}
	var acceptedRaw, forkRaw []byte
	stmtsOK := false
	writeAdmission := func(tx *sql.Tx) error {
		if starting && a.selfFenced.Load() {
			return context.Canceled
		}
		var err error
		switch q.Operation {
		case "create", "restore":
			err = putBinding(tx, i.ID, "instance", *accepted.Instance, i.Ports, i.State)
		case "capture":
			if err = putBinding(tx, s.ID, "snapshot", *accepted.Snapshot, nil, "starting"); err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO forks VALUES(?,?)", s.ID, forkRaw); err != nil {
				return err
			}
			// Fence the source before native freeze: a missing witness cannot prove thaw.
			_, err = tx.Exec("UPDATE bindings SET phase='capture-unknown' WHERE id=?", i.ID)
		case "refresh":
			_, err = tx.Exec("UPDATE bindings SET phase='refresh-unknown' WHERE id=?", i.ID)
		case "remove", "removeSnapshot":
			if wasCustodyUnknown {
				err = settleUnknownCustody(tx, sid)
			} else if q.Operation == "remove" && unexpectedExit == nil {
				// A notifier may have projected a fence while this admission
				// waited for the writer. Never overwrite that phase.
				_, err = tx.Exec(`UPDATE bindings SET phase='removing' WHERE id=?
					AND NOT EXISTS (SELECT 1 FROM authority WHERE key=?)`, sid, custodyUnknownKey+sid)
			} else if unexpectedExit == nil {
				_, err = tx.Exec("UPDATE bindings SET phase='removing' WHERE id=?", sid)
			}
			if err == nil && unexpectedExit != nil && !exitPersisted {
				var fenced bool
				err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", custodyUnknownKey+sid).Scan(&fenced)
				if err == nil {
					if fenced {
						err = storeUnexpectedExit(tx, sid, unexpectedExit)
					} else {
						err = recordUnexpectedExit(tx, sid, unexpectedExit)
					}
				}
			}
			if err == nil && q.Operation == "removeSnapshot" && imported != nil && importedPhase != "verified" {
				err = a.fencePendingCheckpointTarget(tx, s.ID)
			}
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO operations(key,sid,digest,phase,result) VALUES(?,?,?,?,?) ON CONFLICT(key) DO NOTHING", q.Key, sid, dg, operationPhase, acceptedRaw); err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO intents VALUES(?,?) ON CONFLICT(key) DO NOTHING", q.Key, encodedCommand)
		stmtsOK = err == nil
		return err
	}
	if starting {
		a.starts.reserve(q.Create, demand)
		a.instanceCount++
		a.reservedPorts[i.ID] = i.Ports
		if a.directPeer == nil {
			// releaseAdmission appends to the tail; keep the allocation
			// order without shifting the entire remaining port pool.
			a.freePorts = a.freePorts[len(i.Ports):]
		}
		a.publishPlacementGateLocked()
	}
	if q.Operation == "capture" {
		a.snapshotCount++
		a.reservedSnapshots[s.ID] = true
	}
	if q.Operation == "capture" || q.Operation == "refresh" || q.Operation == "remove" {
		a.invalidateDataStreamsLocked(i.ID)
	}
	a.active[sid] = true
	if related != "" {
		if q.Operation == "restore" {
			a.restoreRefs[related]++
		} else {
			a.active[related] = true
		}
	}
	j := a.journal
	commit := j.commitAdmission
	admitCh := make(chan struct{})
	if j.admittingKeys == nil {
		j.admittingKeys = make(map[string]journalAdmission)
	}
	if j.admittingIDs == nil {
		j.admittingIDs = make(map[string]chan struct{})
	}
	if starting {
		a.egressCustodyGen++
	}
	j.admittingKeys[q.Key] = journalAdmission{done: admitCh, templateID: i.TemplateID}
	j.admittingIDs[sid] = admitCh
	if q.Operation == "capture" {
		j.admittingIDs[related] = admitCh
	}
	a.mu.Unlock()
	acceptedRaw, _ = json.Marshal(accepted)
	if q.Operation == "capture" {
		forkRaw, _ = json.Marshal(forkWire(source, source.GuestPorts()))
	}
	var commitErr error
	if commit == nil {
		writeCtx := phasetrace.WithRecorder(context.Background(), phasetrace.FromContext(ctx))
		commitErr = j.batcher.Do(writeCtx, j.db, writeAdmission)
	} else {
		var tx *sql.Tx
		tx, commitErr = j.db.Begin()
		if commitErr == nil {
			commitErr = writeAdmission(tx)
			if commitErr == nil {
				commitErr = commit(tx)
			}
			if commitErr != nil {
				_ = tx.Rollback()
			}
		}
	}
	a.mu.Lock()
	if starting {
		a.egressCustodyGen++
	}
	delete(j.admittingKeys, q.Key)
	delete(j.admittingIDs, sid)
	if q.Operation == "capture" {
		delete(j.admittingIDs, related)
	}
	close(admitCh)
	op := admittedOperation{
		storage: storage, imported: imported, importedPhase: importedPhase, credentials: validatedDynamicCreds,
		related: related, phase: phase, accepted: accepted, demand: demand, unexpectedExit: unexpectedExit, wasCustodyUnknown: wasCustodyUnknown,
		userRemove: opts.userRemove,
	}
	if removing && worker.IsStorageFullError(commitErr) {
		op.unjournaledExit = unexpectedExit != nil && !exitPersisted
		if a.removals == nil {
			a.removals = make(map[string]*removalWait)
		}
		a.removals[q.Key] = &removalWait{digest: dg}
		op.writeRemovalAdmission = writeAdmission
		a.mu.Unlock()
		return a.runAdmitted(context.WithoutCancel(ctx), q, i, s, op)
	}
	if commitErr != nil {
		if a.pendingExits[sid] != nil {
			// Leave the initial emergency reservation with the reconciler.
			a.mu.Unlock()
			return pending()
		}
		if async {
			a.releaseQueuedLocked(demand)
		}
		if starting {
			a.starts.releaseVolumes(q.Create.Volumes)
		}
		a.clearActiveLocked(sid, related, q.Operation == "restore")
		if !stmtsOK {
			if wasCustodyUnknown || q.Operation == "remove" && a.hasUnknownCustodyLocked(sid) {
				a.mu.Unlock()
				return custodyPending()
			}
			if starting {
				a.releaseAdmission(i.ID, "instance")
			} else if q.Operation == "capture" {
				a.releaseAdmission(s.ID, "snapshot")
			}
			a.mu.Unlock()
			return pending()
		}
		if starting {
			a.ambiguousAdmissions[i.ID] = true
		} else if q.Operation == "capture" {
			a.ambiguousAdmissions[s.ID] = true
		}
		a.mu.Unlock()
		return accepted
	}
	if starting && a.selfFenced.Load() {
		// The writer may have crossed the fence while mu was released. No
		// worker may inherit this reservation; keep uncertain custody.
		a.starts.releaseVolumes(q.Create.Volumes)
		if async {
			a.clearActiveLocked(sid, related, q.Operation == "restore")
			a.releaseQueuedLocked(demand)
			a.cancelQueuedLocked(i, "instance_cancelled", 0)
		} else {
			a.mu.Unlock()
			a.queueCancellation(sid, "instance")
			a.mu.Lock()
			a.clearActiveLocked(sid, related, q.Operation == "restore")
		}
		a.mu.Unlock()
		return accepted
	}
	if starting {
		start := &sandboxStartup{readyCh: make(chan struct{}), expiresAt: i.ExpiresAt, volumes: slices.Clone(q.Create.Volumes)}
		a.starts.byID[sid] = start
		if async {
			job := &asyncCreate{
				trace: phasetrace.FromContext(ctx),
				id:    sid, key: q.Key, digest: dg, startupDemand: demand,
				snapshot: s, imported: imported, storage: storage,
				credentials: validatedDynamicCreds, brokerAdmission: q.brokerAdmission,
				releaseSlot: releaseStartupSlot, releaseTemplate: releaseTemplatePin,
			}
			if q.Create.AwaitTemplateBuildID != "" {
				job.build = &templateBuildWait{
					templateID: q.Create.TemplateID, buildID: q.Create.AwaitTemplateBuildID,
					profile: *q.Create.ProfileHint, manifest: q.Create.TemplateManifestSHA256,
					expiresAt: i.CreatedAt.Add(templateBuildTimeout(q.Create.TemplateBuildTimeoutSeconds)),
				}
			}
			validatedDynamicCreds, releaseStartupSlot, releaseTemplatePin = nil, nil, nil
			a.enqueueLocked(start, job)
			a.mu.Unlock()
			return response{Instance: accepted.Instance}
		}
		a.starts.beginStarting(demand)
		a.publishPlacementGateLocked()
	}
	if removing {
		delete(a.pendingExits, sid) // Admission now owns the durable retry.
		if a.removals == nil {
			a.removals = make(map[string]*removalWait)
		}
		a.removals[q.Key] = nil
	}
	a.mu.Unlock()
	return a.runAdmitted(ctx, q, i, s, op)
}

type admittedOperation struct {
	demand            startupDemand
	storage           core.Storage
	imported          *checkpointImport
	importedPhase     string
	credentials       []egressbroker.DynamicRoute
	related, phase    string
	accepted          response
	unexpectedExit    *worker.UnexpectedExitObservation
	userRemove        bool
	unjournaledExit   bool
	wasCustodyUnknown bool
	// Only a storage-full admission failure can postpone the durable removal
	// intent until after native cleanup. Settlement commits both together.
	writeRemovalAdmission func(*sql.Tx) error
}

// Both synchronous admission and the durable queued -> starting handoff own
// exactly one invocation of this native execution and settlement path.
func (a *Agent) runAdmitted(ctx context.Context, q command, i core.Instance, s core.Snapshot, op admittedOperation) response {
	storage, imported, validatedDynamicCreds := op.storage, op.imported, op.credentials
	adoptedVolumes := imported != nil && imported.RestoreRequest.AdoptVolumeLeases
	phase, accepted := op.phase, op.accepted
	j := a.journal
	sid := i.ID
	if q.Operation == "removeSnapshot" {
		sid = s.ID
	}
	starting := q.Operation == "create" || q.Operation == "restore"
	removing := q.Operation == "remove" || q.Operation == "removeSnapshot"
	if starting {
		var stop context.CancelFunc
		ctx, stop = a.withFenceCancellation(ctx)
		defer stop()
	}
	var err error
	run, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	bounded := starting && !q.Create.ExpiresNoLaterThan.IsZero()
	if bounded {
		var cancelDeadline context.CancelFunc
		run, cancelDeadline = context.WithDeadline(run, q.Create.ExpiresNoLaterThan)
		defer cancelDeadline()
	}
	if starting && !q.Create.Async {
		a.mu.Lock()
		if start := a.starts.byID[sid]; start != nil {
			start.fenceCancel = cancel
		}
		if a.selfFenced.Load() {
			cancel()
		}
		a.mu.Unlock()
	}
	out := response{}
	ref := ""
	var captureEvidence *worker.CheckpointCapture
	captureRuntimeRequired := false
	var lifecycle core.LifecycleResult
	var readyAt time.Time
	var attached, dispatched bool
	var custodyMarked bool
	var terminalLogs *diagnostics.SandboxLogs
	if starting || q.Operation == "remove" {
		run, terminalLogs = worker.WithTerminalLogCapture(run, sid, op.unexpectedExit)
	}
	switch q.Operation {
	case "create", "restore":
		if run.Err() != nil {
			err = run.Err()
			break
		}
		if q.Create.Async && a.instanceExpired(i) || bounded && !a.wallTime().Before(q.Create.ExpiresNoLaterThan) {
			err = errStartupExpired
			break
		}
		if i.Egress.HasBroker() {
			staged, sessErr := a.stageSandboxBrokerSession(i.ID, i.Egress, q.brokerAdmission, validatedDynamicCreds)
			if sessErr != nil {
				err = sessErr
				break
			}
			a.mu.Lock()
			if a.selfFenced.Load() || run.Err() != nil {
				a.mu.Unlock()
				a.abortSandboxBrokerSession(i.ID, staged)
				err = context.Canceled
				break
			}
			a.commitSandboxBrokerSession(i.ID, staged)
			a.mu.Unlock()
		}
		if len(q.Create.SharedDirs) != 0 {
			run = worker.WithSharedDirMounts(run, q.Create.SharedDirs)
		}
		if adoptedVolumes {
			r, _ := run.Value(volumeAdoptionKey{}).(*volumeAdoptionReservation)
			if q.Operation != "restore" || r == nil || r.id != i.ID || imported.TargetSID != i.ID || imported.RestoreRequest.RestoreFidelity != "" || q.Create.Async || len(q.Create.Volumes) != 0 {
				err = errors.New("invalid checkpoint volume adoption")
				break
			}
			run, err = a.adoptRelocatedVolumes(run, *imported, r.manager)
			if err != nil {
				break
			}
		} else if len(q.Create.Volumes) > 0 {
			drives, attachErr := a.AttachSandboxVolumes(run, i.ID, q.Create.Volumes)
			if attachErr != nil {
				err = attachErr
				break
			}
			attached = true
			run = worker.WithVolumeDrives(run, drives)
			// A concurrent Remove may have cancelled admission during staging.
			_, current, readErr := a.journal.instance(i.ID)
			if readErr != nil || current != "starting" || run.Err() != nil {
				err = errors.New("volume startup cancelled")
				break
			}
		}
		run = a.withPublishedTCPRanges(run)
		if q.Create.Async && a.instanceExpired(i) {
			err = errStartupExpired
			break
		}
		if run.Err() != nil || a.selfFenced.Load() {
			err = context.Canceled
			break
		}
		if q.Operation == "create" {
			dispatched = true
			lifecycle, err = a.provision(run, i, storage, q.Create, op.demand.templateIdentity)
		} else if imported != nil {
			if tier := imported.RestoreRequest.RestoreFidelity; tier == checkpointstore.FidelityRootfs || tier == checkpointstore.FidelityVolumesOnly {
				dispatched = true
				lifecycle, err = a.restoreColdCheckpoint(run, i, storage, s, *imported)
			} else if backend, ok := a.engine.(checkpointBackend); ok {
				restore, reader, openErr := a.openImportedRangeReader(run, imported)
				if openErr != nil {
					err = openErr
					break
				}
				if adoptedVolumes {
					if err = a.authorizeAdoption(restore, *imported); err != nil {
						a.finishRangeRestore(i.ID, reader, err)
						break
					}
				}
				dispatched = true
				lifecycle, err = backend.RestoreCheckpoint(a.withLaunchQoS(restore, i), i, storage, s, imported.Spec.Runtime)
				a.finishRangeRestore(i.ID, reader, err)
			} else {
				err = errors.New("checkpoint restore unsupported")
			}
		} else {
			dispatched = true
			lifecycle, err = a.engine.Restore(a.withLaunchQoS(run, i), i, storage, s)
		}
	case "capture":
		if backend, ok := a.engine.(interface {
			CaptureCheckpoint(context.Context, core.Instance, string) (worker.CheckpointCapture, error)
		}); ok {
			captureRuntimeRequired = true
			evidence, captureErr := backend.CaptureCheckpoint(run, i, s.ID)
			ref, err = evidence.Reference, captureErr
			if evidence.Runtime.EnvdSHA256 != "" {
				captureEvidence = &evidence
			}
		} else {
			ref, err = a.engine.Capture(run, i, s.ID)
		}
		if ref != "" && ref != "platform-"+s.ID+":capture" {
			ref = ""
			err = errors.New("invalid capture reference")
		}
	case "refresh":
		err = a.engine.SyncCredentials(run, i, storage)
	case "remove":
		abort := op.writeRemovalAdmission != nil
		// The worker fence may have arrived while admission waited on SQLite.
		// In that case the worker cannot be the only copy during retirement.
		if op.wasCustodyUnknown || a.hasUnknownCustody(i.ID) {
			durable := op.wasCustodyUnknown && !abort
			op.wasCustodyUnknown = true
			accepted = custodyPending()
			a.mu.Lock()
			a.latchCustodyFenceLocked(i.ID)
			a.mu.Unlock()
			if !durable {
				custodyMarked = a.writeCustodyMarker(i.ID)
				if !custodyMarked {
					if err = a.persistUnknownCustody(run, i.ID); err != nil {
						break
					}
				}
			}
			if remover, ok := a.engine.(worker.FencedRemover); ok {
				err = remover.RemoveFenced(run, i)
			} else {
				err = errors.New("engine cannot prove fenced native absence")
			}
			if err == nil {
				err = a.cleanupGuardedRemoval(run, i)
			}
			break
		}
		if a.volumeSummary(i.ID).bound {
			if abort {
				a.latchVolumeAbort(i.ID)
			} else {
				var prepared bool
				if op.unexpectedExit == nil {
					quiesce := phase == "ready"
					if phase == "suspension-pending" {
						if r, err := a.suspensionContext(run, i.ID); err == nil && r.Stage == "restored" {
							if live, err := a.engine.IsRunning(run, i); err == nil && live {
								quiesce = true
							}
						}
					}
					prepared = phase == "hibernated" || phase == "remote-hibernated" || quiesce && a.quiesceSandboxVolumes(run, i, true)
					if phase == "paused" {
						witness, ok := a.engine.(interface {
							residentVolumeSyncWitness
							ProveResidentPaused(context.Context, core.Instance) error
						})
						prepared = ok && witness.ProveResidentPaused(run, i) == nil && witness.ResidentVolumesSynced(i)
					}
				}
				set, unlock := a.lockVolumes(i.ID)
				// 'Removing' alone cannot prove quiescence after restart.
				// An unexpected exit leaves only independently detached or
				// already prepared bindings safe to publish.
				if prepared || op.unexpectedExit == nil && phase == "removing" && set.removePrepared {
					set.removePrepared = true
				} else {
					for n := range set.bindings {
						b := &set.bindings[n]
						if !b.detached && b.pending.ManifestKey == "" {
							b.abort = true
						}
					}
				}
				unlock()
			}
		}
		if a.hasUnknownCustody(i.ID) {
			// A late fence during ordinary volume preparation revokes the
			// slot-directed dispatch. The next Remove starts from the fence.
			out = custodyPending()
			err = errors.New("custody lost during removal")
			custodyMarked = a.recordUnknownCustody(sid)
			break
		}
		err = a.engine.Remove(run, i)
		if err == nil {
			err = a.cleanupRemovedInstance(run, i, volumeRelease{abort: abort}, false)
		}
	case "removeSnapshot":
		if imported != nil {
			if backend, ok := a.engine.(checkpointBackend); ok {
				err = a.proveCheckpointImportCleanup(run, backend, *imported, op.importedPhase, true)
				if err == nil {
					err = a.removeImportedCheckpointGraph(run, backend, *imported)
				}
			} else {
				err = errors.New("checkpoint graph cleanup unsupported")
			}
		} else {
			err = a.engine.RemoveSnapshot(run, s)
		}
		if err == nil {
			err = a.resources.ConfirmCacheAbsent("snapshot:"+s.ID, a.entityHome(s.ID))
		}
	}
	if starting {
		if err == nil && a.selfFenced.Load() {
			err = context.Canceled
		}
		readyAt = time.Now().UTC()
		if bounded {
			readyAt = a.wallTime().UTC()
			if err == nil && !readyAt.Before(q.Create.ExpiresNoLaterThan) {
				err = errStartupExpired
			}
		}
		// The engine has returned (or staging failed before dispatch).
		// Retained residents now belong solely to the worker ledger.
		a.endStarting(op.demand)
		if dispatched && a.hasUnknownCustody(sid) {
			out = custodyPending()
			custodyMarked = a.recordUnknownCustody(sid)
		}
	}
	if q.Operation == "capture" && err == nil && (ref == "" || (captureRuntimeRequired && captureEvidence == nil)) {
		err = errors.New("capture completion/runtime evidence unavailable")
	}
	if err != nil && !out.CustodyUnknown {
		out = response{Code: "execution_failed", Pending: true, NativeStarted: true}
		var cleanup interface{ CleanupComplete() bool }
		if errors.As(err, &cleanup) {
			out.CleanupConfirmed = cleanup.CleanupComplete()
			out.Pending = !out.CleanupConfirmed
		}
		var started interface{ NativeStarted() bool }
		if errors.As(err, &started) {
			out.NativeStarted = started.NativeStarted()
		}
		if errors.Is(err, worker.ErrStorageBusy) {
			out.Code = "storage_busy"
			if q.Operation == "refresh" {
				out.Pending = !onlyStorageBusy(err)
				out.CleanupConfirmed = false
			}
		}
		if op.wasCustodyUnknown {
			out = custodyPending()
		} else if (starting || q.Operation == "remove") && !out.CleanupConfirmed && worker.IsIndeterminateCustody(err) {
			out = custodyPending()
			custodyMarked = a.recordUnknownCustody(sid)
		}
	}
	if err != nil {
		var startupErr interface{ StartupStage() string }
		if errors.As(err, &startupErr) {
			out.StartupStage = safeStartupStage(startupErr.StartupStage())
		}
	}
	if starting && err != nil && !out.CustodyUnknown && (!dispatched || adoptedVolumes || q.Create.Async || len(q.Create.Volumes) != 0 || imported != nil && a.cfg.EnableRangeUFFDRestore) {
		if !dispatched {
			out = refused("execution_failed")
			if err == errStartupExpired {
				out.Code = "expired"
			}
		}
		if adoptedVolumes {
			// A missing native-start bit is not evidence of absence once
			// dispatch was authorized. Unknown effects keep renewing leases.
			// After a node fence the joined native teardown owns any
			// dispatched restore, even if its original call reports cleanup.
			if !dispatched || out.CleanupConfirmed && !a.selfFenced.Load() {
				cleanup, stop := context.WithTimeout(context.Background(), time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
				abortErr := a.abortAdoptedVolumes(cleanup, *imported)
				stop()
				out.VolumesAbortedSuspended = abortErr == nil
			}
			out.NativeStarted = true
			out.CleanupConfirmed, out.Pending = out.VolumesAbortedSuspended, !out.VolumesAbortedSuspended
		}
		if attached && (out.CleanupConfirmed || !out.NativeStarted) {
			if a.releaseSandboxVolumes(run, i.ID, false, !out.NativeStarted) != nil {
				out.CleanupConfirmed, out.Pending = false, true
			}
		} else if !dispatched && !adoptedVolumes && a.volumeSummary(i.ID).bound {
			out.CleanupConfirmed, out.Pending = false, true
		}
	}
	if starting && dispatched && a.selfFenced.Load() && !out.CustodyUnknown {
		out = pending()
	}
	if imported != nil && !adoptedVolumes && q.Operation == "restore" && out.CleanupConfirmed && a.releaseCheckpointPin(run, i.ID) != nil {
		a.queueCancellation(i.ID, "instance")
		out.CleanupConfirmed, out.Pending = false, true
	}
	if removing && err != nil {
		out.Pending = true
		out.CleanupConfirmed = false
	}
	// Fix canonical completion times before either durability mechanism. A
	// restart must never use admission time or grant a second TTL.
	if err == nil && starting && !out.CustodyUnknown {
		if core.ValidEnvdVersion(lifecycle.EnvdVersion) {
			i.EnvdObservation = core.EnvdObservation{Version: lifecycle.EnvdVersion, Origin: core.EnvdObservationOrigin{Owner: i.Owner, SandboxID: i.ID, OperationKey: q.Key}}
			i.AcceptEnvdObservation(i.EnvdObservation.Origin)
		}
		i.CreatedAt = readyAt
		i.ExpiresAt = boundedLease(i.CreatedAt, q.Create.TimeoutSeconds, q.Create.ExpiresNoLaterThan)
		i.State = "running"
	}
	if q.Operation == "capture" && ref == "platform-"+s.ID+":capture" {
		s.EngineRef, s.CreatedAt, s.State = ref, time.Now().UTC(), "ready"
	}
	if q.Operation == "create" || q.Operation == "restore" || q.Operation == "refresh" {
		d := instanceWire(i)
		if out.CustodyUnknown {
			d.State = "unknown"
		}
		out.Instance = &d
	}
	if q.Operation == "capture" {
		d := snapshotWire(s)
		out.Snapshot = &d
	}
	out.CaptureEvidence = captureEvidence
	out.CaptureRuntimeRequired = captureRuntimeRequired
	if out.CustodyUnknown {
		// A failed journal write or concurrent self-fence must not downgrade
		// the disposition to an ordinary, reclaimable pending response.
		accepted = out
	}
	var (
		needWitness = !out.CustodyUnknown && !op.wasCustodyUnknown && op.writeRemovalAdmission == nil && (err == nil || (q.Operation == "capture" && ref != ""))
		w           completionWitness
		witnessErr  error
		captured    *capturedCheckpoint
	)
	if needWitness {
		var preparedCapture *capturedCheckpoint
		if q.Operation == "capture" && out.CaptureEvidence != nil {
			a.mu.Lock()
			record, captureErr := a.captureRecord(s, out.CaptureEvidence)
			a.mu.Unlock()
			if captureErr != nil {
				witnessErr = captureErr
			} else {
				preparedCapture = &record
			}
		}
		if witnessErr == nil {
			w, witnessErr = a.saveCompletionWithCaptured(q, sid, i, s, out, err == nil, preparedCapture)
			captured = w.Captured
		}
	}
	if starting && out.CleanupConfirmed {
		a.mu.Lock()
		a.ambiguousAdmissions[i.ID] = true
		a.retireSandboxBrokerSession(i.ID)
		a.mu.Unlock()
	}
	if q.Operation == "capture" && ref == "" && err != nil && out.CleanupConfirmed && !out.NativeStarted {
		a.mu.Lock()
		a.ambiguousAdmissions[s.ID] = true
		a.mu.Unlock()
	}
	// Bindings use the same payload whether finalization observes a concurrent
	// cancellation or publishes ready. Only the phase and outcome depend on tx.
	finishedInstance, finishedSnapshot := out.Instance, out.Snapshot
	var bindingPayload []byte
	if starting && err == nil {
		bindingPayload, _ = json.Marshal(finishedInstance)
	} else if q.Operation == "capture" && ref == "platform-"+s.ID+":capture" {
		bindingPayload, _ = json.Marshal(finishedSnapshot)
	}
	validatedLifetime := false
	var removalPayload []byte
	finalize := func(tx *sql.Tx) error {
		if op.writeRemovalAdmission != nil {
			if err := op.writeRemovalAdmission(tx); err != nil {
				return err
			}
		}
		var dbErr error
		var currentPhase string
		if q.Operation == "remove" && err == nil {
			dbErr = tx.QueryRow("SELECT phase,payload FROM bindings WHERE id=? AND kind='instance'", sid).Scan(&currentPhase, &removalPayload)
		} else {
			dbErr = tx.QueryRow("SELECT phase FROM bindings WHERE id=?", sid).Scan(&currentPhase)
		}
		if dbErr != nil {
			return dbErr
		}
		cancelled := currentPhase == "cancelling"
		switch {
		case out.CustodyUnknown:
			// Neither a fence nor a concurrent cancellation proves that the
			// slot still belongs to the run whose registration failed.
			dbErr = settleUnknownCustody(tx, sid)
		case starting:
			// The worker latches the fence before notifying the journal.
			// In particular, don't commit an adoption over that fence.
			if dispatched && a.resources.NativeCustodyUnknown(sid) {
				out = custodyUnknownResponse(i)
				accepted = out
				dbErr = settleUnknownCustody(tx, sid)
				break
			}
			// The notifier can commit while this finalizer waits for the
			// writer. A completion witness cannot supersede that fence.
			if currentPhase == "unknown" {
				var fenced bool
				if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", custodyUnknownKey+sid).Scan(&fenced); err != nil {
					return err
				}
				if fenced {
					out = custodyUnknownResponse(i)
					accepted = out
					break
				}
			}
			if needWitness {
				if err := a.validateCompletionLifetimeInTx(tx, q, w); err != nil {
					return err
				}
				validatedLifetime = true
			}
			// The writer runs without mu. A fence can win while this
			// operation is waiting behind another SQLite transaction.
			if dispatched && a.selfFenced.Load() {
				out = pending()
				out.Instance = finishedInstance
				dbErr = markCancelling(tx, i.ID, "instance")
				break
			}
			if cancelled && q.Create.Async {
				userCancelled, readErr := startupCancelled(tx, i.ID)
				if readErr != nil {
					return readErr
				}
				if userCancelled {
					out.Code = "instance_cancelled"
				}
			}
			if err == nil {
				phase = "ready"
				if cancelled {
					phase = "cancelling"
					out = pending()
				}
				if adoptedVolumes && !cancelled {
					if dbErr = a.commitReadyAdoption(tx, *imported); dbErr != nil {
						return dbErr
					}
				}
				_, dbErr = tx.Exec("UPDATE bindings SET payload=?,phase=? WHERE id=?", bindingPayload, phase, i.ID)
				if dbErr == nil {
					_, dbErr = tx.Exec("INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", i.ID, i.ExpiresAt.UnixNano())
				}
				out.Instance = finishedInstance
			} else if out.CleanupConfirmed {
				terminal := "removed"
				if out.Code == "instance_cancelled" {
					terminal = "cancelled"
				}
				dbErr = terminalBinding(tx, i.ID, terminal)
				if dbErr == nil && q.Operation == "restore" && imported != nil && a.ownsCheckpointImport(*imported, s.ID) &&
					imported.TargetSID == i.ID && q.Key == "restore:"+imported.RestoreRequest.OperationID {
					if _, dbErr = tx.Exec("UPDATE bindings SET phase='cancelling' WHERE id=? AND phase NOT IN ('removed','cancelled')", s.ID); dbErr == nil {
						_, dbErr = tx.Exec("INSERT INTO cancellations VALUES(?,'snapshot') ON CONFLICT(id) DO NOTHING", s.ID)
					}
				}
			} else if q.Create.Async || bounded || adoptedVolumes {
				// Unknown native effects retain custody until ordinary removal
				// proves cleanup. An expired bounded boot never becomes ready.
				dbErr = markCancelling(tx, i.ID, "instance")
			}
		case q.Operation == "capture":
			if ref == "platform-"+s.ID+":capture" {
				var artifactPhase string
				if dbErr = tx.QueryRow("SELECT phase FROM bindings WHERE id=?", s.ID).Scan(&artifactPhase); dbErr != nil {
					return dbErr
				}
				phase = "ready"
				if artifactPhase == "cancelling" {
					phase = "cancelling"
					out = pending()
				}
				if cancelled {
					out = pending()
				}
				_, dbErr = tx.Exec("UPDATE bindings SET payload=?,phase=? WHERE id=?", bindingPayload, phase, s.ID)
				if dbErr == nil && captured != nil {
					dbErr = putCapturedCheckpoint(tx, s.ID, *captured)
				}
				out.Snapshot = finishedSnapshot
			} else if err != nil && out.CleanupConfirmed && !out.NativeStarted {
				dbErr = terminalBinding(tx, s.ID, "removed")
			}
			// Capture already attempted thaw. A source thaw error cannot erase a proved
			// complete artifact, and never authorizes another unverified thaw here.
			// Pre-freeze refusal (!NativeStarted && CleanupConfirmed) never touched
			// the running source or native snapshot storage, so the source stays ready.
			if dbErr == nil {
				sourcePhase := "ready"
				if err != nil && (!out.CleanupConfirmed || out.NativeStarted) {
					sourcePhase = "capture-unknown"
				}
				_, dbErr = tx.Exec("UPDATE bindings SET phase=CASE WHEN phase='cancelling' THEN phase ELSE ? END WHERE id=?", sourcePhase, i.ID)
			}
		case q.Operation == "refresh":
			if err == nil || (!out.Pending && errors.Is(err, worker.ErrStorageBusy)) {
				phase = "ready"
				if cancelled {
					phase = "cancelling"
					out = pending()
				}
				_, dbErr = tx.Exec("UPDATE bindings SET phase=? WHERE id=?", phase, i.ID)
				if err == nil {
					out.Instance = finishedInstance
				}
			}
		case removing:
			if err == nil {
				terminal := "removed"
				if op.userRemove && (op.unexpectedExit != nil || i.State == "queued") {
					terminal = "cancelled"
				}
				if op.wasCustodyUnknown {
					dbErr = settleFencedRemoval(tx, i, terminal)
				} else if i.State == "queued" {
					userCancelled, readErr := startupCancelled(tx, sid)
					if readErr != nil {
						return readErr
					}
					code := "execution_failed"
					if userCancelled {
						terminal, code = "cancelled", "instance_cancelled"
					}
					if dbErr = settleStart(tx, i, code, true); dbErr != nil {
						return dbErr
					}
				}
				if !op.wasCustodyUnknown {
					dbErr = terminalBinding(tx, sid, terminal)
				}
				if dbErr == nil {
					_, dbErr = tx.Exec("DELETE FROM deadlines WHERE id=?", sid)
				}
				if dbErr == nil && op.unexpectedExit != nil {
					if err := writeTerminalFailureTx(tx, sid, removalPayload, op.unexpectedExit, terminalLogs); err != nil {
						return err
					}
					_, dbErr = tx.Exec("DELETE FROM authority WHERE key=?", unexpectedExitKey+sid)
				}
				if dbErr == nil && q.Operation == "removeSnapshot" && imported != nil {
					_, dbErr = tx.Exec("UPDATE checkpoint_imports SET phase='cancelled' WHERE id=?", s.ID)
				}
			}
		}
		if dbErr == nil && (removing && err == nil || starting && out.CleanupConfirmed) {
			_, dbErr = tx.Exec("DELETE FROM cancellations WHERE id=?", sid)
		}
		if dbErr == nil && q.Operation == "capture" && ref == "" && err != nil && out.CleanupConfirmed && !out.NativeStarted {
			_, dbErr = tx.Exec("DELETE FROM cancellations WHERE id=?", s.ID)
		}
		final := !out.Pending
		if final && dbErr == nil {
			raw, _ := json.Marshal(out)
			_, dbErr = tx.Exec("UPDATE operations SET phase='done',result=? WHERE key=?", raw, q.Key)
			if dbErr == nil && q.Operation == "remove" {
				dbErr = settleSiblingRemoval(tx, sid, q.Key, raw)
			}
		} else if dbErr == nil {
			raw, _ := json.Marshal(out)
			// A concurrent fence may have changed the delivery to pending
			// after the adoption abort durably settled its rollback proof.
			_, dbErr = tx.Exec("UPDATE operations SET result=? WHERE key=? AND phase!='done'", raw, q.Key)
		}
		return dbErr
	}
	finalErr := witnessErr
	if op.writeRemovalAdmission != nil && err != nil {
		// Keep all journal custody for a retry if native absence was not proved.
		finalErr = err
	}
	if finalErr == nil {
		writeCtx := phasetrace.WithRecorder(context.Background(), phasetrace.FromContext(ctx))
		finalErr = j.batcher.Do(writeCtx, j.db, finalize)
		if finalErr != nil && validatedLifetime {
			// A failed ready publication must not discard the authenticated
			// completion's lifetime. Revalidate on a fresh journal cut.
			_ = a.adoptCompletionLifetime(context.Background(), q, w)
		}
	}
	if finalErr == nil && op.wasCustodyUnknown && err == nil {
		a.clearCustodyFence(sid)
	} else if out.CustodyUnknown || op.wasCustodyUnknown && custodyMarked {
		if starting {
			a.fenceCustody(sid)
		}
		a.finishCustodyPersist(sid, custodyMarked, finalErr)
	}
	// Only a committed terminal binding may publish evidence. Never include
	// the optional write in finalize's shared custody transaction.
	if finalErr == nil && (q.Operation == "remove" && err == nil || starting && err != nil && out.CleanupConfirmed) {
		a.exitSummaries.enqueue(*terminalLogs)
	}
	ready := starting && finalErr == nil && err == nil && phase == "ready" && !a.selfFenced.Load() && !a.hasUnknownCustody(sid)
	if ready {
		if q.Operation != "restore" || ctx.Value(forkEventSinkKey{}) != a.EventSink() {
			a.emitSandboxEvent(observability.EventSandboxCreated, i)
		}
		a.configureBalloon(run, i)
	}
	var retryErr error
	if op.unexpectedExit != nil {
		if finalErr == nil && !out.Pending {
			// Publish only after releasing capacity and dropping a.mu.
			defer a.reportUnexpectedExit(i, op.unexpectedExit)
		} else if op.unjournaledExit && !out.CustodyUnknown {
			// Native unlink may have freed just enough space for the retry.
			// Keep active and the removal join point until this write settles.
			fenced := op.wasCustodyUnknown || a.hasUnknownCustody(sid)
			retryErr = j.batcher.Do(context.Background(), j.db, func(tx *sql.Tx) error {
				preserveCustody := fenced
				if !preserveCustody {
					// A notifier may have projected custody while we waited
					// for SQLite. Do not take a.mu inside the writer.
					if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", custodyUnknownKey+sid).Scan(&preserveCustody); err != nil {
						return err
					}
				}
				if preserveCustody {
					return storeUnexpectedExit(tx, sid, op.unexpectedExit)
				}
				return recordUnexpectedExit(tx, sid, op.unexpectedExit)
			})
			if retryErr != nil {
				slog.Warn("unexpected exit retry not yet durable", "sandbox_id", sid, "err", retryErr)
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if starting && dispatched && a.hasUnknownCustodyLocked(sid) {
		if !out.CustodyUnknown {
			out = custodyUnknownResponse(i)
			accepted = out
		}
	} else if ready && !a.selfFenced.Load() {
		a.scheduleExpiry(i.ID, i.ExpiresAt)
	}
	if retryErr != nil {
		// Do not allow another launch/rewind between emergency attempts.
		if a.pendingExits == nil {
			a.pendingExits = make(map[string]*worker.UnexpectedExitObservation)
		}
		a.pendingExits[sid] = op.unexpectedExit
	} else {
		if op.unjournaledExit || out.CustodyUnknown {
			delete(a.pendingExits, sid)
		}
		a.clearActiveLocked(sid, op.related, q.Operation == "restore")
	}
	if starting && !q.Create.Async {
		a.finishStartupLocked(sid)
	}
	if removing {
		if wait := a.removals[q.Key]; wait != nil && wait.done != nil {
			wait.result = out
			if finalErr != nil {
				wait.result = accepted
			} else if removalPayload != nil {
				wait.payloadSHA256 = digestPayload(removalPayload)
			}
			defer close(wait.done)
		}
		delete(a.removals, q.Key)
	}
	if finalErr != nil || starting && dispatched && a.selfFenced.Load() {
		return accepted
	}
	if starting && err != nil && out.CleanupConfirmed {
		a.releaseAdmission(i.ID, "instance")
	}
	if q.Operation == "remove" && err == nil {
		a.releaseAdmission(i.ID, "instance")
		if op.unexpectedExit == nil {
			a.emitSandboxEvent(observability.EventSandboxDeleted, i)
		}
	}
	if q.Operation == "removeSnapshot" && err == nil {
		a.releaseAdmission(s.ID, "snapshot")
	}
	if q.Operation == "capture" && ref == "" && err != nil && out.CleanupConfirmed && !out.NativeStarted {
		a.releaseAdmission(s.ID, "snapshot")
	}
	if out.Instance != nil {
		d := a.descriptorInstance(out.Instance.core())
		out.Instance = &d
	}
	return out
}

// The caller holds exclusive agent removal and has proved native absence with
// RemoveFenced. Only this route may cancel an owned pending rewind on a fence.
func (a *Agent) cleanupGuardedRemoval(ctx context.Context, i core.Instance) error {
	if err := a.discardFencedVolumeOrphans(ctx, i.ID); err != nil {
		return err
	}
	return a.cleanupRemovedInstance(ctx, i, volumeRelease{abort: true, publishDetached: true}, true)
}

// Native removal (ordinary or guarded) has already proved the VM is absent.
func (a *Agent) cleanupRemovedInstance(ctx context.Context, i core.Instance, mode volumeRelease, guarded bool) error {
	a.closeRemoteRangeReader(i.ID)
	a.forgetBalloon(i.ID)
	a.retireSandboxBrokerSession(i.ID)
	abortedAdoption, err := a.releaseStoppedVolumes(ctx, i.ID, mode)
	if err = errors.Join(err, a.rewind.purgeSandbox(ctx, i.ID, guarded)); err != nil {
		return err
	}
	if err := a.removeSuspensionArtifacts(ctx, i.ID); err != nil {
		return err
	}
	// Only completed removal makes the witness and backing unreachable.
	if f, ok := a.engine.(suspensionWitnessBackend); ok {
		if err := f.ForgetSuspension(ctx, i); err != nil {
			return err
		}
	}
	if !abortedAdoption {
		return a.releaseCheckpointPin(ctx, i.ID)
	}
	return nil
}

// Either successful teardown proves the same binding absent. Leave unrelated
// operation keys and already-settled results alone.
func settleSiblingRemoval(tx *sql.Tx, sid, key string, result []byte) error {
	var sibling string
	switch key {
	case "remove:" + sid:
		sibling = "fence-remove:" + sid
	case "fence-remove:" + sid:
		sibling = "remove:" + sid
	default:
		return nil
	}
	_, err := tx.Exec("UPDATE operations SET phase='done',result=? WHERE key=? AND sid=? AND phase='pending'", result, sibling, sid)
	return err
}

// Recovery uses "unknown" for every failed snapshot proof. Only a missing
// dynamic template may be waived for retirement; the fork, optional capture
// record and native artifact must still prove the exact same local capture.
func (a *Agent) proveLostTemplateCaptureLocked(ctx context.Context, s core.Snapshot, checks *Agent) bool {
	if !a.acceptsID(s.ID, true) || s.EngineRef != "platform-"+s.ID+":capture" || s.State != "ready" {
		return false
	}
	var raw, capture []byte
	var fork forkDTO
	err := checks.journal.db.QueryRowContext(ctx, `SELECT f.payload,c.payload FROM forks f
		LEFT JOIN checkpoint_captures c ON c.id=f.id WHERE f.id=?`, s.ID).Scan(&raw, &capture)
	if err != nil || json.Unmarshal(raw, &fork) != nil || !checks.validCapturedFork(s, fork) {
		return false
	}
	source := fork.core()
	storage, ok := a.selectedStorage(s.StorageMode, s.StorageBindingID)
	if !ok || storage.Endpoint != s.Endpoint || storage.Bucket != s.Bucket ||
		!restoreSourceMatchesSnapshot(s, source) || source.Owner != s.Owner || !a.acceptsID(source.ID, false) ||
		a.staticTemplates[source.TemplateID] || a.templateReady(source.TemplateID) {
		return false
	}
	if reg, known := a.dynamicTemplateDirs[source.TemplateID]; known {
		if !a.validInstanceForTemplate(source, reg.info()) {
			return false
		}
	} else {
		// The registration itself can be lost. The journal pins the static
		// catalog, so require an independent matching non-static source
		// binding and an absent (not corrupt) registration in that case.
		var exists bool
		if a.templateStore == nil || checks.journal.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", templateKey+source.TemplateID).Scan(&exists) != nil || exists {
			return false
		}
		parent, _, err := a.journal.instanceContext(ctx, source.ID)
		if err != nil {
			return false
		}
		parent.Ports = nil
		parent.Egress, err = egress.StripCredentialRoutes(parent.Egress)
		if err != nil || !sameInstanceIdentity(parent, source) {
			return false
		}
	}
	if capture != nil {
		// In addition to the snapshot fields checked by validCapturedFork,
		// authenticate the full captured spec against this private fork.
		var record capturedCheckpoint
		if json.Unmarshal(capture, &record) != nil {
			return false
		}
		expected, err := checks.captureRecordContext(ctx, s, &record.Evidence)
		if err != nil {
			return false
		}
		encoded, err := json.Marshal(expected)
		if err != nil || !bytes.Equal(encoded, capture) {
			return false
		}
	}
	prove := checks.prepareCheckpointProof(s)
	if prove == nil {
		return false
	}
	// Keep exclusive custody without holding the agent mutex over native I/O.
	a.active[s.ID] = true
	a.mu.Unlock()
	run, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	proved := prove(run) && run.Err() == nil
	cancel()
	a.mu.Lock()
	delete(a.active, s.ID)
	return proved && !a.closed && !a.templateReady(source.TemplateID)
}

func (a *Agent) cancelNoEffect(id, kind, key, dg string, missing bool) response {
	tx, err := a.journal.db.Begin()
	if err != nil {
		return pending()
	}
	defer tx.Rollback()
	if missing {
		var value any = instanceWire(core.Instance{ID: id, Owner: a.owner(1)})
		if kind == "snapshot" {
			value = snapshotWire(core.Snapshot{ID: id, Owner: a.owner(1)})
		}
		if putBinding(tx, id, kind, value, nil, "cancelled") != nil {
			return pending()
		}
	} else {
		// Positive local no-effect or typed complete-cleanup proof retires
		// only this binding; never remove a possibly foreign native name.
		if err = terminalBinding(tx, id, "cancelled"); err != nil {
			return pending()
		}
	}
	raw, _ := json.Marshal(response{})
	if _, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET result=excluded.result,phase='done'", key, id, dg, raw, "done"); err != nil {
		return pending()
	}
	if tx.Commit() != nil {
		return pending()
	}
	a.releaseAdmission(id, kind)
	return response{}
}
func (a *Agent) expiry(ctx context.Context) {
	defer a.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var expiryCursor int64
	var expiryID, cancelCursor string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.expiryWheel.Advance(a.wallTime())
			tasks := make([]command, 0, 64)
			a.mu.Lock()
			rows, err := a.journal.reader().Query("SELECT id,expires FROM deadlines WHERE expires<=? AND (expires>? OR (expires=? AND id>?)) ORDER BY expires,id LIMIT 32", a.wallTime().UnixNano(), expiryCursor, expiryCursor, expiryID)
			found := false
			if err == nil {
				for rows.Next() {
					var id string
					var deadline int64
					if rows.Scan(&id, &deadline) == nil {
						tasks = append(tasks, command{ID: id})
						expiryCursor = deadline
						expiryID = id
						found = true
					}
				}
				rows.Close()
			}
			// Release the deadline cursor before resolving individual bindings.
			for n := range tasks {
				tasks[n] = a.expiryCommandLocked(tasks[n].ID)
			}
			if !found {
				expiryCursor = 0
				expiryID = ""
			}
			tasks, cancelCursor = a.appendCancellationsLocked(tasks, cancelCursor)

			a.mu.Unlock()
			work := make(chan command, len(tasks))
			for _, q := range tasks {
				work <- q
			}
			close(work)
			var workers sync.WaitGroup
			for range min(4, len(tasks)) {
				workers.Add(1)
				go func() {
					defer workers.Done()
					for q := range work {
						if ctx.Err() != nil {
							return
						}
						a.executeExpiryTask(ctx, q)
					}
				}()
			}
			workers.Wait()
			a.maybePruneTerminalEntities(ctx)
		}
	}
}

func (a *Agent) appendCancellationsLocked(tasks []command, cursor string) ([]command, string) {
	rows, err := a.journal.reader().Query("SELECT id,kind FROM cancellations WHERE id>? ORDER BY id LIMIT 32", cursor)
	if err != nil {
		return tasks, ""
	}
	defer rows.Close()
	var next string
	for rows.Next() {
		var id, kind string
		if rows.Scan(&id, &kind) != nil {
			continue
		}
		next = id
		// Startup, rewind and resume can revoke cancellation. Never carry
		// a stale Remove across their settlement after releasing a.mu.
		if kind == "instance" && (a.custodyUnknown[id] || a.starts.byID[id] != nil || a.fencedOps[id] != nil) {
			continue
		}
		op := "remove"
		if kind == "snapshot" {
			op = "removeSnapshot"
		}
		tasks = append(tasks, command{Operation: op, ID: id, Key: op + ":" + id})
	}
	return tasks, next
}

func markCancelling(tx *sql.Tx, id, kind string) error {
	// A concurrent finalize can retire the binding or lose proof of custody
	// while we wait for the writer. Never undo either decision.
	result, err := tx.Exec(`UPDATE bindings SET phase='cancelling' WHERE id=? AND kind=?
		AND phase NOT IN ('queued','removed','cancelled')
		AND NOT (phase='unknown' AND kind='snapshot')
		AND NOT EXISTS (SELECT 1 FROM authority WHERE key=?)`, id, kind, custodyUnknownKey+id)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("binding no longer cancellable")
	}
	_, err = tx.Exec("INSERT INTO cancellations VALUES(?,?) ON CONFLICT(id) DO NOTHING", id, kind)
	return err
}

// The writer can block behind any other admission. Never wait for it under
// a.mu or acquire a.mu while still holding the SQLite transaction.
func (a *Agent) queueCancellation(id, kind string) {
	if kind == "instance" && a.hasUnknownCustody(id) {
		return
	}
	err := a.journal.batcher.Do(context.Background(), a.journal.db, func(tx *sql.Tx) error {
		if err := markCancelling(tx, id, kind); err != nil {
			return err
		}
		if kind == "snapshot" {
			return a.fencePendingCheckpointTarget(tx, id)
		}
		return nil
	})
	if err != nil {
		slog.Warn("could not persist cancellation", "id", id, "kind", kind, "err", err)
		return
	}
	if kind == "instance" {
		a.mu.Lock()
		a.invalidateDataStreamsLocked(id)
		a.mu.Unlock()
	}
}

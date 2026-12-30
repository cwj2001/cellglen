package checkpointstore

import (
	"cmp"
	"context"
	"crypto/rand"
	"log/slog"
	"math"
	randv2 "math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"golang.org/x/sync/errgroup"
)

// MinGCGracePeriod is the minimum grace period for a destructive sweep.
const MinGCGracePeriod = 2 * immutableRefreshAge

const (
	DefaultGCGracePeriod   = 24 * time.Hour
	DefaultGCLeaseDuration = 5 * time.Minute
	DefaultGCConcurrency   = 16
	MaxGCConcurrency       = 64
)

type GCOptions struct {
	DryRun        bool
	GracePeriod   time.Duration
	LeaseDuration time.Duration
	RenewInterval time.Duration    // Zero uses a bounded fraction of LeaseDuration.
	Concurrency   int              // Zero uses DefaultGCConcurrency; capped at MaxGCConcurrency.
	Now           func() time.Time // Optional clock, which must be safe for concurrent calls.
}

type GCReport struct {
	DryRun                  bool          `json:"dryRun"`
	GracePeriod             time.Duration `json:"gracePeriod"`
	ScannedAt               time.Time     `json:"scannedAt"`
	LiveManifests           int           `json:"liveManifests"`
	PinnedManifests         int           `json:"pinnedManifests"`
	ExpiredManifests        int           `json:"expiredManifests"`
	DeletedManifests        int           `json:"deletedManifests"`
	DeletedTombstones       int           `json:"deletedTombstones"`
	ReclaimableNodePins     int           `json:"reclaimableNodePins,omitempty"`
	DeletedNodePins         int           `json:"deletedNodePins,omitempty"`
	ReclaimableArchives     int           `json:"reclaimableArchives"`
	DeletedArchives         int           `json:"deletedArchives"`
	ReclaimableSpecs        int           `json:"reclaimableSpecs"`
	DeletedSpecs            int           `json:"deletedSpecs"`
	ReclaimableRangeChunks  int           `json:"reclaimableRangeChunks,omitempty"`
	DeletedRangeChunks      int           `json:"deletedRangeChunks,omitempty"`
	ReclaimableRangeMeta    int           `json:"reclaimableRangeMeta,omitempty"`
	DeletedRangeMeta        int           `json:"deletedRangeMeta,omitempty"`
	ProtectedYoungBlobs     int           `json:"protectedYoungBlobs"`
	StaleMultipartUploads   int           `json:"staleMultipartUploads"`
	AbortedMultipartUploads int           `json:"abortedMultipartUploads"`
	ReclaimableBytes        int64         `json:"reclaimableBytes"`
	ReclaimedBytes          int64         `json:"reclaimedBytes"`
	SkippedCorruptObjects   int           `json:"skippedCorruptObjects,omitempty"`
	CorruptManifests        int           `json:"corruptManifests,omitempty"`
	BlobSweepSkipped        bool          `json:"blobSweepSkipped,omitempty"`
	LeaseRenewals           int           `json:"leaseRenewals,omitempty"`
}

func (r *GCReport) skipMalformedKey(ctx context.Context, category string) {
	r.SkippedCorruptObjects++
	slog.WarnContext(ctx, "checkpoint GC skipped malformed key", "category", category)
}

func (r *GCReport) skipCorruptObject(ctx context.Context, category string) {
	r.SkippedCorruptObjects++
	slog.WarnContext(ctx, "checkpoint GC skipped corrupt metadata", "category", category)
}

const gcLeaseName = "lease.json"

type gcLease struct {
	Holder    string    `json:"holder"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type gcBlob struct {
	key  string
	size int64
}

type gcPinRef struct {
	id, sandbox string
}

func (s *Store) readGCPin(ctx context.Context, p gcPinRef) (storedPin, error) {
	return s.readPin(ctx, s.key("pins", pinPath(p.id, p.sandbox)), p.id, p.sandbox)
}

type gcNodePin struct {
	key, nodeID, etag string
	primary           gcPinRef
}

type gcSweep struct {
	manifests, tombstones []string
	nodePins              []gcNodePin
	archives, specs       []gcBlob
	rangeChunks           []gcBlob
	rangeChunksV2         []gcBlob
	rangeMeta             []gcBlob
	uploads               []minio.ObjectMultipartInfo
}

func leaseSafetyMargin(lease time.Duration) time.Duration {
	return min(max(15*time.Second, lease/5), lease/2)
}

// RunGC completes the entire mark phase before removing any checkpoint content.
func (s *Store) RunGC(ctx context.Context, opts GCOptions) (report GCReport, err error) {
	if opts.GracePeriod < 0 || opts.LeaseDuration < 0 || opts.RenewInterval < 0 || opts.Concurrency < 0 {
		return GCReport{}, ErrInvalid
	}
	opts.GracePeriod = cmp.Or(opts.GracePeriod, DefaultGCGracePeriod)
	opts.LeaseDuration = cmp.Or(opts.LeaseDuration, DefaultGCLeaseDuration)
	if !opts.DryRun && (opts.GracePeriod < MinGCGracePeriod || opts.LeaseDuration > opts.GracePeriod/5) {
		return GCReport{}, ErrInvalid
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	workers := min(MaxGCConcurrency, cmp.Or(opts.Concurrency, DefaultGCConcurrency))
	report = GCReport{DryRun: opts.DryRun, GracePeriod: opts.GracePeriod, ScannedAt: opts.Now().UTC()}
	if opts.DryRun {
		_, err = s.markGC(ctx, workers, &report)
		return report, err
	}

	margin := leaseSafetyMargin(opts.LeaseDuration)
	leaseKey := s.key("gc", gcLeaseName)
	lease, etag, err := s.acquireGCLease(ctx, leaseKey, opts.Now, opts.LeaseDuration)
	if err != nil {
		return report, err
	}
	// Measure from the acquired lease: a slow write can consume its safety
	// window, while a successful takeover can start a new one.
	initialSafety := lease.ExpiresAt.Add(-margin)
	if !opts.Now().Before(initialSafety) {
		s.releaseGCLease(ctx, leaseKey, opts.Now, lease)
		return report, ErrGCLeaseHeld
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	guard := &gcLeaseGuard{
		lease: lease, etag: etag, margin: margin, duration: opts.LeaseDuration,
		now: opts.Now, cancelRun: cancelRun,
	}
	interval := cmp.Or(opts.RenewInterval, min(max(opts.LeaseDuration/3, 50*time.Millisecond), 30*time.Second))
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		s.renewGCLease(runCtx, guard, interval, min(interval, initialSafety.Sub(opts.Now())))
	}()
	defer func() {
		cancelRun()
		<-renewDone
		report.LeaseRenewals = guard.renewals
		if guard.lostErr != nil {
			err = guard.lostErr // Prefer lease loss to cancellation from the renewer.
		}
		s.releaseGCLease(ctx, leaseKey, opts.Now, guard.currentLease())
	}()
	plan, err := s.markGC(runCtx, workers, &report)
	if err == nil {
		check := func() error { return guard.check(runCtx) }
		if err = check(); err == nil {
			err = s.sweepGC(runCtx, plan, &report, check)
		}
	}
	return report, err
}

type gcLeaseGuard struct {
	mu        sync.Mutex
	lease     gcLease
	etag      string
	margin    time.Duration
	duration  time.Duration
	now       func() time.Time
	renewals  int
	lostErr   error
	cancelRun context.CancelFunc
}

func (g *gcLeaseGuard) currentLease() gcLease {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lease
}

func (g *gcLeaseGuard) check(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.lostErr != nil || !g.now().Before(g.lease.ExpiresAt.Add(-g.margin)) {
		return ErrGCLeaseHeld
	}
	return ctx.Err()
}

func (g *gcLeaseGuard) lose() {
	g.mu.Lock()
	g.lostErr = ErrGCLeaseHeld
	g.mu.Unlock()
	g.cancelRun()
}

func (s *Store) renewGCLease(ctx context.Context, g *gcLeaseGuard, interval, initialDelay time.Duration) {
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	key := s.key("gc", gcLeaseName)
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		g.mu.Lock()
		lease, etag := g.lease, g.etag
		g.mu.Unlock()
		stamp := g.now()
		deadline := lease.ExpiresAt.Add(-g.margin)
		remaining := deadline.Sub(stamp)
		if remaining <= 0 {
			g.lose()
			return
		}
		next := gcLease{Holder: lease.Holder, ExpiresAt: stamp.Add(g.duration).UTC()}
		renewCtx, cancel := context.WithTimeout(ctx, remaining)
		nextETag, err := s.putLifecycleJSONWithETag(renewCtx, key, next, etag)
		cancel()
		switch {
		case err == nil && validETag(nextETag):
			g.mu.Lock()
			g.lease, g.etag = next, nextETag
			g.renewals++
			g.mu.Unlock()
			deadline = next.ExpiresAt.Add(-g.margin)
		case err == ErrConflict || err == ErrCorrupt || err == nil:
			g.lose()
			return
		case ctx.Err() != nil:
			return
		default:
			slog.WarnContext(ctx, "checkpoint GC lease renewal failed", "error", err)
		}
		// Wake by the current safety deadline, even if the next normal tick
		// would be later. A stalled renewal itself shares this deadline.
		timer.Reset(min(interval, deadline.Sub(g.now())))
	}
}

func (s *Store) acquireGCLease(ctx context.Context, key string, now func() time.Time, duration time.Duration) (gcLease, string, error) {
	lease := gcLease{Holder: rand.Text(), ExpiresAt: now().Add(duration).UTC()}
	etag, err := s.putLifecycleJSONWithETag(ctx, key, lease, "")
	if err == ErrConflict {
		current, currentETag, readErr := s.readGCLease(ctx, key)
		if readErr == ErrNotFound {
			return gcLease{}, "", ErrGCLeaseHeld // The lease changed while contending for it.
		}
		if readErr != nil {
			return gcLease{}, "", readErr
		}
		stamp := now()
		if current.ExpiresAt.After(stamp) {
			return gcLease{}, "", ErrGCLeaseHeld
		}
		lease.ExpiresAt = stamp.Add(duration).UTC()
		etag, err = s.putLifecycleJSONWithETag(ctx, key, lease, currentETag)
		if err == ErrConflict {
			return gcLease{}, "", ErrGCLeaseHeld
		}
		if err != nil {
			return gcLease{}, "", err
		}
	} else if err != nil {
		return gcLease{}, "", err
	}
	if !validETag(etag) {
		return gcLease{}, "", ErrCorrupt
	}
	return lease, etag, nil
}

func (s *Store) readGCLease(ctx context.Context, key string) (gcLease, string, error) {
	var lease gcLease
	data, etag, err := s.readObjectWithETag(ctx, key, maxLifecycleBytes)
	if err != nil {
		return lease, "", err
	}
	// Takeover and release must match this GET, not a stat of a newer owner.
	etag = strings.Trim(etag, `"`) // SetMatchETag adds its own quotes.
	if !validETag(etag) || decodeStrict(data, &lease) != nil || lease.Holder == "" || lease.ExpiresAt.IsZero() {
		return gcLease{}, "", ErrCorrupt
	}
	return lease, etag, nil
}

func (s *Store) releaseGCLease(ctx context.Context, key string, now func() time.Time, lease gcLease) {
	remaining := lease.ExpiresAt.Sub(now())
	if remaining <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(remaining, 15*time.Second))
	defer cancel()
	current, etag, err := s.readGCLease(ctx, key)
	if err != nil || current.Holder != lease.Holder {
		return
	}
	// DELETE cannot fence a successor. Expire our lease with If-Match instead.
	if stamp := now().UTC(); stamp.Before(current.ExpiresAt) {
		_ = s.putLifecycleJSON(ctx, key, gcLease{Holder: lease.Holder, ExpiresAt: stamp}, etag)
	}
}

// A self-copy can preserve the ETag. Serialize the final freshness check and
// deletion against refreshes across nodes, not just Store handles.
func (s *Store) blobLease(ctx context.Context, key string, wait time.Duration) (context.Context, func(), error) {
	shard := key[len(key)-2:]                       // validated SHA-256 suffix
	leaseKey := s.key("gc", "range-"+shard+".json") // shared with v0.9.2 range writers
	lease, _, err := s.acquireGCLease(ctx, leaseKey, time.Now, DefaultGCLeaseDuration)
	if err == ErrGCLeaseHeld && wait > 0 {
		// Bound contention separately from the operations under the acquired lease.
		retryCtx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		const initial, ceiling = 50 * time.Millisecond, 500 * time.Millisecond
		for delay := initial; err == ErrGCLeaseHeld; delay = min(2*delay, ceiling) {
			low, high := max(initial, delay-delay/4), min(ceiling, delay+delay/4)
			select {
			case <-retryCtx.Done():
			case <-time.After(low + randv2.N(high-low+1)):
				lease, _, err = s.acquireGCLease(retryCtx, leaseKey, time.Now, DefaultGCLeaseDuration)
			}
			if err != nil && retryCtx.Err() != nil {
				if err := ctx.Err(); err != nil {
					return nil, nil, err
				}
				return nil, nil, ErrGCLeaseHeld
			}
		}
	}
	if err != nil {
		return nil, nil, err
	}
	held, cancel := context.WithDeadline(ctx, lease.ExpiresAt.Add(-leaseSafetyMargin(DefaultGCLeaseDuration)))
	return held, func() {
		cancel()
		s.releaseGCLease(ctx, leaseKey, time.Now, lease)
	}, nil
}

func gcReadPool(ctx context.Context, count, workers int, read func(context.Context, int) error) error {
	if count == 0 {
		return ctx.Err()
	}
	group, ctx := errgroup.WithContext(ctx)
	jobs := make(chan int)
	for range min(workers, count) {
		group.Go(func() error {
			for i := range jobs {
				if err := read(ctx, i); err != nil {
					return err
				}
			}
			return nil
		})
	}
	group.Go(func() error {
		defer close(jobs)
		for i := range count {
			select {
			case jobs <- i:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	return group.Wait()
}

func (s *Store) expiredGCTombstones(ctx context.Context, ids []string, workers int, cutoff time.Time, report *GCReport) (map[string]string, error) {
	type result struct {
		sha     string
		corrupt bool
	}
	results := make([]result, len(ids))
	if err := gcReadPool(ctx, len(ids), workers, func(ctx context.Context, i int) error {
		id := ids[i]
		data, err := s.readObject(ctx, s.key("tombstones", id+".json"), maxLifecycleBytes)
		switch err {
		case ErrNotFound:
			return nil
		case ErrCorrupt:
			results[i].corrupt = true
			return nil
		case nil:
		default:
			return err
		}
		var t Tombstone
		if decodeStrict(data, &t) != nil || t.Version != lifecycleVersion || t.ID != id ||
			!sha256Hex.MatchString(t.ManifestSHA256) || t.DeletedAt.IsZero() {
			results[i].corrupt = true
		} else if t.DeletedAt.Before(cutoff) {
			results[i].sha = t.ManifestSHA256
		}
		return nil
	}); err != nil {
		return nil, err
	}
	expired := make(map[string]string)
	for i, result := range results {
		if result.corrupt {
			report.skipCorruptObject(ctx, "tombstones")
		} else if result.sha != "" {
			expired[ids[i]] = result.sha
		}
	}
	return expired, nil
}

func (s *Store) markGC(ctx context.Context, workers int, report *GCReport) (gcSweep, error) {
	var plan gcSweep
	cutoff := report.ScannedAt.Add(-report.GracePeriod)
	objects, err := s.listCheckpointObjectsForGC(ctx, "manifests", "", report)
	if err != nil {
		return plan, err
	}
	tombstones, err := s.listCheckpointObjectsForGC(ctx, "tombstones", ".json", report)
	if err != nil {
		return plan, err
	}
	pins, primaries, err := s.listPinsForGC(ctx, report)
	if err != nil {
		return plan, err
	}
	if plan.nodePins, err = s.findOrphanedNodePins(ctx, primaries, workers, report); err != nil {
		return plan, err
	}
	tombstones = slices.DeleteFunc(tombstones, func(id string) bool { return pins[id] > 0 })
	slices.Sort(tombstones)
	expired, err := s.expiredGCTombstones(ctx, tombstones, workers, cutoff, report)
	if err != nil {
		return plan, err
	}

	type manifestRead struct {
		manifest manifest
		sha      string
		corrupt  bool
	}
	slices.Sort(objects)
	manifests := make([]manifestRead, len(objects))
	if err := gcReadPool(ctx, len(objects), workers, func(ctx context.Context, i int) error {
		m, sha, err := s.readManifest(ctx, objects[i])
		switch err {
		case ErrNotFound:
		case ErrCorrupt:
			manifests[i].corrupt = true
		case nil:
			manifests[i] = manifestRead{manifest: m, sha: sha}
		default:
			return err
		}
		return nil
	}); err != nil {
		return plan, err
	}

	archives, specs := make(map[string]struct{}), make(map[string]struct{})
	mark := func(m manifest) {
		archives[m.Archive.SHA256] = struct{}{}
		specs[m.Spec.SHA256] = struct{}{}
	}
	corruptManifest := func() {
		report.skipCorruptObject(ctx, "manifests")
		report.CorruptManifests++
		report.BlobSweepSkipped = true
	}
	for i, result := range manifests {
		id := objects[i]
		if result.sha == "" {
			// A listed manifest disappeared or was unreadable. Do not clear its
			// tombstone based on that race (unlisted orphans can still be swept).
			delete(expired, id)
			if result.corrupt {
				corruptManifest()
			}
			continue
		}
		if result.sha == expired[id] {
			report.ExpiredManifests++
			if !report.DryRun {
				plan.manifests = append(plan.manifests, id)
			}
			continue
		}
		// An expired tombstone for different bytes is not proof of deletion.
		delete(expired, id)
		m := result.manifest
		report.LiveManifests++
		if pins[id] > 0 {
			report.PinnedManifests++
		}
		mark(m)
		if m.BaseArchive != nil {
			archives[m.BaseArchive.SHA256] = struct{}{}
			if j, found := slices.BinarySearch(objects, m.ParentCheckpointID); found && manifests[j].sha != "" {
				parent := manifests[j].manifest
				mark(parent)
				if parent.Version != manifestVersionV1 || parent.Archive != *m.BaseArchive {
					corruptManifest()
				}
			}
		}
	}
	if !report.DryRun {
		for _, id := range tombstones {
			if _, dead := expired[id]; dead {
				plan.tombstones = append(plan.tombstones, id)
			}
		}
	}
	if !report.BlobSweepSkipped {
		if plan.archives, err = s.findReclaimableBlobs(ctx, "archives", cutoff, archives, &report.ReclaimableArchives, report); err != nil {
			return plan, err
		}
		if plan.specs, err = s.findReclaimableBlobs(ctx, "specs", cutoff, specs, &report.ReclaimableSpecs, report); err != nil {
			return plan, err
		}
		// Companions are keyed by the archive digest, including incremental bases.
		if plan.rangeChunks, err = s.findReclaimableBlobs(ctx, "uffd", cutoff, archives, &report.ReclaimableRangeChunks, report); err != nil {
			return plan, err
		}
		if plan.rangeChunksV2, err = s.findReclaimableBlobs(ctx, "uffd2", cutoff, archives, &report.ReclaimableRangeChunks, report); err != nil {
			return plan, err
		}
		if plan.rangeMeta, err = s.findReclaimableBlobs(ctx, "uffd-meta", cutoff, archives, &report.ReclaimableRangeMeta, report); err != nil {
			return plan, err
		}
	}
	plan.uploads, err = s.findStaleUploads(ctx, cutoff, report)
	return plan, err
}

func (s *Store) findOrphanedNodePins(ctx context.Context, primaries map[gcPinRef]int, workers int, report *GCReport) ([]gcNodePin, error) {
	prefix := s.prefix(nodePinsKind)
	type ownership struct {
		ref     gcPinRef
		nodeID  string
		corrupt bool
	}
	var owners []ownership
	var candidates []gcNodePin
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		indexPath := strings.TrimPrefix(obj.Key, prefix)
		if indexPath == nodePinIndexMarker {
			continue
		}
		node, primaryPath, _ := strings.Cut(indexPath, "/")
		id, sandbox, err := parsePinPath(primaryPath)
		if err != nil || !pinSandboxID.MatchString(node) {
			report.skipMalformedKey(ctx, nodePinsKind)
			continue
		}
		ref := gcPinRef{id, sandbox}
		slot, listed := primaries[ref]
		if !listed {
			report.ReclaimableNodePins++
			if report.DryRun {
				continue
			}
		} else if slot == 0 {
			// Read each listed primary referenced by the index just once.
			owners = append(owners, ownership{ref: ref})
			primaries[ref] = len(owners)
		}
		candidates = append(candidates, gcNodePin{key: obj.Key, nodeID: node, etag: obj.ETag, primary: ref})
	}
	if err := gcReadPool(ctx, len(owners), workers, func(ctx context.Context, i int) error {
		owner := &owners[i]
		pin, err := s.readGCPin(ctx, owner.ref)
		switch err {
		case nil:
			owner.nodeID = pin.NodeID
		case ErrCorrupt:
			owner.corrupt = true
		case ErrNotFound: // The primary disappeared after listing.
		default:
			return err
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, owner := range owners {
		if owner.corrupt {
			report.skipCorruptObject(ctx, "pins")
		}
	}
	orphans := candidates[:0]
	for _, pin := range candidates {
		if slot := primaries[pin.primary]; slot != 0 {
			owner := owners[slot-1]
			if owner.corrupt || owner.nodeID == pin.nodeID {
				continue
			}
			report.ReclaimableNodePins++
		}
		if !report.DryRun {
			orphans = append(orphans, pin)
		}
	}
	if len(orphans) == 0 {
		return nil, nil
	}
	clear(candidates[len(orphans):])
	return orphans, nil
}

func (s *Store) findReclaimableBlobs(ctx context.Context, kind string, cutoff time.Time, marked map[string]struct{}, count *int, report *GCReport) ([]gcBlob, error) {
	prefix := s.prefix(kind)
	var reclaimable []gcBlob
	for obj, err := range s.listObjects(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		sha := strings.TrimPrefix(obj.Key, prefix)
		if !sha256Hex.MatchString(sha) || obj.LastModified.IsZero() || obj.Size < 0 {
			report.skipMalformedKey(ctx, kind)
			continue
		}
		if _, live := marked[sha]; live {
			continue
		}
		if !obj.LastModified.Before(cutoff) {
			report.ProtectedYoungBlobs++
			continue
		}
		if obj.Size > math.MaxInt64-report.ReclaimableBytes {
			report.skipCorruptObject(ctx, kind)
			continue
		}
		(*count)++
		report.ReclaimableBytes += obj.Size
		if !report.DryRun {
			reclaimable = append(reclaimable, gcBlob{key: obj.Key, size: obj.Size})
		}
	}
	return reclaimable, nil
}

func (s *Store) findStaleUploads(ctx context.Context, cutoff time.Time, report *GCReport) ([]minio.ObjectMultipartInfo, error) {
	core := minio.Core{Client: s.client}
	prefix := s.prefix("")
	type marker struct{ key, uploadID string }
	var after marker
	seen := make(map[marker]struct{})
	var stale []minio.ObjectMultipartInfo
	for {
		page, err := core.ListMultipartUploads(ctx, s.config.Bucket, prefix, after.key, after.uploadID, "", 1000)
		if err != nil {
			return nil, safeError(ctx, err)
		}
		for _, upload := range page.Uploads {
			if !strings.HasPrefix(upload.Key, prefix) || upload.Key == prefix || upload.UploadID == "" || upload.Initiated.IsZero() {
				report.skipCorruptObject(ctx, "multipart")
				continue
			}
			if upload.Initiated.Before(cutoff) {
				report.StaleMultipartUploads++
				if !report.DryRun {
					stale = append(stale, upload)
				}
			}
		}
		if !page.IsTruncated {
			return stale, nil
		}
		next := marker{page.NextKeyMarker, page.NextUploadIDMarker}
		if _, repeated := seen[next]; repeated || !strings.HasPrefix(next.key, prefix) || next.key < after.key {
			return nil, ErrCorrupt
		}
		seen[next] = struct{}{}
		after = next
	}
}

func (s *Store) sweepBlob(ctx context.Context, key string, seen minio.ObjectInfo, cutoff time.Time, checkLease func() error) (bool, error) {
	if err := checkLease(); err != nil {
		return false, err
	}
	held, release, err := s.blobLease(ctx, key, 0)
	if err == ErrGCLeaseHeld {
		return false, nil // concurrent refresh
	}
	if err != nil {
		return false, err
	}
	defer release()
	current, err := s.client.StatObject(held, s.config.Bucket, key, minio.StatObjectOptions{})
	if err != nil {
		if err = safeError(held, err); err == ErrNotFound {
			return false, nil
		}
		return false, err
	}
	if !current.LastModified.Before(cutoff) || !current.LastModified.Equal(seen.LastModified) ||
		current.Size != seen.Size || current.ETag != seen.ETag || !validETag(current.ETag) {
		return false, nil
	}
	if err := checkLease(); err != nil {
		return false, err
	}
	return s.removeLifecycleObject(context.WithValue(held, gcDeleteETag{}, current.ETag), key)
}

func (s *Store) sweepGC(ctx context.Context, plan gcSweep, report *GCReport, checkLease func() error) error {
	remove := func(key string, count *int) (bool, error) {
		if err := checkLease(); err != nil {
			return false, err
		}
		removed, err := s.removeLifecycleObject(ctx, key)
		if removed {
			(*count)++
		}
		return removed, err
	}
	// Keep the tombstone until its manifest is gone, including across a crash.
	for _, id := range plan.manifests {
		if _, err := remove(s.key("manifests", id), &report.DeletedManifests); err != nil {
			return err
		}
	}
	for _, id := range plan.tombstones {
		if _, err := remove(s.key("tombstones", id+".json"), &report.DeletedTombstones); err != nil {
			return err
		}
	}
	for _, pin := range plan.nodePins {
		if err := checkLease(); err != nil {
			return err
		}
		if !validETag(pin.etag) {
			continue
		}
		// DELETE can report success for missing objects. Skip indexes that
		// already disappeared or changed since mark, retaining the listed ETag.
		info, err := s.client.StatObject(ctx, s.config.Bucket, pin.key, minio.StatObjectOptions{})
		if err != nil {
			if err = safeError(ctx, err); err == ErrNotFound {
				continue
			}
			return err
		}
		if info.ETag != pin.etag {
			continue
		}
		// The primary may have been repinned on this node since mark.
		current, err := s.readGCPin(ctx, pin.primary)
		if err == ErrCorrupt {
			report.skipCorruptObject(ctx, "pins")
			continue
		}
		if err != nil && err != ErrNotFound {
			return err
		}
		if err == ErrNotFound || current.NodeID != pin.nodeID {
			if err := checkLease(); err != nil {
				return err
			}
			removed, err := s.removeLifecycleObjectIfMatch(ctx, pin.key, pin.etag)
			if err != nil {
				return err
			}
			if removed {
				report.DeletedNodePins++
			}
		}
	}
	cutoff := report.ScannedAt.Add(-report.GracePeriod)
	for _, group := range []struct {
		blobs []gcBlob
		count *int
	}{
		{plan.archives, &report.DeletedArchives},
		{plan.specs, &report.DeletedSpecs},
		{plan.rangeChunks, &report.DeletedRangeChunks},
		{plan.rangeChunksV2, &report.DeletedRangeChunks},
		{plan.rangeMeta, &report.DeletedRangeMeta},
	} {
		for _, blob := range group.blobs {
			if err := checkLease(); err != nil {
				return err
			}
			// A publisher may have refreshed a deduplicated blob since mark.
			info, err := s.client.StatObject(ctx, s.config.Bucket, blob.key, minio.StatObjectOptions{})
			if err != nil {
				if err = safeError(ctx, err); err == ErrNotFound {
					continue
				}
				return err
			}
			if info.LastModified.IsZero() || info.Size < 0 {
				report.skipCorruptObject(ctx, "blob")
				continue
			}
			if !info.LastModified.Before(cutoff) {
				continue
			}
			removed, err := s.sweepBlob(ctx, blob.key, info, cutoff, checkLease)
			if err != nil {
				return err
			}
			if removed {
				(*group.count)++
				report.ReclaimedBytes += blob.size
			}
		}
	}
	core := minio.Core{Client: s.client}
	for _, upload := range plan.uploads {
		if err := checkLease(); err != nil {
			return err
		}
		if err := core.AbortMultipartUpload(ctx, s.config.Bucket, upload.Key, upload.UploadID); err != nil {
			if err = safeError(ctx, err); err == ErrNotFound {
				continue // The publisher already completed or aborted this upload.
			}
			return err
		}
		report.AbortedMultipartUploads++
	}
	return nil
}

package checkpointstore

import (
	"context"
	"crypto/rand"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
)

const DefaultGCGracePeriod = 24 * time.Hour
const defaultGCLeaseDuration = 5 * time.Minute

type GCOptions struct {
	DryRun        bool
	GracePeriod   time.Duration
	LeaseDuration time.Duration
	Now           func() time.Time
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
	ReclaimableArchives     int           `json:"reclaimableArchives"`
	DeletedArchives         int           `json:"deletedArchives"`
	ReclaimableSpecs        int           `json:"reclaimableSpecs"`
	DeletedSpecs            int           `json:"deletedSpecs"`
	ReclaimableRangeChunks  int           `json:"reclaimableRangeChunks,omitempty"`
	DeletedRangeChunks      int           `json:"deletedRangeChunks,omitempty"`
	ProtectedYoungBlobs     int           `json:"protectedYoungBlobs"`
	StaleMultipartUploads   int           `json:"staleMultipartUploads"`
	AbortedMultipartUploads int           `json:"abortedMultipartUploads"`
	ReclaimableBytes        int64         `json:"reclaimableBytes"`
	ReclaimedBytes          int64         `json:"reclaimedBytes"`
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

type gcSweep struct {
	manifests, tombstones []string
	archives, specs       []gcBlob
	rangeChunks           []gcBlob
	uploads               []minio.ObjectMultipartInfo
}

func leaseSafetyMargin(lease time.Duration) time.Duration {
	return min(max(15*time.Second, lease/5), lease/2)
}

// RunGC completes the entire mark phase before removing any checkpoint content.
func (s *Store) RunGC(ctx context.Context, opts GCOptions) (GCReport, error) {
	if opts.GracePeriod < 0 || opts.LeaseDuration < 0 {
		return GCReport{}, ErrInvalid
	}
	if opts.GracePeriod == 0 {
		opts.GracePeriod = DefaultGCGracePeriod
	}
	if opts.LeaseDuration == 0 {
		opts.LeaseDuration = defaultGCLeaseDuration
	}
	if !opts.DryRun && (opts.GracePeriod <= immutableRefreshAge || opts.LeaseDuration > opts.GracePeriod/5) {
		return GCReport{}, ErrInvalid
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	report := GCReport{DryRun: opts.DryRun, GracePeriod: opts.GracePeriod, ScannedAt: opts.Now().UTC()}
	var lease gcLease
	if !opts.DryRun {
		var err error
		lease, err = s.acquireGCLease(ctx, opts.Now, opts.LeaseDuration)
		if err != nil {
			return report, err
		}
		defer s.releaseGCLease(ctx, opts.Now, lease)
	}
	plan, err := s.markGC(ctx, &report)
	if err != nil || opts.DryRun {
		return report, err
	}
	deadline := lease.ExpiresAt.Add(-leaseSafetyMargin(opts.LeaseDuration))
	remaining := deadline.Sub(opts.Now())
	if remaining <= 0 {
		return report, ErrGCLeaseHeld
	}
	// Bound SDK retries too, using a relative timeout for injected clocks.
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	err = s.sweepGC(ctx, plan, &report, func() error {
		if !opts.Now().Before(deadline) {
			return ErrGCLeaseHeld
		}
		return ctx.Err()
	})
	return report, err
}

func (s *Store) acquireGCLease(ctx context.Context, now func() time.Time, duration time.Duration) (gcLease, error) {
	key := s.key("gc", gcLeaseName)
	lease := gcLease{Holder: rand.Text(), ExpiresAt: now().Add(duration).UTC()}
	if err := s.putLifecycleJSON(ctx, key, lease, ""); err != ErrConflict {
		return lease, err
	}
	current, etag, err := s.readGCLease(ctx, key)
	if err == ErrNotFound {
		return gcLease{}, ErrGCLeaseHeld // The lease changed while contending for it.
	}
	if err != nil {
		return gcLease{}, err
	}
	stamp := now()
	if current.ExpiresAt.After(stamp) {
		return gcLease{}, ErrGCLeaseHeld
	}
	lease.ExpiresAt = stamp.Add(duration).UTC()
	if err := s.putLifecycleJSON(ctx, key, lease, etag); err != nil {
		if err == ErrConflict {
			return gcLease{}, ErrGCLeaseHeld
		}
		return gcLease{}, err
	}
	return lease, nil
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

func (s *Store) releaseGCLease(ctx context.Context, now func() time.Time, lease gcLease) {
	remaining := lease.ExpiresAt.Sub(now())
	if remaining <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), min(remaining, 15*time.Second))
	defer cancel()
	key := s.key("gc", gcLeaseName)
	current, etag, err := s.readGCLease(ctx, key)
	if err != nil || current.Holder != lease.Holder {
		return
	}
	// DELETE cannot fence a successor. Expire our lease with If-Match instead.
	if stamp := now().UTC(); stamp.Before(current.ExpiresAt) {
		_ = s.putLifecycleJSON(ctx, key, gcLease{Holder: lease.Holder, ExpiresAt: stamp}, etag)
	}
}

func (s *Store) markGC(ctx context.Context, report *GCReport) (gcSweep, error) {
	var plan gcSweep
	cutoff := report.ScannedAt.Add(-report.GracePeriod)
	objects, err := s.listCheckpointObjects(ctx, "manifests", "")
	if err != nil {
		return plan, err
	}
	tombstones, err := s.listCheckpointObjects(ctx, "tombstones", ".json")
	if err != nil {
		return plan, err
	}
	pins, err := s.countPins(ctx)
	if err != nil {
		return plan, err
	}
	expired := make(map[string]string)
	for id := range tombstones {
		if pins[id] > 0 {
			continue
		}
		data, err := s.readObject(ctx, s.key("tombstones", id+".json"), maxLifecycleBytes)
		if err == ErrCorrupt || err == ErrNotFound {
			continue // Unreadable content must not authorize deletion.
		}
		if err != nil {
			return plan, err
		}
		var t Tombstone
		if decodeStrict(data, &t) == nil && t.Version == lifecycleVersion && t.ID == id && sha256Hex.MatchString(t.ManifestSHA256) && !t.DeletedAt.IsZero() && t.DeletedAt.Before(cutoff) {
			expired[id] = t.ManifestSHA256
		}
	}
	manifests := make(map[string]manifest, len(objects))
	for id := range objects {
		m, sha, err := s.readManifest(ctx, id)
		if err != nil {
			return plan, err
		}
		manifests[id] = m
		if sha != expired[id] {
			// An expired tombstone for different bytes is not proof of deletion.
			delete(expired, id)
		}
	}
	archives, specs := make(map[string]struct{}), make(map[string]struct{})
	mark := func(m manifest) {
		archives[m.Archive.SHA256] = struct{}{}
		specs[m.Spec.SHA256] = struct{}{}
	}
	for id, m := range manifests {
		if _, dead := expired[id]; dead {
			report.ExpiredManifests++
			if !report.DryRun {
				plan.manifests = append(plan.manifests, id)
			}
			continue
		}
		report.LiveManifests++
		if pins[id] > 0 {
			report.PinnedManifests++
		}
		mark(m)
		if m.BaseArchive != nil {
			archives[m.BaseArchive.SHA256] = struct{}{}
			if parent, found := manifests[m.ParentCheckpointID]; found {
				if parent.Version != manifestVersionV1 || parent.Archive != *m.BaseArchive {
					return plan, ErrCorrupt
				}
				mark(parent)
			}
		}
	}
	if !report.DryRun {
		for id := range expired {
			plan.tombstones = append(plan.tombstones, id)
		}
		sort.Strings(plan.manifests)
		sort.Strings(plan.tombstones)
	}
	if plan.archives, err = s.findReclaimableBlobs(ctx, "archives", cutoff, archives, &report.ReclaimableArchives, report); err != nil {
		return plan, err
	}
	if plan.specs, err = s.findReclaimableBlobs(ctx, "specs", cutoff, specs, &report.ReclaimableSpecs, report); err != nil {
		return plan, err
	}
	if plan.rangeChunks, err = s.findReclaimableBlobs(ctx, "uffd", cutoff, archives, &report.ReclaimableRangeChunks, report); err != nil {
		return plan, err
	}
	plan.uploads, err = s.findStaleUploads(ctx, cutoff, report)
	return plan, err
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
			return nil, ErrCorrupt
		}
		if _, live := marked[sha]; live {
			continue
		}
		if !obj.LastModified.Before(cutoff) {
			report.ProtectedYoungBlobs++
			continue
		}
		if obj.Size > math.MaxInt64-report.ReclaimableBytes {
			return nil, ErrCorrupt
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
				return nil, ErrCorrupt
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
	cutoff := report.ScannedAt.Add(-report.GracePeriod)
	for _, group := range []struct {
		blobs []gcBlob
		count *int
	}{
		{plan.archives, &report.DeletedArchives},
		{plan.specs, &report.DeletedSpecs},
		{plan.rangeChunks, &report.DeletedRangeChunks},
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
			if !info.LastModified.Before(cutoff) {
				continue
			}
			removed, err := remove(blob.key, group.count)
			if err != nil {
				return err
			}
			if removed {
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

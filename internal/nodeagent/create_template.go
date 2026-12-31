package nodeagent

import (
	"context"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

const templateBuildFailed = "template_build_failed"

func validTemplateStartup(op string, req *CreateRequest) bool {
	if sync := req.LazyTemplateSync; sync != nil {
		if (op != "create" && op != "restore" && op != "checkpointRestore") ||
			sync.TemplateID != req.TemplateID || !sync.valid() ||
			req.TemplateManifestSHA256 != "" && req.TemplateManifestSHA256 != sync.ManifestSHA256 {
			return false
		}
	}
	if req.AwaitTemplateBuildID == "" {
		return req.ProfileHint == nil && req.TemplateBuildTimeoutSeconds == 0
	}
	p := req.ProfileHint
	return op == "create" && req.Async && req.LazyTemplateSync == nil &&
		templatebuild.ValidTemplateID(req.TemplateID) && templatebuild.ValidBuildID(req.AwaitTemplateBuildID) &&
		req.TemplateBuildTimeoutSeconds >= 0 && req.TemplateBuildTimeoutSeconds <= 3600 &&
		p != nil && p.CPUCount >= 1 && p.CPUCount <= 32 && p.MemoryMB >= 128 && p.MemoryMB <= 1<<20 && p.DiskSizeMB >= 1 && p.DiskSizeMB <= 1<<20
}

// A lazy sync hint tells this node where to fetch a generation. It is not part
// of the accepted intent: a warm replay does not need to fetch anything.
func (req *CreateRequest) withoutLazyTemplateSync() *CreateRequest {
	if req.LazyTemplateSync == nil {
		return req
	}
	copy := *req
	copy.LazyTemplateSync = nil
	return &copy
}

// A worker pin protects the physical cache, not the public alias. Check the
// same generation both after waiting for a slot and at the admission commit.
func (a *Agent) templateStartupRefusal(tpl TemplateInfo, manifest string) string {
	current, exists := a.templateInfo(tpl.TemplateID)
	if manifest != "" && current.ManifestSHA256 != manifest {
		return "template_manifest_mismatch"
	}
	if !exists || !tpl.Equal(current) {
		return "template_unavailable"
	}
	return ""
}

func supportsStartupVolumes(engine worker.Engine, templateID string, mounts []VolumeAttachmentRequest) bool {
	if len(mounts) == 0 {
		return true
	}
	driver, ok := engine.(interface {
		SupportsVolumeDrives(templateID string, count int, readOnly bool) bool
	})
	var readOnly bool
	for _, mount := range mounts {
		readOnly = readOnly || mount.ReadOnly
	}
	return ok && driver.SupportsVolumeDrives(templateID, len(mounts), readOnly)
}

func templateBuildTimeout(seconds int) time.Duration {
	if seconds == 0 {
		seconds = 900
	}
	return time.Duration(seconds) * time.Second
}

type templateBuildWait struct {
	templateID, buildID, manifest string
	profile                       imagespec.Profile
	expiresAt                     time.Time
}

func (a *Agent) residentBuildHint(wait templateBuildWait) (TemplateSyncRequest, <-chan struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.templateNotify == nil {
		a.templateNotify = make(chan struct{})
	}
	reg := a.dynamicTemplateDirs[wait.templateID]
	if reg.Bundle.BuildID != wait.buildID || reg.Evicted || !a.templateReady(wait.templateID) {
		return TemplateSyncRequest{}, a.templateNotify
	}
	return reg.syncRequest(), a.templateNotify
}

// An in-flight fallback read must not postpone a locally published build.
// A read for a different catalog update continues under its original deadline.
func (a *Agent) pollTemplateBuild(ctx context.Context, wait templateBuildWait, notify <-chan struct{}) (templatebuild.BundleManifest, error) {
	poll, cancel := context.WithCancel(ctx)
	defer cancel()
	a.wg.Go(func() {
		for {
			select {
			case <-poll.Done():
				return
			case <-notify:
				hint, next := a.residentBuildHint(wait)
				if hint.BuildID != "" {
					cancel()
					return
				}
				notify = next
			}
		}
	})
	return a.templateStore.GetManifest(poll, wait.templateID, wait.buildID)
}

func (a *Agent) awaitTemplatePin(ctx context.Context, wait templateBuildWait) (func(), string, error) {
	ctx, cancel := context.WithDeadline(ctx, wait.expiresAt)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		hint, notify := a.residentBuildHint(wait)
		if hint.BuildID == "" {
			select {
			case <-ctx.Done():
				return nil, "", ctx.Err()
			case <-notify:
				continue
			case <-ticker.C:
			}
			bundle, err := a.pollTemplateBuild(ctx, wait, notify)
			if errors.Is(err, templatebuild.ErrBuildFailed) {
				return nil, "", err
			}
			if err != nil {
				continue
			}
			hint = TemplateSyncRequest{TemplateID: bundle.TemplateID, BuildID: bundle.BuildID, ManifestSHA256: bundle.ManifestSHA256, BundleSHA256: bundle.BundleSHA256}
			if hint.TemplateID != wait.templateID || hint.BuildID != wait.buildID || bundle.Profile != wait.profile || !hint.valid() {
				return nil, "", templatebuild.ErrBuildFailed
			}
		}
		if wait.manifest != "" && hint.ManifestSHA256 != wait.manifest {
			return nil, "", templatebuild.ErrBuildFailed
		}
		tpl, release, err := a.ensureTemplateResidentAndPin(ctx, wait.templateID, &hint)
		if err == nil {
			if tpl.Profile == wait.profile && ctx.Err() == nil {
				return release, tpl.ManifestSHA256, nil
			}
			if release != nil {
				release()
			}
			return nil, "", templatebuild.ErrBuildFailed
		}
		// A validated manifest isn't proof that this node can read the
		// bundle yet (or that a previous generation has finished retiring).
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-notify:
		case <-ticker.C:
		}
	}
	return nil, "", ctx.Err()
}

func (a *Agent) waitQueuedTemplate(ctx context.Context, job *asyncCreate, start *sandboxStartup) {
	build := *job.build
	release, identity, err := a.awaitTemplatePin(ctx, build)
	defer func() {
		if release != nil {
			release()
		}
	}()
	volumesOK := err == nil && supportsStartupVolumes(a.engine, build.templateID, start.volumes)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waitAdmissionLocked(ctx, command{ID: job.id}) != "" || a.starts.byID[job.id] != start || start.job != job {
		return // DELETE, expiry or Close won while waiting.
	}
	i, phase, readErr := a.journal.instance(job.id)
	if readErr != nil || phase != "queued" || i.Owner != a.owner(1) || i.ID != job.id {
		// Uncertain authority cannot authorize a launch or reuse of ports.
		a.dropQueuedLocked(job)
		return
	}
	var code string
	switch {
	case a.selfFenced.Load():
		code = "instance_cancelled"
	case a.instanceExpired(i):
		code = "expired"
	case err != nil:
		code = templateBuildFailed
	case !volumesOK:
		code = "execution_failed"
	}
	if code != "" {
		if a.cancelQueuedLocked(i, code, 0).Pending {
			a.dropQueuedLocked(job)
		}
		return
	}
	job.build, job.releaseTemplate, release = nil, release, nil
	job.templateIdentity = identity
	a.enqueueBootLocked(job)
}

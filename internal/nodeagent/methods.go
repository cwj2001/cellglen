package nodeagent

import (
	"context"
	"github.com/cwj2001/cellglen/internal/core"
	"time"
)

type serviceMethods struct {
	invoke        func(context.Context, command) (response, error)
	generate      func(bool) (string, error)
	validatedInfo bool
}

func (s *serviceMethods) Info(ctx context.Context) (NodeInfo, error) {
	r, e := s.invoke(ctx, command{Operation: "info"})
	if e != nil {
		return NodeInfo{}, e
	}
	if r.Info == nil {
		return NodeInfo{}, remoteError(pending())
	}
	if !s.validatedInfo {
		if _, err := boundLocalInfo(r); err != nil {
			return NodeInfo{}, err
		}
	}
	return *r.Info, nil
}
func (s *serviceMethods) prepare(r CreateRequest) (CreateRequest, error) {
	if r.ID == "" {
		id, e := s.generate(false)
		if e != nil {
			return r, e
		}
		r.ID = id
	}
	if r.OperationID == "" {
		r.OperationID = r.ID
	}
	return r, nil
}
func (s *serviceMethods) Create(ctx context.Context, q CreateRequest) (core.Instance, error) {
	q, e := s.prepare(q)
	if e != nil {
		return core.Instance{}, e
	}
	r, e := s.invoke(ctx, command{Operation: "create", Key: "create:" + q.OperationID, Create: &q})
	i, e := instanceResult(r, e)
	if i.ID == "" {
		i.ID = q.ID
	}
	return i, e
}
func (s *serviceMethods) CreateResult(ctx context.Context, q CreateResultRequest) (CreateResult, error) {
	r, err := s.invoke(ctx, command{Operation: "createResult", CreateResult: &q})
	if err != nil {
		return CreateResult{Acceptance: "unknown", State: "unknown"}, err
	}
	if r.CreateResult == nil || !validCreateResult(*r.CreateResult, q) || r.CreateResult.Instance != nil && r.Owner.NodeID != "" && r.CreateResult.Instance.Owner != r.Owner {
		return CreateResult{Acceptance: "unknown", State: "unknown", Code: "journal_unavailable"}, nil
	}
	d := r.CreateResult
	out := CreateResult{Acceptance: d.Acceptance, State: d.State, Code: d.Code}
	if d.Instance != nil {
		i := d.Instance.trustedCore()
		if !time.Now().Before(i.ExpiresAt) {
			return CreateResult{Acceptance: d.Acceptance, State: "gone"}, nil
		}
		out.Instance = &i
	}
	return out, nil
}
func (s *serviceMethods) RestoreSandbox(ctx context.Context, id string, q CreateRequest) (core.Instance, error) {
	q, e := s.prepare(q)
	if e != nil {
		return core.Instance{}, e
	}
	r, e := s.invoke(ctx, command{Operation: "restore", ID: id, Key: "restore:" + q.OperationID, Create: &q})
	i, e := instanceResult(r, e)
	if i.ID == "" {
		i.ID = q.ID
	}
	return i, e
}

func (s *serviceMethods) Suspend(ctx context.Context, id, level, op string) (core.Instance, error) {
	if !validSuspensionOperationID(op) || (level != "resident" && level != "hibernate" && level != "remote") {
		return core.Instance{}, remoteError(refused("invalid_request"))
	}
	operation := "pause"
	if level == "hibernate" {
		operation = "hibernate"
	}
	if level == "remote" {
		operation = "remoteHibernate"
	}
	r, err := s.invoke(ctx, command{Operation: operation, ID: id, Key: operation + ":" + id + ":" + op})
	return instanceResult(r, err)
}

func (s *serviceMethods) Resume(ctx context.Context, id, op string) (core.Instance, error) {
	if !validSuspensionOperationID(op) {
		return core.Instance{}, remoteError(refused("invalid_request"))
	}
	r, err := s.invoke(ctx, command{Operation: "resume", ID: id, Key: "resume:" + id + ":" + op})
	return instanceResult(r, err)
}
func (s *serviceMethods) Instance(ctx context.Context, id string) (core.Instance, error) {
	r, e := s.invoke(ctx, command{Operation: "instance", ID: id})
	return instanceResult(r, e)
}

// WaitReady is an opt-in instance read for connect, not a polling loop or a
// lease renewal. It follows the same owner fence as an ordinary Instance read.
func (s *serviceMethods) WaitReady(ctx context.Context, id string) (core.Instance, error) {
	r, e := s.invoke(ctx, command{Operation: "instance", ID: id, WaitReady: true})
	return instanceResult(r, e)
}
func instanceResult(r response, e error) (core.Instance, error) {
	if r.Instance != nil {
		if e != nil || r.Pending || r.Code != "" {
			return r.Instance.core(), e
		}
		return r.Instance.trustedCore(), e
	}
	if e == nil {
		e = remoteError(pending())
	}
	return core.Instance{}, e
}
func (s *serviceMethods) Instances(ctx context.Context, q CatalogRequest) (InstancePage, error) {
	r, e := s.invoke(ctx, command{Operation: "instances", Catalog: &q})
	p := InstancePage{NextCursor: r.NextCursor, Running: r.Running, Complete: r.Complete}
	for _, i := range r.Instances {
		var instance core.Instance
		if e == nil && !r.Pending && r.Code == "" {
			instance = i.trustedCore()
		} else {
			instance = i.core()
		}
		p.Items = append(p.Items, instance)
	}
	return p, e
}
func (s *serviceMethods) Capture(ctx context.Context, id, op string) (core.Snapshot, error) {
	if op == "" {
		var e error
		op, e = s.generate(true)
		if e != nil {
			return core.Snapshot{}, e
		}
	}
	r, e := s.invoke(ctx, command{Operation: "capture", ID: id, Key: "capture:" + op})
	return snapshotResult(r, e)
}
func (s *serviceMethods) Snapshot(ctx context.Context, id string) (core.Snapshot, error) {
	r, e := s.invoke(ctx, command{Operation: "snapshot", ID: id})
	return snapshotResult(r, e)
}
func snapshotResult(r response, e error) (core.Snapshot, error) {
	if r.Snapshot != nil {
		return r.Snapshot.core(), e
	}
	if e == nil {
		e = remoteError(pending())
	}
	return core.Snapshot{}, e
}
func (s *serviceMethods) Snapshots(ctx context.Context, q CatalogRequest) (SnapshotPage, error) {
	r, e := s.invoke(ctx, command{Operation: "snapshots", Catalog: &q})
	p := SnapshotPage{NextCursor: r.NextCursor, Complete: r.Complete}
	for _, i := range r.Snapshots {
		p.Items = append(p.Items, i.core())
	}
	return p, e
}
func (c *Client) AttachSandboxVolume(ctx context.Context, req LiveVolumeAttachRequest) (SandboxVolumeAttachment, error) {
	r, err := c.call(ctx, command{Operation: volumeAttachOperation, ID: req.SandboxID,
		VolumeID: req.VolumeID, VolumeMountPath: req.MountPath, VolumeReadOnly: req.ReadOnly})
	if err != nil {
		return SandboxVolumeAttachment{}, err
	}
	return *r.Volume, nil
}

func (c *Client) DetachSandboxVolume(ctx context.Context, req LiveVolumeDetachRequest) error {
	_, err := c.call(ctx, command{Operation: volumeDetachOperation, ID: req.SandboxID, VolumeID: req.VolumeID})
	return err
}

func (c *Client) ListSandboxVolumes(ctx context.Context, id string) ([]SandboxVolumeAttachment, error) {
	r, err := c.call(ctx, command{Operation: volumeListOperation, ID: id})
	if err != nil {
		return nil, err
	}
	return *r.Volumes, nil
}

type dismissFailureKey struct{}

// WithInternalRemove marks controller cleanup that must not dismiss a failure.
func WithInternalRemove(ctx context.Context) context.Context {
	return context.WithValue(ctx, dismissFailureKey{}, false)
}

func (s *serviceMethods) Remove(ctx context.Context, id string) error {
	if ctx.Value(dismissFailureKey{}) == nil {
		ctx = context.WithValue(ctx, dismissFailureKey{}, true)
	}
	_, e := s.invoke(ctx, command{Operation: "remove", ID: id, Key: "remove:" + id})
	return e
}
func (s *serviceMethods) SyncTemplate(ctx context.Context, q TemplateSyncRequest) (TemplateInfo, error) {
	r, err := s.invoke(ctx, command{Operation: "templateSync", TemplateSync: &q})
	if err != nil {
		return TemplateInfo{}, err
	}
	if r.Template == nil || r.Template.TemplateID != q.TemplateID || r.Template.ManifestSHA256 != q.ManifestSHA256 ||
		!r.Template.Ready || r.Template.Profile.CPUCount < 1 || r.Template.Profile.MemoryMB < 1 || r.Template.Profile.DiskSizeMB < 1 {
		return TemplateInfo{}, &Error{Code: "response_uncertain", Pending: true, Started: true}
	}
	return *r.Template, nil
}

func (s *serviceMethods) RemoveTemplate(ctx context.Context, id string) error {
	_, err := s.invoke(ctx, command{Operation: "templateRemove", ID: id})
	return err
}

func (s *serviceMethods) RemoveTemplateBuild(ctx context.Context, id, buildID string) error {
	_, err := s.invoke(ctx, command{Operation: "templateRemoveBuild", ID: id, Key: buildID})
	return err
}

func (s *serviceMethods) RemoveSnapshot(ctx context.Context, id string) error {
	_, e := s.invoke(ctx, command{Operation: "removeSnapshot", ID: id, Key: "removeSnapshot:" + id})
	return e
}
func (s *serviceMethods) RefreshStorage(ctx context.Context, id, op string) (core.Instance, error) {
	if op == "" {
		op = randomID()
	}
	r, e := s.invoke(ctx, command{Operation: "refresh", ID: id, Key: "refresh:" + id + ":" + op})
	return instanceResult(r, e)
}

func (s *serviceMethods) SetTimeout(ctx context.Context, q TimeoutRequest) (core.Instance, error) {
	r, err := s.invoke(ctx, command{Operation: "lifetimeSet", ID: q.ID, Key: "lifetimeSet:" + q.ID + ":" + q.OperationID, Timeout: &q})
	if err == nil && !validLifetimeResponse(q, r) {
		return core.Instance{}, &Error{Code: "response_uncertain", Pending: true, Started: true}
	}
	return instanceResult(r, err)
}
func (s *serviceMethods) UpdateNetwork(ctx context.Context, q UpdateNetworkRequest) (core.Instance, error) {
	if q.OperationID == "" {
		q.OperationID = randomID()
	}
	r, err := s.invoke(ctx, command{Operation: "updateNetwork", ID: q.ID, Key: "updateNetwork:" + q.ID + ":" + q.OperationID, UpdateNetwork: &q})
	return instanceResult(r, err)
}
func (s *serviceMethods) ApplyPolicy(ctx context.Context, q NodePolicy) error {
	_, e := s.invoke(ctx, command{Operation: "policy", Policy: &q})
	return e
}

func (s *serviceMethods) proveQuiescent(ctx context.Context) (NodeInfo, error) {
	r, e := s.invoke(ctx, command{Operation: "proof"})
	if e != nil {
		return NodeInfo{}, e
	}
	if r.Info == nil {
		return NodeInfo{}, remoteError(pending())
	}
	return *r.Info, nil
}
func ProveQuiescent(ctx context.Context, s Service) (NodeInfo, error) {
	if proof, ok := s.(interface {
		proveQuiescent(context.Context) (NodeInfo, error)
	}); ok {
		return proof.proveQuiescent(ctx)
	}
	return NodeInfo{}, &Error{Code: "proof_unavailable", Pending: true}
}

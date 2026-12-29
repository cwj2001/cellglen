package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/volumes"
)

// VolumeLeaseRequest is the node's restricted catalog protocol. The controller
// supplies the clock; a node may ask for a duration, never an absolute expiry.
type VolumeLeaseRequest struct {
	Phase              string                   `json:"phase,omitempty"`
	VolumeID           string                   `json:"volumeID,omitempty"`
	SandboxID          string                   `json:"sandboxID,omitempty"`
	NodeID             string                   `json:"nodeID,omitempty"`
	MountPath          string                   `json:"mountPath,omitempty"`
	ReadOnly           bool                     `json:"readOnly,omitempty"`
	LeaseTTL           time.Duration            `json:"leaseTTLNs,omitempty"`
	ExpectedRevision   uint64                   `json:"expectedRevision,omitempty"`
	FenceToken         uint64                   `json:"fenceToken,omitempty"`
	PreserveFenceToken bool                     `json:"preserveFenceToken,omitempty"`
	Publication        *volumes.HeadPublication `json:"publication,omitempty"`
}

type VolumeLeaseResponse struct {
	CanAttach         *bool                 `json:"canAttach,omitempty"`
	Volume            *volumes.Volume       `json:"volume,omitempty"`
	Attachment        *volumes.Attachment   `json:"attachment,omitempty"`
	Attachments       *[]volumes.Attachment `json:"attachments,omitempty"`
	PublishedManifest string                `json:"publishedManifest,omitempty"`
}

type VolumeLeaseError struct {
	Code              int    `json:"code"`
	ErrorCode         string `json:"error_code,omitempty"`
	VolumeError       string `json:"volume_error"`
	Message           string `json:"message"`
	NodeID            string `json:"nodeId,omitempty"`
	FencedIncarnation string `json:"fencedIncarnation,omitempty"`
}

// A controller catalog never owns a database, a sweeper, or an independent TLS
// transport. Closing the agent releases its shared heartbeat connections.
type controllerVolumeStore struct {
	agent  *Agent
	client http.Client
}

var _ volumes.Store = (*controllerVolumeStore)(nil)
var _ volumes.ObjectBroker = (*controllerVolumeStore)(nil)

func newControllerVolumeStore(a *Agent) (*controllerVolumeStore, error) {
	if a.heartbeatTransport == nil || a.streams == nil || len(a.streams.identity.Load().ControlPlaneURLs) == 0 {
		return nil, errors.New("controller catalog requires the node mTLS transport")
	}
	return &controllerVolumeStore{agent: a, client: http.Client{
		Transport:     a.heartbeatTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (s *controllerVolumeStore) call(ctx context.Context, op string, q VolumeLeaseRequest) (VolumeLeaseResponse, error) {
	timeout := 10 * time.Second
	if op == "publish-head" {
		// The controller has 12s to respond; leave room for its reply.
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := json.Marshal(q)
	if err != nil {
		return VolumeLeaseResponse{}, err
	}
	streams := s.agent.streams
	urls := streams.identity.Load().ControlPlaneURLs
	start := streams.verifiedURL.Load()
	// Only reads can move to another controller within a call. A dropped
	// mutation may already have committed.
	attempts := 1
	switch op {
	case "list-node-attachments", "inspect-node-volume", "can-attach":
		attempts = len(urls)
	}
	for i := 0; ; i++ {
		index := (start + uint64(i)) % uint64(len(urls))
		remaining := attempts - i
		out, err := s.callURL(ctx, urls[index], op, q, body, remaining)
		if err == nil {
			streams.verifiedURL.Store(index)
			return out, nil
		}
		if remaining == 1 || ctx.Err() != nil || !transientControllerVolumeRPC(err) {
			return out, err
		}
	}
}

func (s *controllerVolumeStore) callURL(ctx context.Context, base, op string, q VolumeLeaseRequest, body []byte, remaining int) (VolumeLeaseResponse, error) {
	var out VolumeLeaseResponse
	if s.agent.selfFenced.Load() {
		return out, errors.Join(errControllerNodeFenced, volumes.ErrStaleFenceToken)
	}
	// Reserve time for the other origins, sharing any unused time on failure.
	if deadline, ok := ctx.Deadline(); ok && remaining > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
		defer cancel()
	}
	base = strings.TrimSuffix(base, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/internal/volumes/"+op, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	a := s.agent
	headers(req, a.cfg.ID, a.Incarnation(), a.cfg.ClusterID, 0)
	res, err := s.client.Do(req)
	if err != nil {
		return out, &controllerVolumeRPCError{Transient: !errors.Is(err, errTLSPeerRoleMismatch), Cause: err}
	}
	defer res.Body.Close()
	if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || !a.streams.controllerMatches(res.TLS.PeerCertificates[0]) {
		return out, &controllerVolumeRPCError{Cause: errTLSPeerRoleMismatch}
	}
	if res.StatusCode != http.StatusOK {
		return out, s.rpcError(res)
	}
	// A truncated list is not an empty catalog: recovery uses this inventory
	// to decide which staged images may be discarded. Allow future fields.
	limit := int64(128 << 10)
	if op == "list-node-attachments" || op == "inspect-node-volume" {
		limit = 64 << 20
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, limit))
	if err := dec.Decode(&out); err != nil {
		return VolumeLeaseResponse{}, &controllerVolumeRPCError{StatusCode: res.StatusCode, Transient: true, Cause: err}
	}
	if dec.Decode(new(any)) != io.EOF || !s.validResponse(op, q, out) {
		return VolumeLeaseResponse{}, &controllerVolumeRPCError{StatusCode: res.StatusCode, Transient: true}
	}
	return out, nil
}

func (s *controllerVolumeStore) validResponse(op string, q VolumeLeaseRequest, r VolumeLeaseResponse) bool {
	if r.Volume != nil && r.Volume.ID != q.VolumeID {
		return false
	}
	if r.Attachments != nil {
		for _, b := range *r.Attachments {
			if b.NodeID != s.agent.cfg.ID || b.FenceToken == 0 || b.VolumeID == "" || b.SandboxID == "" || q.VolumeID != "" && b.VolumeID != q.VolumeID {
				return false
			}
		}
	}
	switch op {
	case "can-attach":
		return r.CanAttach != nil
	case "list-node-attachments":
		return r.Attachments != nil
	case "inspect-node-volume":
		return r.Volume != nil && r.Attachments != nil
	case "publish-head":
		return q.Publication != nil && r.PublishedManifest != "" && r.PublishedManifest == q.Publication.ManifestSHA256
	case "detach":
		return r.Volume != nil
	default:
		b := r.Attachment
		if b == nil || b.VolumeID != q.VolumeID || b.SandboxID != q.SandboxID || b.NodeID != s.agent.cfg.ID || b.FenceToken == 0 {
			return false
		}
		if q.FenceToken != 0 && b.FenceToken != q.FenceToken && (op != "reattach" || q.PreserveFenceToken) {
			return false
		}
		if op == "suspend" {
			return r.Volume != nil && b.State == volumes.AttachmentStateSuspendedBound
		}
		if b.LeaseExpiresAt.IsZero() {
			return false
		}
		if op == "renew" {
			return b.State == volumes.AttachmentStateAttached || b.State == volumes.AttachmentStateAttaching
		}
		if q.Phase == "begin" {
			return r.Volume != nil && b.State == volumes.AttachmentStateAttaching
		}
		return (q.Phase == "confirm" || r.Volume != nil) && b.State == volumes.AttachmentStateAttached
	}
}

func (s *controllerVolumeStore) rpcError(res *http.Response) error {
	status := res.StatusCode
	switch status {
	case 429, 500, 502, 503, 504:
		return &controllerVolumeRPCError{StatusCode: status, Transient: true}
	}
	var e VolumeLeaseError
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(body) > 4096 || json.Unmarshal(body, &e) != nil {
		return &controllerVolumeRPCError{StatusCode: status, Cause: err, Transient: err != nil}
	}
	if e.ErrorCode == ErrorCodeNodeIncarnationFenced {
		if status != http.StatusConflict || e.NodeID != s.agent.cfg.ID || e.FencedIncarnation != s.agent.Incarnation() {
			return &controllerVolumeRPCError{StatusCode: status}
		}
		// Store calls can run with a sandbox lock held. Only notify here;
		// the agent's joined worker takes mu and performs native teardown.
		s.agent.signalControllerFence()
		return errors.Join(errControllerNodeFenced, volumes.ErrStaleFenceToken)
	}
	for _, failure := range volumeLeaseFailures {
		if status == failure.Status && e.VolumeError == failure.Code {
			return failure.Err
		}
	}
	return &controllerVolumeRPCError{StatusCode: status}
}

// Catalog errors are translated in both directions. In particular, a generic
// HTTP 404/409 must never acquire the authority of a lost lease.
var volumeLeaseFailures = [...]struct {
	Err           error
	Status        int
	Code, Message string
}{
	{volumes.ErrInvalidInput, 400, "invalid_input", "invalid volume request"},
	{volumes.ErrNotFound, 404, "not_found", "volume not found"},
	{volumes.ErrAttachmentNotFound, 404, "attachment_not_found", "attachment not found"},
	{volumes.ErrStaleFenceToken, 409, "stale_fence_token", "stale volume fence token"},
	{volumes.ErrVolumeBusy, 409, "volume_busy", "volume busy"},
	{volumes.ErrVolumeInUse, 409, "volume_in_use", "volume in use"},
	{volumes.ErrRevisionConflict, 409, "revision_conflict", "volume revision conflict"},
	{volumes.ErrPreconditionFailed, 412, "precondition_failed", "volume head changed"},
	{volumes.ErrCorrupt, 409, "corrupt", "volume integrity check failed"},
	{volumes.ErrUnsupportedState, 409, "unsupported_state", "unsupported volume state"},
}

// VolumeLeaseFailure never exposes a database error to the caller.
func VolumeLeaseFailure(err error) VolumeLeaseError {
	for _, failure := range volumeLeaseFailures {
		if errors.Is(err, failure.Err) {
			return VolumeLeaseError{Code: failure.Status, VolumeError: failure.Code, Message: failure.Message}
		}
	}
	return VolumeLeaseError{Code: http.StatusServiceUnavailable, VolumeError: "catalog_unavailable", Message: "volume catalog unavailable"}
}

func (s *controllerVolumeStore) CanAttach(ctx context.Context, id, sandbox string, ro bool) (bool, error) {
	r, err := s.call(ctx, "can-attach", VolumeLeaseRequest{VolumeID: id, SandboxID: sandbox, ReadOnly: ro})
	return err == nil && *r.CanAttach, err
}

func (s *controllerVolumeStore) bind(ctx context.Context, op string, q VolumeLeaseRequest) (volumes.Volume, volumes.Attachment, error) {
	r, err := s.call(ctx, op, q)
	if err != nil {
		return volumes.Volume{}, volumes.Attachment{}, err
	}
	return *r.Volume, *r.Attachment, nil
}

func (s *controllerVolumeStore) AttachVolume(ctx context.Context, spec volumes.AttachSpec, _ time.Time) (volumes.Volume, volumes.Attachment, error) {
	return s.bind(ctx, "attach", VolumeLeaseRequest{Phase: "begin", VolumeID: spec.VolumeID, SandboxID: spec.SandboxID, NodeID: spec.NodeID,
		MountPath: spec.MountPath, ReadOnly: spec.ReadOnly, LeaseTTL: spec.LeaseTTL, ExpectedRevision: spec.ExpectedRevision})
}

func (s *controllerVolumeStore) ConfirmAttach(ctx context.Context, id, sandbox string, token uint64, _ time.Time) (volumes.Attachment, error) {
	r, err := s.call(ctx, "attach", VolumeLeaseRequest{Phase: "confirm", VolumeID: id, SandboxID: sandbox, FenceToken: token})
	if err != nil {
		return volumes.Attachment{}, err
	}
	return *r.Attachment, nil
}

func (s *controllerVolumeStore) RenewLease(ctx context.Context, id, sandbox string, token uint64, expiry, now time.Time) (volumes.Attachment, error) {
	r, err := s.call(ctx, "renew", VolumeLeaseRequest{VolumeID: id, SandboxID: sandbox, FenceToken: token, LeaseTTL: expiry.Sub(now)})
	if err != nil {
		return volumes.Attachment{}, err
	}
	return *r.Attachment, nil
}

func (s *controllerVolumeStore) PrepareSuspend(ctx context.Context, id, sandbox string, token uint64, _ time.Time) (volumes.Volume, volumes.Attachment, error) {
	return s.bind(ctx, "suspend", VolumeLeaseRequest{VolumeID: id, SandboxID: sandbox, FenceToken: token})
}

func (s *controllerVolumeStore) ReattachOnResume(ctx context.Context, spec volumes.ReattachSpec, _ time.Time) (volumes.Volume, volumes.Attachment, error) {
	return s.bind(ctx, "reattach", VolumeLeaseRequest{VolumeID: spec.VolumeID, SandboxID: spec.SandboxID, NodeID: spec.NodeID,
		MountPath: spec.MountPath, FenceToken: spec.FenceToken, PreserveFenceToken: spec.PreserveFenceToken, LeaseTTL: spec.LeaseTTL})
}

func (s *controllerVolumeStore) DetachVolume(ctx context.Context, id, sandbox string, token uint64, _ time.Time) (volumes.Volume, error) {
	r, err := s.call(ctx, "detach", VolumeLeaseRequest{VolumeID: id, SandboxID: sandbox, FenceToken: token})
	if err != nil {
		return volumes.Volume{}, err
	}
	return *r.Volume, nil
}

func (s *controllerVolumeStore) ListNodeAttachments(ctx context.Context, node string) ([]volumes.Attachment, error) {
	r, err := s.call(ctx, "list-node-attachments", VolumeLeaseRequest{NodeID: node})
	if err != nil {
		return nil, err
	}
	return *r.Attachments, nil
}

func (s *controllerVolumeStore) InspectNodeVolume(ctx context.Context, id string) (volumes.Volume, []volumes.Attachment, error) {
	r, err := s.call(ctx, "inspect-node-volume", VolumeLeaseRequest{VolumeID: id})
	if err != nil {
		return volumes.Volume{}, nil, err
	}
	return *r.Volume, *r.Attachments, nil
}

func (s *controllerVolumeStore) PublishHead(ctx context.Context, id, sandbox string, token uint64, p volumes.HeadPublication) error {
	_, err := s.call(ctx, "publish-head", VolumeLeaseRequest{VolumeID: id, SandboxID: sandbox, FenceToken: token, Publication: &p})
	return err
}

func (s *controllerVolumeStore) GetVolume(ctx context.Context, id string) (volumes.Volume, error) {
	v, _, err := s.InspectNodeVolume(ctx, id)
	return v, err
}
func (s *controllerVolumeStore) ListAttachments(ctx context.Context, id string) ([]volumes.Attachment, error) {
	_, bindings, err := s.InspectNodeVolume(ctx, id)
	return bindings, err
}

func (*controllerVolumeStore) Close() error { return nil }
func (*controllerVolumeStore) CreateVolume(context.Context, volumes.Volume) (volumes.Volume, error) {
	return volumes.Volume{}, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) GetVolumeByName(context.Context, string) (volumes.Volume, error) {
	return volumes.Volume{}, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) ListVolumes(context.Context, volumes.ListOptions) (volumes.ListResult, error) {
	return volumes.ListResult{}, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) UpdateVolumeState(context.Context, string, volumes.VolumeState, uint64, time.Time) (volumes.Volume, error) {
	return volumes.Volume{}, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) MarkDeleting(context.Context, volumes.Volume, time.Time) (volumes.Volume, error) {
	return volumes.Volume{}, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) RollbackVolumeCreate(context.Context, volumes.Volume) error {
	return volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) DeleteVolume(context.Context, string, uint64) error {
	return volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) GetAttachment(context.Context, string, string) (volumes.Attachment, error) {
	return volumes.Attachment{}, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) ForceEvictExpired(context.Context, time.Time) ([]volumes.EvictedAttachment, error) {
	return nil, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) ForceReleaseVolumeAttachments(context.Context, string, string, string, time.Time) ([]volumes.EvictedAttachment, error) {
	return nil, volumes.ErrUnsupportedState
}
func (*controllerVolumeStore) ForceReleaseNodeAttachments(context.Context, string, time.Time) ([]volumes.EvictedAttachment, error) {
	return nil, volumes.ErrUnsupportedState
}

package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	serviceMethods
	placementHints
	cfg              ClientConfig
	base             url.URL
	http             *http.Client
	transport        *http.Transport
	upgradeTransport *http.Transport
}

var _ Service = (*Client)(nil)
var _ Service = (*Agent)(nil)
var _ SuspensionService = (*Client)(nil)
var _ SuspensionService = (*Agent)(nil)
var _ NetworkUpdateService = (*Client)(nil)
var _ NetworkUpdateService = (*Agent)(nil)
var _ TemplateSyncService = (*Client)(nil)
var _ TemplateSyncService = (*Agent)(nil)
var _ LiveVolumeService = (*Client)(nil)
var _ LiveVolumeService = (*Agent)(nil)

func NewClient(c ClientConfig) (*Client, error) {
	if !identifier.MatchString(c.NodeID) || c.ClusterID == "" || c.ControllerIdentity == "" || c.ControllerIdentity == c.NodeID || c.Worker.CPUCount < 1 || c.Worker.MemoryMB < 1 || c.Worker.DiskSizeMB < 1 || c.Worker.OperationTimeoutSeconds < 1 {
		return nil, errors.New("invalid remote execution profile or identity")
	}
	if c.Generation == 0 {
		c.Generation = 1
	}
	u, e := endpoint(c.Address)
	if e != nil {
		return nil, e
	}
	t, e := transport(c.TLS, c.ControllerIdentity, c.NodeID)
	if e != nil {
		return nil, e
	}
	t.DialContext = guestproxy.StreamDialContext(t.DialContext)
	client := &Client{cfg: c, base: *u, transport: t, upgradeTransport: newUpgradeTransport(c.TLS, t), http: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	tag := core.ExecutionRouteTag(c.NodeID, c.Incarnation, c.ClusterID)
	client.serviceMethods = serviceMethods{invoke: client.call, validatedInfo: true, generate: func(snapshot bool) (string, error) {
		if c.Incarnation == "" {
			return "", &Error{Code: "owner_unpinned", Cleaned: true}
		}
		return core.NewExecutionID(tag, snapshot)
	}}
	return client, nil
}
func (c *Client) Close() error {
	c.transport.CloseIdleConnections()
	c.upgradeTransport.CloseIdleConnections()
	return nil
}
func headers(r *http.Request, node, inc, cluster string, generation uint64) {
	InjectTraceparent(r)
	r.Header.Set(HeaderNodeID, node)
	r.Header.Set(HeaderIncarnation, inc)
	r.Header.Set(HeaderClusterID, cluster)
	r.Header.Set(HeaderGeneration, strconv.FormatUint(generation, 10))
}

// A response is also a journal record with its own strict UnmarshalJSON.
// Peer observations may grow on both successes and failures. Only a known
// error envelope can confer authority (e.g. proof of non-acceptance).
type peerResponse response

func (out *peerResponse) UnmarshalJSON(data []byte) error {
	var header struct {
		Code                    json.RawMessage `json:"code"`
		Pending                 json.RawMessage `json:"pending"`
		NativeStarted           json.RawMessage `json:"nativeStarted"`
		CleanupComplete         json.RawMessage `json:"cleanupComplete"`
		CustodyUnknown          json.RawMessage `json:"custodyUnknown"`
		VolumesAbortedSuspended json.RawMessage `json:"volumesAbortedSuspended"`
	}
	var code string
	if !uniquePersistedFields(data) || json.Unmarshal(data, &header) != nil ||
		header.Code != nil && (bytes.Equal(header.Code, []byte("null")) || json.Unmarshal(header.Code, &code) != nil) ||
		bytes.Equal(header.Pending, []byte("null")) || bytes.Equal(header.NativeStarted, []byte("null")) ||
		bytes.Equal(header.CleanupComplete, []byte("null")) || bytes.Equal(header.CustodyUnknown, []byte("null")) ||
		bytes.Equal(header.VolumesAbortedSuspended, []byte("null")) {
		return errors.New("invalid peer response")
	}
	type fields response
	var wire struct {
		Format int             `json:"format"`
		Owner  json.RawMessage `json:"owner"`
		fields
		Instance      *peerInstance              `json:"instance"`
		Instances     []peerInstance             `json:"instances"`
		Snapshot      *peerSnapshot              `json:"snapshot"`
		Snapshots     []peerSnapshot             `json:"snapshots"`
		CreateResult  *peerCreateResult          `json:"createResult"`
		PlacementHint *peerPlacementCapacityHint `json:"placementHint"`
	}
	var err error
	if code == "" {
		err = json.Unmarshal(data, &wire)
	} else {
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		err = d.Decode(&wire)
	}
	if err != nil || wire.Format != 3 || wire.Owner != nil && decodePeerOwner(wire.Owner, &wire.fields.Owner) != nil ||
		wire.CustodyUnknown && (code != "operation_pending" || !wire.Pending || !wire.NativeStarted || wire.CleanupConfirmed) ||
		wire.VolumesAbortedSuspended && (code == "" || wire.Pending || !wire.CleanupConfirmed) {
		return errors.New("invalid peer response")
	}
	*out = peerResponse(wire.fields)
	out.PlacementHint = (*PlacementCapacityHint)(wire.PlacementHint)
	out.Instance = (*instanceDTO)(wire.Instance)
	out.Snapshot = (*snapshotDTO)(wire.Snapshot)
	if wire.CreateResult != nil {
		out.CreateResult = &wire.CreateResult.createResultDTO
		out.CreateResult.Instance = (*instanceDTO)(wire.CreateResult.Instance)
	}
	if wire.Instances != nil {
		out.Instances = make([]instanceDTO, len(wire.Instances))
		for i := range wire.Instances {
			out.Instances[i] = instanceDTO(wire.Instances[i])
		}
	}
	if wire.Snapshots != nil {
		out.Snapshots = make([]snapshotDTO, len(wire.Snapshots))
		for i := range wire.Snapshots {
			out.Snapshots[i] = snapshotDTO(wire.Snapshots[i])
		}
	}
	return nil
}

// Allow extensions to observations, not to captured security policies.
type peerInstance instanceDTO
type peerSnapshot snapshotDTO
type peerPlacementCapacityHint PlacementCapacityHint
type peerCreateResult struct {
	createResultDTO
	Instance *peerInstance `json:"instance"`
}

// These observations have their own decode boundary so the envelope's
// DisallowUnknownFields does not apply to peer extensions inside them.
func (h *peerPlacementCapacityHint) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, (*PlacementCapacityHint)(h))
}

func (r *peerCreateResult) UnmarshalJSON(data []byte) error {
	type fields peerCreateResult
	return json.Unmarshal(data, (*fields)(r))
}

func (i *peerInstance) UnmarshalJSON(data []byte) error {
	type fields instanceDTO
	var value struct {
		fields
		Format      int              `json:"format"`
		Observation json.RawMessage  `json:"envdObservation"`
		Egress      json.RawMessage  `json:"egress"`
		QoS         qosOverrideField `json:"qos"`
	}
	if json.Unmarshal(data, &value) != nil || value.Format != 3 || value.QoS.value != nil && !uniqueQoSFields(data) {
		return errors.New("invalid peer instance")
	}
	*i = peerInstance(value.fields)
	i.QoS = value.QoS.value
	if value.Observation != nil {
		type observation core.EnvdObservation
		if json.Unmarshal(value.Observation, (*observation)(&i.EnvdObservation)) != nil ||
			!i.EnvdObservation.Valid() || i.EnvdObservation.Origin.SandboxID != i.ID {
			return errors.New("invalid peer instance observation")
		}
	}
	if i.StorageMode != "" && core.ValidateStorageMode(i.StorageMode, i.StorageBindingID) != nil {
		return errors.New("invalid peer instance storage")
	}
	return decodePeerEgress(value.Egress, &i.Egress, i.AccessToken)
}

func (s *peerSnapshot) UnmarshalJSON(data []byte) error {
	type fields snapshotDTO
	var value struct {
		fields
		Egress json.RawMessage `json:"egress"`
	}
	if json.Unmarshal(data, &value) != nil {
		return errors.New("invalid peer snapshot")
	}
	*s = peerSnapshot(value.fields)
	if s.StorageMode != "" && core.ValidateStorageMode(s.StorageMode, s.StorageBindingID) != nil ||
		s.StorageMode == "none" && (s.Endpoint != "" || s.Bucket != "") {
		return errors.New("invalid peer snapshot storage")
	}
	return decodePeerEgress(value.Egress, &s.Egress, s.AccessToken)
}

func decodePeerEgress(raw json.RawMessage, policy *egress.Captured, token string) error {
	if raw != nil && strictPersisted(raw, policy) != nil ||
		(token != "" || policy.Version != 0) && egress.ValidateCaptured(*policy) != nil {
		return errors.New("invalid peer egress policy")
	}
	return nil
}

func (c *Client) call(ctx context.Context, q command) (response, error) {
	uncertain := func(code string) (response, error) {
		if q.Operation == "diagnostics" || q.Operation == "egressAudit" || q.Operation == volumeListOperation {
			return response{}, &Error{Code: code, Cleaned: true}
		}
		return pending(), &Error{Code: code, Pending: true, Started: true}
	}
	generation := c.cfg.Generation
	if q.Operation == "info" || q.Operation == "proof" {
		generation = 0
	} else if c.cfg.Incarnation == "" {
		r := refused("owner_unpinned")
		return r, remoteError(r)
	}
	if q.eviction() {
		q.RequiredDrainPolicyVersion = RequiredDrainPolicyVersion(ctx)
	}
	data, e := json.Marshal(q)
	if e != nil {
		r := refused("invalid_request")
		return r, remoteError(r)
	}
	defer clear(data)
	timeout := time.Duration(c.cfg.Worker.OperationTimeoutSeconds) * time.Second
	if q.WaitReady {
		timeout = asyncReadyWaitTimeout + time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u := c.base
	u.Path = "/v1/commands"
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(data))
	if e != nil {
		out := refused("invalid_request")
		return out, remoteError(out)
	}
	headers(r, c.cfg.NodeID, c.cfg.Incarnation, c.cfg.ClusterID, generation)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(headerPlacementHint, "1")
	if q.Operation == "remove" && ctx.Value(dismissFailureKey{}) == true {
		r.Header.Set(headerDismissFailure, "1")
	}
	if q.Operation == "instances" && q.Catalog != nil && q.Catalog.IncludeFailed {
		r.Header.Set(headerIncludeFailed, "1")
	}
	r.Header.Set(headerTemplateLoadStatus, "1")
	trace := phasetrace.FromContext(ctx)
	if trace.RetainsBreakdown() {
		r.Header.Set(phaseTraceHeader, "1")
	}
	started := time.Now()
	res, e := c.http.Do(r)
	if e != nil {
		var certVerify *tls.CertificateVerificationError
		var unknownAuthority x509.UnknownAuthorityError
		var invalidCert x509.CertificateInvalidError
		var wrongHost x509.HostnameError
		var criticalExtension x509.UnhandledCriticalExtension
		var alert tls.AlertError
		// Over TCP, crypto/tls wraps its unexported alert in this net.OpError.
		var remote *net.OpError
		if errors.Is(e, errTLSPeerRoleMismatch) || errors.As(e, &certVerify) ||
			errors.As(e, &unknownAuthority) || errors.As(e, &invalidCert) ||
			errors.As(e, &wrongHost) || errors.As(e, &criticalExtension) ||
			errors.As(e, &alert) || (errors.As(e, &remote) && remote.Op == "remote error") {
			return uncertain("response_fence")
		}
		return uncertain("transport_uncertain")
	}
	defer res.Body.Close()
	// The agent rejects an invalid execution owner before writing a JSON reply.
	if res.StatusCode == http.StatusForbidden {
		return uncertain("response_fence")
	}
	var out response
	maxBytes := int64(2<<20) + 1
	liveVolume := isLiveVolumeOperation(q.Operation)
	switch {
	case q.Operation == "info" || q.Operation == "proof":
		maxBytes = PlacementMaxInfoBytes + 1
	case liveVolume:
		maxBytes = maxLiveVolumeResponseBytes + 1
	case q.Operation == "diagnostics" || q.Operation == "egressAudit":
		maxBytes = diagnostics.MaxResponseBytes + 1
	}
	body := &io.LimitedReader{R: res.Body, N: maxBytes}
	if liveVolume {
		out, e = decodeLiveVolumeResponse(body, q)
		if e != nil {
			return uncertain("response_uncertain")
		}
	} else {
		d := json.NewDecoder(body)
		if d.Decode((*peerResponse)(&out)) != nil || d.Decode(&struct{}{}) != io.EOF {
			return uncertain("response_uncertain")
		}
	}
	if body.N == 0 {
		return uncertain("response_uncertain")
	}
	if (q.Operation == "info" || q.Operation == "proof") && out.Info != nil && validateInfoResponse(out, int(maxBytes-body.N)) != nil {
		return uncertain("response_uncertain")
	}
	if out.Owner.NodeID != c.cfg.NodeID || (c.cfg.Incarnation != "" && out.Owner.Incarnation != c.cfg.Incarnation) || out.Owner.Incarnation == "" || out.Owner.Generation != generation {
		return uncertain("response_fence")
	}
	if res.StatusCode != http.StatusOK {
		return uncertain("response_uncertain")
	}
	if (q.Operation == "info" || q.Operation == "proof") && out.Info != nil && (out.Info.Owner.NodeID != c.cfg.NodeID || out.Info.Owner.Incarnation != out.Owner.Incarnation || out.Info.Owner.Generation != 1 || out.Info.RouteTag != core.ExecutionRouteTag(c.cfg.NodeID, out.Owner.Incarnation, c.cfg.ClusterID)) {
		return uncertain("response_fence")
	}
	if q.Operation == "diagnostics" && out.Diagnostic != nil {
		if q.Diagnostic == nil {
			return uncertain("response_uncertain")
		}
		if out.Diagnostic.Version != diagnostics.Version || out.Diagnostic.Owner != out.Owner {
			return uncertain("response_fence")
		}
	}
	if q.Operation == "diagnostics" && out.Code != "" {
		switch out.Code {
		case "invalid_request", "owner_mismatch", "request_cancelled", "diagnostics_busy", "diagnostics_unavailable", "closed", "not_found":
		default:
			return uncertain("response_uncertain")
		}
		if out.Diagnostic != nil {
			return uncertain("response_uncertain")
		}
	}
	err := remoteError(out)
	if remote, ok := err.(*Error); ok {
		remote.authenticatedDisposition = true
	}
	if out.PlacementHint != nil {
		c.reportHint(out.PlacementHint, started)
	}
	if trace.RetainsBreakdown() {
		mergeNodeTrace(trace, res.Header.Values(phaseBreakdownHeader))
	}
	return out, err
}

// DataTarget never authorizes from a controller cache. The node gates each
// forwarded request against its current durable binding and expiry.
func (c *Client) DataTarget(ctx context.Context, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	return dataTarget(ctx, c.base, c.transport, c.upgradeTransport, c.cfg.NodeID, c.cfg.Incarnation, c.cfg.ClusterID, c.cfg.Generation, id, token, guestPort)
}

type dataTransport struct {
	base               url.URL
	transport          *http.Transport
	upgradeTransport   *http.Transport
	signedFile         *guestproxy.SignedFileAuth
	publicApp          bool
	portTokenAuth      string
	node, inc, cluster string
	generation         uint64
	id, token, prefix  string
	trafficToken       string
	guestPort          int
}

func (t *dataTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != t.base.Scheme || r.URL.Host != t.base.Host || !strings.HasPrefix(r.URL.EscapedPath(), t.prefix+"/") {
		return nil, errors.New("invalid execution relay target")
	}
	out := r.Clone(r.Context())
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	guestproxy.StripPrivateHeaders(out.Header, strippedLocalDataHeaders[:])
	guestproxy.StripPrivateHeaders(out.Trailer, strippedLocalDataHeaders[:])
	delete(out.Trailer, "X-Access-Token")
	if guestproxy.HasValidatedAppForwarding(r, t.id, t.guestPort) {
		if v := r.Header.Values(HeaderPublicHost); len(v) == 1 {
			out.Header[HeaderPublicHost] = []string{v[0]}
		}
	}
	headers(out, t.node, t.inc, t.cluster, t.generation)
	out.Header.Set("E2b-Sandbox-Id", t.id)
	out.Header.Set("E2b-Sandbox-Port", strconv.Itoa(t.guestPort))
	if t.token != "" {
		out.Header.Set("X-Access-Token", t.token)
	} else {
		out.Header.Del("X-Access-Token")
	}
	if t.trafficToken != "" {
		out.Header.Set(guestproxy.HeaderTrafficAccessToken, t.trafficToken)
	}
	if t.publicApp {
		out.Header.Set(HeaderPublicApp, "1")
	}
	if t.portTokenAuth != "" {
		out.Header.Set(HeaderPortTokenAuth, t.portTokenAuth)
	}
	selected, problem := guestproxy.InspectWithOptions(out, strings.TrimPrefix(out.URL.EscapedPath(), t.prefix), guestproxy.InspectOptions{AllowPublicAppHeader: t.publicApp || t.portTokenAuth != ""})
	if problem != nil {
		return nil, problem
	}
	if portTokenAuthMode(selected) != t.portTokenAuth || t.signedFile != nil && (selected.SignedFile == nil || *selected.SignedFile != *t.signedFile) {
		return nil, &guestproxy.Error{Status: 401, Message: "invalid sandbox credentials"}
	}
	if out.Header.Get("Upgrade") != "" {
		return t.upgradeTransport.RoundTrip(out)
	}
	return t.transport.RoundTrip(out)
}

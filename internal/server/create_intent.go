package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

// The 256-byte cluster may expand sixfold under encoding/json HTML escaping;
// full owner fields, operation/SID and base64url expansion still fit this bound.
const maxCreateIntentDescriptor = 4096

var createIntentKey = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
var createIntentOperation = regexp.MustCompile(`^ci1-[0-9a-f]{64}$`)
var errCreateIntentShape = errors.New("invalid create intent request")
var errCreateIntentOwner = errors.New("owner_mismatch")
var errCreateIntentUnavailable = errors.New("owner_unavailable")

type createIntentRequest struct {
	Version   int
	ClusterID string
	Owner     core.ExecutionOwner
	Key       string
	Spec      nodeagent.CreateRequest
}

type createIntentLocator struct {
	ClusterID   string
	Owner       core.ExecutionOwner
	OperationID string
	SandboxID   string
	Descriptor  string
}

type createIntentEnvelope struct {
	Version     int            `json:"version"`
	Descriptor  string         `json:"descriptor"`
	OperationID string         `json:"operationId"`
	SandboxID   string         `json:"sandboxID"`
	Acceptance  string         `json:"acceptance"`
	State       string         `json:"state"`
	Code        string         `json:"code,omitempty"`
	ErrorCode   string         `json:"error_code,omitempty"`
	ExpiresAt   string         `json:"expiresAt,omitempty"`
	Sandbox     map[string]any `json:"sandbox,omitempty"`
}

// Decode exact field names, rejecting duplicates as well as encoding/json's
// otherwise permissive case-insensitive struct field matching and null objects.
func createIntentObject(raw json.RawMessage, fields ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errCreateIntentShape
	}
	values := make(map[string]json.RawMessage, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, errCreateIntentShape
		}
		allowed := false
		for _, field := range fields {
			allowed = allowed || name == field
		}
		if _, duplicate := values[name]; !allowed || duplicate {
			return nil, errCreateIntentShape
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, errCreateIntentShape
		}
		values[name] = value
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return nil, errCreateIntentShape
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errCreateIntentShape
	}
	return values, nil
}

func createIntentRequired(values map[string]json.RawMessage, name string, target any) bool {
	raw, exists := values[name]
	return exists && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && json.Unmarshal(raw, target) == nil
}

func decodeCreateIntent(raw json.RawMessage) (createIntentRequest, error) {
	var request createIntentRequest
	values, err := createIntentObject(raw, "version", "clusterId", "owner", "key", "spec")
	if err != nil || !createIntentRequired(values, "version", &request.Version) || request.Version != 1 ||
		!createIntentRequired(values, "clusterId", &request.ClusterID) ||
		!createIntentRequired(values, "key", &request.Key) || !createIntentKey.MatchString(request.Key) {
		return request, errCreateIntentShape
	}
	owner, err := createIntentObject(values["owner"], "nodeId", "incarnation", "generation")
	if err != nil || !createIntentRequired(owner, "nodeId", &request.Owner.NodeID) ||
		!createIntentRequired(owner, "incarnation", &request.Owner.Incarnation) ||
		!createIntentRequired(owner, "generation", &request.Owner.Generation) ||
		!validCreateIntentScope(request.ClusterID, request.Owner) {
		return request, errCreateIntentShape
	}
	spec, err := createIntentObject(values["spec"], "templateID", "storageBindingID", "storageMode", "timeout", "volumes", "metadata", "envVars", "allow_internet_access", "network", "egress", "qos")
	if err != nil || !createIntentRequired(spec, "templateID", &request.Spec.TemplateID) ||
		!createIntentRequired(spec, "timeout", &request.Spec.TimeoutSeconds) ||
		!core.ValidStaticTemplateID(request.Spec.TemplateID) || request.Spec.TimeoutSeconds < 1 || request.Spec.TimeoutSeconds > 86400 {
		return request, errCreateIntentShape
	}
	if _, exists := spec["qos"]; exists && !createIntentRequired(spec, "qos", &request.Spec.QoS) {
		return request, errCreateIntentShape
	}
	if raw, ok := spec["volumes"]; ok {
		if err := json.Unmarshal(raw, (*volumeAttachments)(&request.Spec.Volumes)); err != nil {
			return request, errCreateIntentShape
		}
	}
	if _, ok := spec["storageBindingID"]; ok && !createIntentRequired(spec, "storageBindingID", &request.Spec.StorageBindingID) {
		return request, errCreateIntentShape
	}
	if _, ok := spec["storageMode"]; ok {
		if !createIntentRequired(spec, "storageMode", &request.Spec.StorageMode) || request.Spec.StorageMode != "none" ||
			request.Spec.StorageBindingID != "" || len(request.Spec.Volumes) != 0 {
			return request, errCreateIntentShape
		}
	} else if !identifier.MatchString(request.Spec.StorageBindingID) {
		return request, errCreateIntentShape
	}
	request.Spec.Egress, err = decodeEgressFields(spec)
	if err != nil {
		return request, errCreateIntentShape
	}
	if raw, exists := spec["metadata"]; exists {
		request.Spec.Metadata, err = createIntentStringMap(raw)
		if err != nil {
			return request, errCreateIntentShape
		}
	}
	if raw, exists := spec["envVars"]; exists {
		request.Spec.EnvVars, err = createIntentStringMap(raw)
		if err != nil {
			return request, errCreateIntentShape
		}
	}
	if !mapsValid(request.Spec.Metadata, false) || !mapsValid(request.Spec.EnvVars, true) {
		return request, errCreateIntentShape
	}
	// Nil and empty maps encode identically in the original node command.
	if len(request.Spec.Metadata) == 0 {
		request.Spec.Metadata = nil
	}
	if len(request.Spec.EnvVars) == 0 {
		request.Spec.EnvVars = nil
	}
	return request, nil
}

func createIntentStringMap(raw json.RawMessage) (map[string]string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errCreateIntentShape
	}
	values := make(map[string]string)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, errCreateIntentShape
		}
		if _, duplicate := values[key]; duplicate {
			return nil, errCreateIntentShape
		}
		token, err = decoder.Token()
		value, ok := token.(string)
		if err != nil || !ok {
			return nil, errCreateIntentShape
		}
		values[key] = value
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return nil, errCreateIntentShape
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errCreateIntentShape
	}
	return values, nil
}

func validCreateIntentScope(cluster string, owner core.ExecutionOwner) bool {
	return cluster != "" && len(cluster) <= 256 && identifier.MatchString(owner.NodeID) &&
		identifier.MatchString(owner.Incarnation) && owner.Generation != 0
}

func newCreateIntentLocator(request createIntentRequest) createIntentLocator {
	generation := strconv.FormatUint(request.Owner.Generation, 10)
	scope, _ := json.Marshal([]string{"cellglen-create-intent-v1", request.ClusterID, request.Owner.NodeID, request.Owner.Incarnation, generation, request.Key})
	digest := sha256.Sum256(scope)
	operation := "ci1-" + hex.EncodeToString(digest[:])
	tag := core.ExecutionRouteTag(request.Owner.NodeID, request.Owner.Incarnation, request.ClusterID)
	id, _ := core.ExecutionIDForOperation(tag, false, operation)
	locator := createIntentLocator{ClusterID: request.ClusterID, Owner: request.Owner, OperationID: operation, SandboxID: id}
	locator.Descriptor = locator.encode()
	return locator
}

func (locator createIntentLocator) encode() string {
	raw, _ := json.Marshal([]string{"1", locator.ClusterID, locator.Owner.NodeID, locator.Owner.Incarnation, strconv.FormatUint(locator.Owner.Generation, 10), locator.OperationID, locator.SandboxID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCreateIntentLocator(descriptor string) (createIntentLocator, error) {
	var locator createIntentLocator
	if len(descriptor) == 0 || len(descriptor) > maxCreateIntentDescriptor {
		return locator, errCreateIntentShape
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(descriptor)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != descriptor {
		return locator, errCreateIntentShape
	}
	var fields []string
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || fields[0] != "1" || !createIntentOperation.MatchString(fields[5]) {
		return locator, errCreateIntentShape
	}
	generation, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil || strconv.FormatUint(generation, 10) != fields[4] {
		return locator, errCreateIntentShape
	}
	locator = createIntentLocator{ClusterID: fields[1], Owner: core.ExecutionOwner{NodeID: fields[2], Incarnation: fields[3], Generation: generation}, OperationID: fields[5], SandboxID: fields[6], Descriptor: descriptor}
	if !validCreateIntentScope(locator.ClusterID, locator.Owner) || locator.encode() != descriptor {
		return createIntentLocator{}, errCreateIntentShape
	}
	tag := core.ExecutionRouteTag(locator.Owner.NodeID, locator.Owner.Incarnation, locator.ClusterID)
	id, err := core.ExecutionIDForOperation(tag, false, locator.OperationID)
	if err != nil || id != locator.SandboxID {
		return createIntentLocator{}, errCreateIntentShape
	}
	return locator, nil
}

// Resolve a complete trusted owner, not a placement candidate or a historical
// short route tag. Observation remains available while the owner is draining.
func (d *executionRouter) createIntentOwner(cluster string, owner core.ExecutionOwner) (nodeagent.Service, error) {
	if d == nil {
		return nil, errCreateIntentUnavailable
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := d.byID[owner.NodeID]
	if n == nil || n.info.Owner.Incarnation == "" {
		return nil, errCreateIntentUnavailable
	}
	if owner.Generation != 1 || n.config.ID != owner.NodeID || n.info.Owner != owner ||
		n.info.RouteTag != core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, cluster) {
		return nil, errCreateIntentOwner
	}
	if n.service == nil {
		return nil, errCreateIntentUnavailable
	}
	return n.service, nil
}

func (s *sandboxGateway) resolveCreateIntent(w http.ResponseWriter, locator createIntentLocator) nodeagent.Service {
	if locator.ClusterID != s.cfg.ClusterID || locator.Owner.Generation != 1 {
		reject(w, http.StatusConflict, "owner_mismatch")
		return nil
	}
	service, err := s.router.createIntentOwner(locator.ClusterID, locator.Owner)
	if errors.Is(err, errCreateIntentOwner) {
		reject(w, http.StatusConflict, "owner_mismatch")
		return nil
	}
	if err != nil {
		s.writeCreateIntent(w, false, locator, nodeagent.CreateResult{Acceptance: "unknown", State: "unknown", Code: "owner_unavailable"}, true)
		return nil
	}
	return service
}

func (s *sandboxGateway) getCreateIntent(w http.ResponseWriter, r *http.Request) {
	locator, err := decodeCreateIntentLocator(r.PathValue("descriptor"))
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid create intent descriptor")
		return
	}
	service := s.resolveCreateIntent(w, locator)
	if service == nil {
		return
	}
	result, err := service.CreateResult(r.Context(), nodeagent.CreateResultRequest{ID: locator.SandboxID, OperationID: locator.OperationID})
	if s.createIntentLookupRejection(w, err) {
		return
	}
	if err != nil {
		result.State, result.Code, result.Instance = "unknown", "journal_unavailable", nil
	}
	s.writeCreateIntent(w, false, locator, result, err != nil)
}

func (s *sandboxGateway) postCreateIntent(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if decode(w, r, &raw) != nil {
		reject(w, http.StatusBadRequest, "invalid create intent request")
		return
	}
	request, err := decodeCreateIntent(raw)
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid create intent request")
		return
	}
	locator := newCreateIntentLocator(request)
	service := s.resolveCreateIntent(w, locator)
	if service == nil {
		return
	}
	command := request.Spec
	command.Async = asyncRequested(r)
	command.ID, command.OperationID = locator.SandboxID, locator.OperationID
	query := nodeagent.CreateResultRequest{ID: command.ID, OperationID: command.OperationID, Expected: &command}
	before, err := service.CreateResult(r.Context(), query)
	if s.createIntentLookupRejection(w, err) {
		return
	}
	if err != nil {
		before.State, before.Code, before.Instance = "unknown", "journal_unavailable", nil
		s.writeCreateIntent(w, true, locator, before, true)
		return
	}
	if before.Acceptance != "unaccepted" || before.State != "not_accepted" || before.Code == "journal_unavailable" {
		if command.Async && before.Acceptance == "accepted" && (before.State == "pending" || before.State == "ready") {
			acceptedHeaders(w, r, "/v1/create-intents/"+locator.Descriptor)
			s.writeCreateIntentStatus(w, locator, before, http.StatusAccepted)
			return
		}
		s.writeCreateIntent(w, true, locator, before, false)
		return
	}
	if s.liveConfig().MaxConcurrentCreates > 0 {
		if !s.acquireCreateSlot(w) {
			return
		}
		defer s.creating.Add(-1)
	}
	resolvedManifest, status, code := s.createIntentAdmission(r.Context(), locator.Owner, command)
	if status != 0 {
		result := nodeagent.CreateResult{Acceptance: "unaccepted", State: "not_accepted", Code: code}
		if status == http.StatusServiceUnavailable {
			result.Acceptance, result.State = "unknown", "unknown"
		}
		if command.Async && code == "node_capacity" {
			status = http.StatusServiceUnavailable
			retryAfterUnavailable(w, status)
		}
		s.writeCreateIntentStatus(w, locator, result, status)
		return
	}

	s.router.mu.RLock()
	selected := s.router.byID[locator.Owner.NodeID]
	s.router.mu.RUnlock()
	if selected == nil || selected.info.Owner != locator.Owner {
		s.writeCreateIntentStatus(w, locator, nodeagent.CreateResult{Acceptance: "unknown", State: "unknown", Code: "owner_mismatch"}, http.StatusConflict)
		return
	}
	_, done, allowed := s.admitScopedCreate(w, r.Context(), selected, &command.TimeoutSeconds, command.TimeoutSeconds)
	if !allowed {
		return
	}
	if done != nil {
		defer done()
	}

	// Pin only the submission. Both result lookups compare the client's
	// original intent, independently of the generation chosen at admission.
	submit := command
	submit.TemplateManifestSHA256 = resolvedManifest
	instance, createErr := s.router.createOnNode(r.Context(), locator.Owner.NodeID, service, submit)
	if createErr == nil {
		if submit.Async {
			s.router.noteAsyncAccepted(selected)
		}
		s.meterCreate(&instance, submit.Async)
	}
	if createErr == nil && submit.Async {
		// The node already committed acceptance. Do not race a fast boot
		// with another observation or disclose a provisional credential.
		acceptedHeaders(w, r, "/v1/create-intents/"+locator.Descriptor)
		s.writeCreateIntentStatus(w, locator, nodeagent.CreateResult{Acceptance: "accepted", State: "pending"}, http.StatusAccepted)
		return
	}
	if s.createIntentRejection(w, createErr) {
		return
	}
	// Success and every received execution_failed response prove durable
	// admission, even while cleanup is pending. Generic pending/transport
	// errors and admission refusals do not.
	var execution *nodeagent.Error
	accepted := createErr == nil || errors.As(createErr, &execution) && (execution.Code == "execution_failed" || execution.Code == "template_build_failed")
	current, lookupErr := service.CreateResult(r.Context(), query)
	if s.createIntentLookupRejection(w, lookupErr) {
		return
	}
	if lookupErr != nil {
		if accepted {
			current.Acceptance = "accepted"
		}
		current.State, current.Code, current.Instance = "unknown", "journal_unavailable", nil
		s.writeCreateIntent(w, true, locator, current, true)
		return
	}
	if current.Acceptance == "accepted" {
		s.writeCreateIntent(w, true, locator, current, false)
		return
	}
	if accepted {
		// Preserve proved acceptance if the later projection cannot recover it.
		// Never expose the raw historical Create instance.
		current = nodeagent.CreateResult{Acceptance: "accepted", State: "unknown", Code: current.Code}
	} else if current.Acceptance == "unaccepted" && current.State == "not_accepted" {
		status, code := createIntentRefusal(createErr)
		if status == 0 && command.Async && nodeagent.NotAccepted(createErr) && errors.As(createErr, &execution) {
			status, code = http.StatusBadRequest, execution.Code
		}
		if status != 0 {
			if status == http.StatusTooManyRequests {
				s.recordCapacityRejection()
				if command.Async {
					status = http.StatusServiceUnavailable
					retryAfterUnavailable(w, status)
				}
			}
			s.writeCreateIntentStatus(w, locator, nodeagent.CreateResult{Acceptance: "unaccepted", State: "not_accepted", Code: code}, status)
			return
		}
		// Point-in-time absence cannot fence a request whose delivery was lost.
		current = nodeagent.CreateResult{Acceptance: "unknown", State: "unknown", Code: "admission_unknown"}
	}
	s.writeCreateIntent(w, true, locator, current, false)
}

// Current controller policy applies only to a proven new admission. It must not
// reinterpret accepted history or merge mutable template/environment defaults.
func (s *sandboxGateway) createIntentAdmission(ctx context.Context, owner core.ExecutionOwner, command nodeagent.CreateRequest) (string, int, string) {
	if _, exists := s.currentBindings()[command.StorageBindingID]; command.StorageMode != "none" && !exists {
		return "", http.StatusBadRequest, "storage_binding_missing"
	}
	if command.TimeoutSeconds > s.liveConfig().MaxTimeoutSeconds {
		return "", http.StatusBadRequest, "invalid_request"
	}
	id, manifest, _, err := s.resolveTemplate(ctx, command.TemplateID)
	if errors.Is(err, templatebuild.ErrNotReady) || errors.Is(err, templatebuild.ErrDeleting) {
		return "", http.StatusConflict, "template_not_ready"
	}
	if err != nil {
		return "", http.StatusServiceUnavailable, "template_unavailable"
	}
	// A stable intent binds the exact submitted command, not a mutable alias.
	if id != command.TemplateID {
		return "", http.StatusBadRequest, "invalid_request"
	}
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	n := s.router.byID[owner.NodeID]
	if n == nil || n.info.Owner != owner || n.policyUnknown {
		return "", http.StatusServiceUnavailable, "owner_unavailable"
	}
	if n.draining {
		return "", http.StatusConflict, "node_draining"
	}
	if n.info.PolicyVersion != n.policyVersion {
		return "", http.StatusServiceUnavailable, "policy_unavailable"
	}
	if !s.router.allowsScheduling(n, nil) {
		s.recordCapacityRejection()
		return "", http.StatusTooManyRequests, "node_capacity"
	}
	tpl, ok := n.templateFor(command.TemplateID)
	if !ok || !matchesPublication(tpl, manifest) {
		if !n.capabilityObserved {
			return "", http.StatusServiceUnavailable, "owner_unavailable"
		}
		return "", http.StatusBadRequest, "invalid_request"
	}
	return tpl.ManifestSHA256, 0, ""
}

func (s *sandboxGateway) createIntentLookupRejection(w http.ResponseWriter, err error) bool {
	var execution *nodeagent.Error
	if errors.As(err, &execution) && execution.Code == "invalid_request" {
		reject(w, http.StatusBadRequest, "invalid create intent request")
		return true
	}
	return s.createIntentRejection(w, err)
}

func (s *sandboxGateway) createIntentRejection(w http.ResponseWriter, err error) bool {
	var execution *nodeagent.Error
	if errors.Is(err, nodeagent.ErrConflict) {
		reject(w, http.StatusConflict, "operation_conflict")
		return true
	}
	if errors.As(err, &execution) {
		switch execution.Code {
		case "owner_mismatch", "owner_unpinned":
			reject(w, http.StatusConflict, "owner_mismatch")
			return true
		}
	}
	return false
}

func createIntentRefusal(err error) (int, string) {
	var execution *nodeagent.Error
	if !nodeagent.NotAccepted(err) || !errors.As(err, &execution) {
		return 0, ""
	}
	switch execution.Code {
	case "node_draining", "policy_version_conflict", "template_manifest_mismatch":
		return http.StatusConflict, execution.Code
	case "template_unavailable", "qos_policy_unavailable":
		return http.StatusServiceUnavailable, execution.Code
	case "node_capacity":
		return http.StatusTooManyRequests, execution.Code
	case "invalid_request", "storage_binding_missing", qosExceedsPolicy:
		return http.StatusBadRequest, execution.Code
	}
	return 0, ""
}

func (s *sandboxGateway) writeCreateIntent(w http.ResponseWriter, post bool, locator createIntentLocator, result nodeagent.CreateResult, unavailable bool) {
	status := http.StatusOK
	switch {
	case unavailable || result.Code == "journal_unavailable":
		if result.Acceptance != "accepted" {
			result.Acceptance = "unknown"
		}
		result.State, result.Instance = "unknown", nil
		status = http.StatusServiceUnavailable
	case result.Acceptance == "accepted" && result.State == "ready":
		i := result.Instance
		if i == nil || i.ID != locator.SandboxID || i.Owner != locator.Owner || i.State != "running" || i.AccessToken == "" || i.ExpiresAt.IsZero() {
			result.State, result.Code, result.Instance = "unknown", "evidence_inconsistent", nil
			if post {
				status = http.StatusAccepted
			}
		} else if post {
			status = http.StatusCreated
		}
	case result.Acceptance == "accepted" && result.State == "gone":
		status = http.StatusGone
	case result.Acceptance == "accepted" && result.State == "failed":
	case result.Acceptance == "unaccepted" && result.State == "not_accepted":
		status = http.StatusNotFound
	case result.Acceptance == "accepted" && (result.State == "pending" || result.State == "unknown") || result.Acceptance == "unknown" && result.State == "unknown":
		if post {
			status = http.StatusAccepted
		}
	default:
		if result.Acceptance != "accepted" {
			result.Acceptance = "unknown"
		}
		result.State, result.Code, result.Instance = "unknown", "evidence_inconsistent", nil
		if post {
			status = http.StatusAccepted
		}
	}
	s.writeCreateIntentStatus(w, locator, result, status)
}

func (s *sandboxGateway) writeCreateIntentStatus(w http.ResponseWriter, locator createIntentLocator, result nodeagent.CreateResult, status int) {
	envelope := createIntentEnvelope{Version: 1, Descriptor: locator.Descriptor, OperationID: locator.OperationID, SandboxID: locator.SandboxID, Acceptance: result.Acceptance, State: result.State, Code: result.Code}
	if status == http.StatusBadRequest && result.Code == qosExceedsPolicy {
		envelope.ErrorCode = result.Code
	}
	if result.Acceptance == "accepted" && result.State == "ready" && result.Instance != nil {
		envelope.ExpiresAt = result.Instance.ExpiresAt.UTC().Format(time.RFC3339Nano)
		var ok bool
		envelope.Sandbox, ok = s.descriptor(*result.Instance, false)
		if !ok {
			status, envelope.Code = http.StatusConflict, "runtime_version_unavailable"
		}
	}
	writeJSON(w, status, envelope)
}

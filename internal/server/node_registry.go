package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/observability"
)

var (
	ErrInvalidNodeRegistration        = errors.New("invalid node registration")
	ErrRegisteredNodeNotFound         = errors.New("registered node not found")
	ErrNodeRegistryConflict           = errors.New("node registry conflict")
	ErrNodeRemoveRequiresFenceOrForce = errors.New("cannot remove unfenced node; fence the incarnation first or pass ?force=true")
	errRegistryRevisionExhausted      = errors.New("node registry revision exhausted")

	registryIDPattern          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	registryIncarnationPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$`)
)

// RegisteredNode is an operator-defined execution endpoint, not a heartbeat.
type RegisteredNode struct {
	NodeID            string            `json:"nodeId"`
	Identity          string            `json:"identity"`
	Address           string            `json:"address"`
	Incarnation       string            `json:"incarnation"`
	Labels            map[string]string `json:"labels,omitempty"`
	Taints            []NodeTaint       `json:"taints,omitempty"`
	FencedIncarnation string            `json:"fencedIncarnation,omitempty"`
	Revision          uint64            `json:"revision"`
	UpdatedAt         time.Time         `json:"updatedAt"`

	// Desired execution policy is independent of the failover fence and
	// directory revision. Zero means no policy has been published yet.
	policyVersion  uint64
	draining       bool
	httpPortPolicy string
	tieredDemotion string
}

func (n RegisteredNode) GatewayNode() datagateway.Node {
	return datagateway.Node{ID: n.NodeID, Incarnation: n.Incarnation, Identity: n.Identity, URL: n.Address}
}

func (n RegisteredNode) Clone() RegisteredNode {
	n.Labels = maps.Clone(n.Labels)
	n.Taints = slices.Clone(n.Taints)
	return n
}

func validNodeRegistryID(id string) bool { return registryIDPattern.MatchString(id) }

// Keep explicit ports in the public address, but index every origin by its
// effective port. The registry never resolves DNS or contacts the supplied URL.
func registryAddress(raw string) (address, origin string, ok bool) {
	if !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, `\@?#%`) ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.RawPath != "" && u.RawPath != "/") {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasPrefix(host, ".") || strings.Contains(host, "..") || strings.ContainsAny(host, "[]%") {
		return "", "", false
	}
	name := strings.TrimSuffix(host, ".")
	switch name {
	case "metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal":
		return "", "", false
	}
	bracketed := strings.HasPrefix(u.Host, "[")
	if addr, err := netip.ParseAddr(name); err == nil {
		if addr.Is6() != bracketed || (bracketed && name != host) {
			return "", "", false
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
			(addr.Is4() && addr.As4() == [4]byte{255, 255, 255, 255}) {
			return "", "", false
		}
	} else if bracketed || strings.Contains(host, ":") {
		return "", "", false
	}
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", "", false
		}
		origin = net.JoinHostPort(host, "443")
		return "https://" + strings.TrimSuffix(origin, ":443"), origin, true
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil || port[0] == '0' {
		return "", "", false
	}
	origin = net.JoinHostPort(host, port)
	return "https://" + origin, origin, true
}

func validateRegistryLabels(labels map[string]string) (map[string]string, error) {
	if err := ValidateNodeLabels(labels); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidNodeRegistration, err)
	}
	if len(labels) == 0 {
		return nil, nil
	}
	return maps.Clone(labels), nil
}

func validateRegistryTaints(taints []NodeTaint) ([]NodeTaint, error) {
	if len(taints) == 0 {
		return nil, nil
	}
	if err := ValidateNodeTaints(taints); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidNodeRegistration, err)
	}
	return slices.Clone(taints), nil
}

// ValidateRegisteredNode returns a normalized record independent of the input.
func ValidateRegisteredNode(n RegisteredNode) (RegisteredNode, error) {
	n, _, err := validateRegisteredNode(n)
	return n, err
}

func validateRegisteredNode(n RegisteredNode) (RegisteredNode, string, error) {
	if !validNodeRegistryID(n.NodeID) || !validNodeRegistryID(n.Identity) {
		return RegisteredNode{}, "", fmt.Errorf("%w: invalid node ID or identity", ErrInvalidNodeRegistration)
	}
	if n.Identity != n.NodeID {
		return RegisteredNode{}, "", fmt.Errorf("%w: execution certificate identity must match node ID", ErrInvalidNodeRegistration)
	}
	if !registryIncarnationPattern.MatchString(n.Incarnation) || (n.FencedIncarnation != "" && n.FencedIncarnation != n.Incarnation) {
		return RegisteredNode{}, "", fmt.Errorf("%w: invalid incarnation or fence", ErrInvalidNodeRegistration)
	}
	if n.Revision > math.MaxInt64 || n.policyVersion > math.MaxInt64 || n.draining && n.policyVersion == 0 {
		return RegisteredNode{}, "", fmt.Errorf("%w: revision out of range", ErrInvalidNodeRegistration)
	}
	address, origin, ok := registryAddress(n.Address)
	if !ok {
		return RegisteredNode{}, "", fmt.Errorf("%w: fixed HTTPS origin required", ErrInvalidNodeRegistration)
	}
	labels, err := validateRegistryLabels(n.Labels)
	if err != nil {
		return RegisteredNode{}, "", err
	}
	n.Taints, err = validateRegistryTaints(n.Taints)
	if err != nil {
		return RegisteredNode{}, "", err
	}
	n.Address, n.Labels = address, labels
	return n, origin, nil
}

// The Stream 1 projection is intentionally bounded in age and size. Exact
// lookups retain authority over all retired incarnations indefinitely.
const (
	recentTombstoneWindow = 48 * time.Hour
	recentTombstoneLimit  = 1024
)

type nodeIncarnation struct {
	nodeID, incarnation string
}

// NodeFenceTombstone records retirement, not proof of native teardown.
type NodeFenceTombstone struct {
	NodeID, Incarnation string
	FencedAt            time.Time
}

// NodeRegistryStore returns a cluster revision independent of the surviving
// rows. A successful delete therefore invalidates directory snapshots too.
type NodeRegistryStore interface {
	RegisterNode(ctx context.Context, node RegisteredNode) (RegisteredNode, error)
	UpdateNodeLabels(ctx context.Context, nodeID string, expectedRevision uint64, labels map[string]string) (RegisteredNode, error)
	UpdateNodeTaints(ctx context.Context, nodeID string, expectedRevision uint64, taints []NodeTaint) (RegisteredNode, error)
	FenceNodeIncarnation(ctx context.Context, nodeID, incarnation string) (RegisteredNode, error)
	RemoveNode(ctx context.Context, nodeID string, expectedRevision uint64) error
	ListNodes(ctx context.Context) ([]RegisteredNode, uint64, error)
	// ListNodeDirectory reads nodes, recent tombstones and the revision from
	// the same view. Tombstones are ordered newest first, with stable ties.
	ListNodeDirectory(ctx context.Context) ([]RegisteredNode, []NodeFenceTombstone, uint64, error)
	IsIncarnationTombstoned(ctx context.Context, nodeID, incarnation string) (bool, error)
}

// Both backends validate before acquiring their write lock, then make the same
// CAS and replay decisions against the row read under that lock.
type registryMutation uint8

const (
	registryRegister registryMutation = iota
	registryRelabel
	registryRetaint
	registryFence
	registryRemove
)

func (op registryMutation) prepare(n RegisteredNode) (RegisteredNode, string, error) {
	if op == registryRegister {
		return validateRegisteredNode(n)
	}
	if !validNodeRegistryID(n.NodeID) {
		return RegisteredNode{}, "", fmt.Errorf("%w: invalid node ID", ErrInvalidNodeRegistration)
	}
	if op == registryFence {
		if !registryIncarnationPattern.MatchString(n.Incarnation) {
			return RegisteredNode{}, "", fmt.Errorf("%w: invalid incarnation", ErrInvalidNodeRegistration)
		}
	} else if n.Revision == 0 || n.Revision > math.MaxInt64 {
		return RegisteredNode{}, "", fmt.Errorf("%w: invalid expected revision", ErrInvalidNodeRegistration)
	}
	var err error
	switch op {
	case registryRelabel:
		n.Labels, err = validateRegistryLabels(n.Labels)
	case registryRetaint:
		n.Taints, err = validateRegistryTaints(n.Taints)
	}
	return n, "", err
}

// A zero current revision denotes a missing row. A false change result never
// consumes a revision or consults the clock.
func (op registryMutation) apply(current, n RegisteredNode) (RegisteredNode, bool, error) {
	if current.Revision == 0 {
		if op != registryRegister {
			return RegisteredNode{}, false, ErrRegisteredNodeNotFound
		}
		if n.Revision != 0 {
			return RegisteredNode{}, false, ErrNodeRegistryConflict
		}
		return n, true, nil
	}
	if op == registryFence {
		if current.Incarnation != n.Incarnation {
			return RegisteredNode{}, false, ErrNodeRegistryConflict
		}
		if current.FencedIncarnation == n.Incarnation {
			return current, false, nil
		}
		current.FencedIncarnation = n.Incarnation
		return current, true, nil
	}
	if op == registryRegister && n.Revision == 0 {
		if n.Identity == current.Identity && n.Address == current.Address && n.Incarnation == current.Incarnation &&
			maps.Equal(n.Labels, current.Labels) && slices.Equal(n.Taints, current.Taints) &&
			(n.FencedIncarnation == "" || n.FencedIncarnation == current.FencedIncarnation) {
			return current, false, nil
		}
		return RegisteredNode{}, false, ErrNodeRegistryConflict
	}
	if n.Revision != current.Revision {
		return RegisteredNode{}, false, ErrNodeRegistryConflict
	}
	switch op {
	case registryRegister:
		if n.Incarnation == current.Incarnation {
			if n.policyVersion <= current.policyVersion {
				n.policyVersion, n.draining, n.httpPortPolicy = current.policyVersion, current.draining, current.httpPortPolicy
				n.tieredDemotion = current.tieredDemotion
			}
			if n.FencedIncarnation == "" {
				n.FencedIncarnation = current.FencedIncarnation
			}
		}
		return n, true, nil
	case registryRelabel:
		current.Labels = n.Labels
	case registryRetaint:
		current.Taints = n.Taints
	}
	return current, true, nil
}

func (op registryMutation) retires(current, next RegisteredNode) bool {
	return current.Revision != 0 && (op == registryRemove || op == registryRegister && current.Incarnation != next.Incarnation)
}

// InMemoryNodeRegistry is ready to use at its zero value. It is non-durable
// and intended for development only; use PostgreSQL for durable fencing.
// Configure Now and ClusterID before use; an empty cluster ID disables route-tag checking.
type InMemoryNodeRegistry struct {
	Now       func() time.Time
	ClusterID string

	mu         sync.RWMutex
	nodes      map[string]memoryRegistryEntry
	tombstones map[nodeIncarnation]struct{}
	recent     []NodeFenceTombstone // capped, sorted newest first
	revision   uint64
}

type memoryRegistryEntry struct {
	node        RegisteredNode
	origin, tag string
}

func NewInMemoryNodeRegistry() *InMemoryNodeRegistry { return &InMemoryNodeRegistry{} }

func (s *InMemoryNodeRegistry) RegisterNode(ctx context.Context, node RegisteredNode) (RegisteredNode, error) {
	return s.write(ctx, registryRegister, node)
}

func (s *InMemoryNodeRegistry) UpdateNodeLabels(ctx context.Context, nodeID string, expectedRevision uint64, labels map[string]string) (RegisteredNode, error) {
	return s.write(ctx, registryRelabel, RegisteredNode{NodeID: nodeID, Revision: expectedRevision, Labels: labels})
}

func (s *InMemoryNodeRegistry) UpdateNodeTaints(ctx context.Context, nodeID string, expectedRevision uint64, taints []NodeTaint) (RegisteredNode, error) {
	return s.write(ctx, registryRetaint, RegisteredNode{NodeID: nodeID, Revision: expectedRevision, Taints: taints})
}

func (s *InMemoryNodeRegistry) FenceNodeIncarnation(ctx context.Context, nodeID, incarnation string) (RegisteredNode, error) {
	return s.write(ctx, registryFence, RegisteredNode{NodeID: nodeID, Incarnation: incarnation})
}

func (s *InMemoryNodeRegistry) RemoveNode(ctx context.Context, nodeID string, expectedRevision uint64) error {
	_, err := s.write(ctx, registryRemove, RegisteredNode{NodeID: nodeID, Revision: expectedRevision})
	return err
}

func (s *InMemoryNodeRegistry) write(ctx context.Context, op registryMutation, request RegisteredNode) (RegisteredNode, error) {
	n, origin, err := op.prepare(request)
	if err != nil {
		return RegisteredNode{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RegisteredNode{}, err
	}
	if op == registryRegister {
		if _, retired := s.tombstones[nodeIncarnation{n.NodeID, n.Incarnation}]; retired {
			return RegisteredNode{}, ErrNodeRegistryConflict
		}
	}
	entry := s.nodes[n.NodeID]
	n, changed, err := op.apply(entry.node, n)
	if err != nil || !changed {
		return n.Clone(), err
	}
	if op == registryRegister {
		entry.origin = origin
		if s.ClusterID != "" {
			entry.tag = core.ExecutionRouteTag(n.NodeID, n.Incarnation, s.ClusterID)
		}
		for id, other := range s.nodes {
			if id != n.NodeID && (other.node.Identity == n.Identity || other.origin == origin || (entry.tag != "" && other.tag == entry.tag)) {
				return RegisteredNode{}, ErrNodeRegistryConflict
			}
		}
	}
	if s.revision == math.MaxInt64 {
		return RegisteredNode{}, errRegistryRevisionExhausted
	}
	now := s.now()
	if op.retires(entry.node, n) {
		s.retire(NodeFenceTombstone{entry.node.NodeID, entry.node.Incarnation, now})
	}
	s.revision++
	if op == registryRemove {
		delete(s.nodes, n.NodeID)
		return RegisteredNode{}, nil
	}
	n.Revision, n.UpdatedAt = s.revision, now
	entry.node = n
	if s.nodes == nil {
		s.nodes = make(map[string]memoryRegistryEntry)
	}
	s.nodes[n.NodeID] = entry
	return n.Clone(), nil
}

// The caller holds the registry write lock. Keep the bounded projection
// ordered at retirement time so polling never scans the durable-key mirror.
func (s *InMemoryNodeRegistry) retire(t NodeFenceTombstone) {
	if s.tombstones == nil {
		s.tombstones = make(map[nodeIncarnation]struct{})
	}
	s.tombstones[nodeIncarnation{t.NodeID, t.Incarnation}] = struct{}{}
	i, _ := slices.BinarySearchFunc(s.recent, t, func(a, b NodeFenceTombstone) int {
		if cmp := b.FencedAt.Compare(a.FencedAt); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.NodeID, b.NodeID); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Incarnation, b.Incarnation)
	})
	if i == recentTombstoneLimit {
		return
	}
	if len(s.recent) == recentTombstoneLimit {
		copy(s.recent[i+1:], s.recent[i:])
		s.recent[i] = t
	} else {
		s.recent = slices.Insert(s.recent, i, t)
	}
}

func (s *InMemoryNodeRegistry) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *InMemoryNodeRegistry) ListNodes(ctx context.Context) ([]RegisteredNode, uint64, error) {
	nodes, _, rev, err := s.list(ctx, false)
	return nodes, rev, err
}

func (s *InMemoryNodeRegistry) ListNodeDirectory(ctx context.Context) ([]RegisteredNode, []NodeFenceTombstone, uint64, error) {
	return s.list(ctx, true)
}

func (s *InMemoryNodeRegistry) list(ctx context.Context, directory bool) ([]RegisteredNode, []NodeFenceTombstone, uint64, error) {
	s.mu.RLock()
	if err := ctx.Err(); err != nil {
		s.mu.RUnlock()
		return nil, nil, 0, err
	}
	nodes := make([]RegisteredNode, 0, len(s.nodes))
	for _, entry := range s.nodes {
		nodes = append(nodes, entry.node.Clone())
	}
	var recent []NodeFenceTombstone
	if directory && len(s.recent) != 0 {
		cutoff := s.now().Add(-recentTombstoneWindow)
		count := sort.Search(len(s.recent), func(i int) bool { return s.recent[i].FencedAt.Before(cutoff) })
		recent = slices.Clone(s.recent[:count])
	}
	rev := s.revision
	s.mu.RUnlock()
	slices.SortFunc(nodes, func(a, b RegisteredNode) int { return strings.Compare(a.NodeID, b.NodeID) })
	return nodes, recent, rev, nil
}

func (s *InMemoryNodeRegistry) IsIncarnationTombstoned(ctx context.Context, nodeID, incarnation string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, retired := s.tombstones[nodeIncarnation{nodeID, incarnation}]
	return retired, nil
}

type NodeRegistryAPIConfig struct {
	Store              NodeRegistryStore
	ControllerIdentity string
	Authorize          func(*http.Request) bool
	ReservedIdentity   func(string) bool
	MaxBodyBytes       int64
	CheckRemoveAllowed func(context.Context, RegisteredNode) error
	OnMutation         func(context.Context)
}

type NodeRegistryAPI struct {
	cfg NodeRegistryAPIConfig
	mux *http.ServeMux
}

func NewNodeRegistryAPI(cfg NodeRegistryAPIConfig) (*NodeRegistryAPI, error) {
	if cfg.Store == nil {
		return nil, errors.New("node registry store required")
	}
	if cfg.Authorize == nil {
		identity := cfg.ControllerIdentity
		if !validNodeRegistryID(identity) {
			return nil, errors.New("valid controller identity required")
		}
		cfg.Authorize = func(r *http.Request) bool { return verifiedRole(r, identity) }
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 64 << 10
	}
	a := &NodeRegistryAPI{cfg: cfg, mux: http.NewServeMux()}
	a.RegisterRoutes(a.mux)
	return a, nil
}

func (a *NodeRegistryAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.mux.ServeHTTP(w, r) }

func (a *NodeRegistryAPI) RegisterRoutes(mux *http.ServeMux) {
	handle := func(pattern string, next http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !a.cfg.Authorize(r) {
				reject(w, http.StatusForbidden, "controller certificate required")
				return
			}
			observability.MarkTraceAuthorized(r.Context())
			if r.URL.ForceQuery || (r.Method != http.MethodDelete && r.URL.RawQuery != "") {
				reject(w, http.StatusBadRequest, "unexpected registry query")
				return
			}
			next(w, r)
		})
	}
	handle("GET /internal/nodes/registry", a.list)
	handle("POST /internal/nodes/register", a.register)
	handle("PUT /internal/nodes/{id}/labels", a.labels)
	handle("PUT /internal/nodes/{id}/taints", a.taints)
	handle("POST /internal/nodes/{id}/fence", a.fence)
	handle("DELETE /internal/nodes/{id}", a.remove)
}

func (a *NodeRegistryAPI) decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, a.cfg.MaxBodyBytes))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(&struct{}{}) == io.EOF
}

func registryBodyEmpty(r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var first [1]byte
	_, err := io.ReadFull(r.Body, first[:])
	return err == io.EOF
}

func registryReply(w http.ResponseWriter, status int, result any, err error) {
	switch {
	case errors.Is(err, ErrInvalidNodeRegistration):
		reject(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrRegisteredNodeNotFound):
		reject(w, http.StatusNotFound, ErrRegisteredNodeNotFound.Error())
	case errors.Is(err, ErrNodeRegistryConflict):
		reject(w, http.StatusConflict, ErrNodeRegistryConflict.Error())
	case errors.Is(err, ErrNodeRemoveRequiresFenceOrForce):
		rejectNodeCleanupConflict(w, "node_active_unfenced", ErrNodeRemoveRequiresFenceOrForce.Error())
	case err != nil:
		reject(w, http.StatusServiceUnavailable, "node registry unavailable")
	case status == http.StatusNoContent:
		w.WriteHeader(status)
	default:
		writeJSON(w, status, result)
	}
}

func (a *NodeRegistryAPI) list(w http.ResponseWriter, r *http.Request) {
	if !registryBodyEmpty(r) {
		reject(w, http.StatusBadRequest, "registry list requires an empty body")
		return
	}
	nodes, rev, err := a.cfg.Store.ListNodes(r.Context())
	registryReply(w, http.StatusOK, map[string]any{"revision": rev, "nodes": nodes}, err)
}

type registerNodeRequest struct {
	NodeID           string            `json:"nodeId"`
	Identity         string            `json:"identity"`
	Address          string            `json:"address"`
	Incarnation      string            `json:"incarnation"`
	Labels           map[string]string `json:"labels,omitempty"`
	Taints           []NodeTaint       `json:"taints,omitempty"`
	Revision         uint64            `json:"revision,omitempty"`
	ExpectedRevision uint64            `json:"expectedRevision,omitempty"`
}

func (a *NodeRegistryAPI) register(w http.ResponseWriter, r *http.Request) {
	var req registerNodeRequest
	if !a.decode(w, r, &req) || a.reservedIdentity(req.NodeID) || a.reservedIdentity(req.Identity) ||
		(req.Revision != 0 && req.ExpectedRevision != 0 && req.Revision != req.ExpectedRevision) {
		reject(w, http.StatusBadRequest, ErrInvalidNodeRegistration.Error())
		return
	}
	if err := ValidateNodeLabels(req.Labels); err != nil {
		registryReply(w, 0, nil, fmt.Errorf("%w: %v", ErrInvalidNodeRegistration, err))
		return
	}
	revision := max(req.Revision, req.ExpectedRevision)
	status := http.StatusOK
	if revision == 0 {
		status = http.StatusCreated
	}
	node, err := a.cfg.Store.RegisterNode(r.Context(), RegisteredNode{
		NodeID: req.NodeID, Identity: req.Identity, Address: req.Address,
		Incarnation: req.Incarnation, Labels: req.Labels, Taints: req.Taints, Revision: revision,
	})
	a.mutationReply(w, r, status, node, err)
}

func (a *NodeRegistryAPI) reservedIdentity(id string) bool {
	return id != "" && (id == a.cfg.ControllerIdentity || a.cfg.ReservedIdentity != nil && a.cfg.ReservedIdentity(id))
}

func (a *NodeRegistryAPI) labels(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExpectedRevision uint64            `json:"expectedRevision"`
		Labels           map[string]string `json:"labels"`
	}
	if !a.decode(w, r, &req) || req.ExpectedRevision == 0 || req.Labels == nil {
		reject(w, http.StatusBadRequest, "expectedRevision and labels required")
		return
	}
	if err := ValidateNodeLabels(req.Labels); err != nil {
		registryReply(w, 0, nil, fmt.Errorf("%w: %v", ErrInvalidNodeRegistration, err))
		return
	}
	node, err := a.cfg.Store.UpdateNodeLabels(r.Context(), r.PathValue("id"), req.ExpectedRevision, req.Labels)
	registryReply(w, http.StatusOK, node, err)
}

func (a *NodeRegistryAPI) taints(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExpectedRevision uint64      `json:"expectedRevision"`
		Taints           []NodeTaint `json:"taints"`
	}
	if !a.decode(w, r, &req) || req.ExpectedRevision == 0 || req.Taints == nil {
		reject(w, http.StatusBadRequest, "expectedRevision and taints required")
		return
	}
	node, err := a.cfg.Store.UpdateNodeTaints(r.Context(), r.PathValue("id"), req.ExpectedRevision, req.Taints)
	registryReply(w, http.StatusOK, node, err)
}

func (a *NodeRegistryAPI) fence(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Incarnation string `json:"incarnation"`
	}
	if !a.decode(w, r, &req) || req.Incarnation == "" {
		reject(w, http.StatusBadRequest, "incarnation required")
		return
	}
	node, err := a.cfg.Store.FenceNodeIncarnation(r.Context(), r.PathValue("id"), req.Incarnation)
	a.mutationReply(w, r, http.StatusOK, node, err)
}

func (a *NodeRegistryAPI) mutationReply(w http.ResponseWriter, r *http.Request, status int, result any, err error) {
	if err == nil && a.cfg.OnMutation != nil {
		a.cfg.OnMutation(r.Context())
	}
	registryReply(w, status, result, err)
}

func (a *NodeRegistryAPI) remove(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid registry removal query")
		return
	}
	for key, values := range q {
		if (key != "expectedRevision" && key != "force") || len(values) != 1 {
			reject(w, http.StatusBadRequest, "invalid registry removal query")
			return
		}
	}
	force := q.Get("force") == "true"
	if q.Has("force") && !force && q.Get("force") != "false" {
		reject(w, http.StatusBadRequest, "force must be true or false")
		return
	}

	var req struct {
		ExpectedRevision uint64 `json:"expectedRevision"`
		Force            *bool  `json:"force"`
	}
	if q.Has("expectedRevision") {
		req.ExpectedRevision, err = strconv.ParseUint(q.Get("expectedRevision"), 10, 64)
		if err != nil || !registryBodyEmpty(r) {
			reject(w, http.StatusBadRequest, "invalid expectedRevision or unexpected body")
			return
		}
	} else {
		var raw json.RawMessage
		if !a.decode(w, r, &raw) || parseNodeCleanupRequest(raw, &req, "expectedRevision", "force") != nil ||
			(q.Has("force") && req.Force != nil) {
			reject(w, http.StatusBadRequest, "invalid registry removal")
			return
		}
	}
	if req.ExpectedRevision == 0 {
		reject(w, http.StatusBadRequest, "expectedRevision required")
		return
	}
	if req.Force != nil {
		force = *req.Force
	}

	ctx, id := r.Context(), r.PathValue("id")
	if !validNodeRegistryID(id) {
		registryReply(w, 0, nil, ErrInvalidNodeRegistration)
		return
	}
	if !force {
		node, err := lookupRegisteredNode(ctx, a.cfg.Store, id)
		if err == nil {
			switch {
			case node.Revision != req.ExpectedRevision:
				err = ErrNodeRegistryConflict
			case node.fenced():
			case a.cfg.CheckRemoveAllowed != nil:
				err = a.cfg.CheckRemoveAllowed(ctx, node)
			default:
				err = ErrNodeRemoveRequiresFenceOrForce
			}
		}
		if err != nil {
			registryReply(w, 0, nil, err)
			return
		}
	}
	err = a.cfg.Store.RemoveNode(ctx, id, req.ExpectedRevision)
	a.mutationReply(w, r, http.StatusNoContent, nil, err)
}

func lookupRegisteredNode(ctx context.Context, store NodeRegistryStore, id string) (RegisteredNode, error) {
	nodes, _, err := store.ListNodes(ctx)
	if err != nil {
		return RegisteredNode{}, err
	}
	for _, n := range nodes {
		if n.NodeID == id {
			return n, nil
		}
	}
	return RegisteredNode{}, ErrRegisteredNodeNotFound
}

func (n RegisteredNode) fenced() bool {
	return n.FencedIncarnation != "" && n.FencedIncarnation == n.Incarnation
}

type NodeDirectorySnapshot struct {
	Revision           uint64
	Nodes              []RegisteredNode
	RecentTombstones   []NodeFenceTombstone
	ByID               map[string]RegisteredNode
	NodeLabels         map[string]map[string]string
	NodeTaints         map[string][]NodeTaint `json:"nodeTaints,omitempty"`
	FencedIncarnations map[string]string
	GatewayNodes       []datagateway.Node
}

func buildNodeDirectory(nodes []RegisteredNode, rev uint64, recent ...NodeFenceTombstone) NodeDirectorySnapshot {
	s := NodeDirectorySnapshot{
		Revision: rev, Nodes: make([]RegisteredNode, len(nodes)),
		ByID: make(map[string]RegisteredNode, len(nodes)), NodeLabels: make(map[string]map[string]string, len(nodes)),
		NodeTaints:   make(map[string][]NodeTaint),
		GatewayNodes: make([]datagateway.Node, 0, len(nodes)),
	}
	for i, n := range nodes {
		s.Nodes[i] = n.Clone()
		s.ByID[n.NodeID] = n.Clone()
		s.NodeLabels[n.NodeID] = maps.Clone(n.Labels)
		if len(n.Taints) != 0 {
			s.NodeTaints[n.NodeID] = slices.Clone(n.Taints)
		}
		if !n.fenced() {
			s.GatewayNodes = append(s.GatewayNodes, n.GatewayNode())
		}
	}
	s.setTombstones(slices.Clone(recent))
	return s
}

// Active rows take precedence, even when fenced. For an absent node, the
// first tombstone in newest-first order is the only one the wire map can hold.
func (s *NodeDirectorySnapshot) setTombstones(recent []NodeFenceTombstone) {
	s.RecentTombstones = recent
	s.FencedIncarnations = make(map[string]string)
	for _, n := range s.Nodes {
		if n.fenced() {
			s.FencedIncarnations[n.NodeID] = n.Incarnation
		}
	}
	for _, t := range recent {
		if _, active := s.ByID[t.NodeID]; !active && s.FencedIncarnations[t.NodeID] == "" {
			s.FencedIncarnations[t.NodeID] = t.Incarnation
		}
	}
}

type NodeDirectoryWatcherConfig struct {
	Store        NodeRegistryStore
	PollInterval time.Duration
	PollTimeout  time.Duration
	OnUpdate     func(context.Context, NodeDirectorySnapshot) error
	OnError      func(error)
}

type NodeDirectoryWatcherStats struct {
	Polls, Applied, Skipped, Errors uint64
}

type NodeDirectoryWatcher struct {
	cfg                             NodeDirectoryWatcherConfig
	pollMu                          sync.Mutex
	current                         atomic.Pointer[NodeDirectorySnapshot]
	lastSuccess                     atomic.Pointer[time.Time]
	polls, applied, skipped, errors atomic.Uint64

	loopMu sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func NewNodeDirectoryWatcher(cfg NodeDirectoryWatcherConfig) (*NodeDirectoryWatcher, error) {
	if cfg.Store == nil || cfg.PollInterval < 0 || cfg.PollTimeout < 0 {
		return nil, errors.New("invalid node directory watcher configuration")
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.PollTimeout == 0 {
		cfg.PollTimeout = 5 * time.Second
	}
	return &NodeDirectoryWatcher{cfg: cfg}, nil
}

func (w *NodeDirectoryWatcher) Stats() NodeDirectoryWatcherStats {
	return NodeDirectoryWatcherStats{
		Polls: w.polls.Load(), Applied: w.applied.Load(), Skipped: w.skipped.Load(), Errors: w.errors.Load(),
	}
}

func (w *NodeDirectoryWatcher) AppliedRevision() uint64 {
	if s := w.current.Load(); s != nil {
		return s.Revision
	}
	return 0
}

func (w *NodeDirectoryWatcher) Snapshot() (NodeDirectorySnapshot, bool) {
	s := w.current.Load()
	if s == nil {
		return NodeDirectorySnapshot{}, false
	}
	return buildNodeDirectory(s.Nodes, s.Revision, s.RecentTombstones...), true
}

func (w *NodeDirectoryWatcher) stale(now time.Time) bool {
	last := w.lastSuccess.Load()
	if last == nil {
		return true
	}
	age := now.Sub(*last)
	return age > 30*time.Second && age/2 > w.cfg.PollInterval
}

// PollOnce serializes delivery with publication. The pointer itself distinguishes
// an unapplied directory from the legitimate initial snapshot at revision zero.
func (w *NodeDirectoryWatcher) PollOnce(ctx context.Context) (bool, error) {
	w.pollMu.Lock()
	defer w.pollMu.Unlock()
	w.polls.Add(1)
	pollCtx, cancel := context.WithTimeout(ctx, w.cfg.PollTimeout)
	nodes, recent, rev, err := w.cfg.Store.ListNodeDirectory(pollCtx)
	cancel()
	polledAt := time.Now()
	if err == nil {
		if current := w.current.Load(); current != nil && rev <= current.Revision {
			if rev == current.Revision {
				if !slices.Equal(recent, current.RecentTombstones) {
					// Only the time-bounded projection changed; the active
					// directory is immutable and needs no router re-apply.
					next := *current
					next.setTombstones(recent)
					w.current.Store(&next)
					w.lastSuccess.Store(&polledAt)
					w.applied.Add(1)
					return true, nil
				}
				w.lastSuccess.Store(&polledAt)
			}
			w.skipped.Add(1)
			return false, nil
		}
		if w.cfg.OnUpdate != nil {
			// A consumer may retain or modify its own copy, even on failure.
			err = w.cfg.OnUpdate(ctx, buildNodeDirectory(nodes, rev, recent...))
		}
	}
	if err != nil {
		w.errors.Add(1)
		if w.cfg.OnError != nil {
			w.cfg.OnError(err)
		}
		return false, err
	}
	snapshot := buildNodeDirectory(nodes, rev, recent...)
	w.current.Store(&snapshot)
	w.lastSuccess.Store(&polledAt)
	w.applied.Add(1)
	return true, nil
}

func (w *NodeDirectoryWatcher) Start(ctx context.Context) {
	w.loopMu.Lock()
	defer w.loopMu.Unlock()
	if w.done != nil {
		return
	}
	ctx, w.cancel = context.WithCancel(ctx)
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		ticker := time.NewTicker(w.cfg.PollInterval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			_, _ = w.PollOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Stop is a no-op before Start. All callers join the same background loop.
func (w *NodeDirectoryWatcher) Stop() {
	w.loopMu.Lock()
	cancel, done := w.cancel, w.done
	w.loopMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

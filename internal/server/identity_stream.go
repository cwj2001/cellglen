package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
)

type signedMembership struct {
	full, directory controlstreams.IdentityTopologySnapshot
	changed         chan struct{}
}

type identityStream struct {
	mu       sync.Mutex
	current  atomic.Pointer[signedMembership]
	unsigned atomic.Pointer[controlstreams.IdentityTopologySnapshot]
	signer   *streamSigner // Protected by mu, including private key destruction.
	closed   bool

	// A successful poll can age tombstones out without changing the store
	// revision. Track that local generation as well as DirectoryRevision.
	projected *NodeDirectorySnapshot
	// Only a successful local projection advances this baseline. Installing
	// a peer's head must not turn our stale view into a new local update.
	staticNodes  []controlstreams.NodeDirectoryRow
	staticFences map[string]string
	ttl          time.Duration
	renewMargin  time.Duration
}

type streamSigner struct {
	key        ed25519.PrivateKey
	id, path   string
	verifyKeys map[string]string
}

func (stream *identityStream) close() {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	stream.closed = true
	if stream.signer != nil {
		clear(stream.signer.key)
		stream.signer = nil
	}
}

func identityConfig(cfg *Config) controlstreams.IdentityTopologySnapshot {
	return controlstreams.IdentityTopologySnapshot{
		SchemaVersion: 1, ClusterID: cfg.ClusterID, ControlPlaneURLs: cfg.ControlPlaneURLs,
		ControllerIdentities:  controlstreams.Controllers(cfg.ControllerIdentity, cfg.ControllerIdentities),
		DataGatewayIdentities: cfg.DataGatewayIdentities, MetricsIdentity: cfg.MetricsIdentity,
		RevokedSerials: cfg.RevokedSerials,
	}
}

func (s *Server) membership() controlstreams.IdentityTopologySnapshot {
	if p := s.identityStream.current.Load(); p != nil {
		return p.full
	}
	if m := s.identityStream.unsigned.Load(); m != nil {
		return *m
	}
	return identityConfig(&s.cfg)
}

func (s *Server) reservedStreamIdentity(id string) bool {
	m := s.membership()
	return controlstreams.AllowsName(m.ControllerIdentities, id) || controlstreams.AllowsName(m.DataGatewayIdentities, id) || m.MetricsIdentity != nil && m.MetricsIdentity.CommonName == id
}

func (s *Server) controllerPeer(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	if !s.membership().ControllerMatches(leaf) {
		return false
	}
	if s.router == nil {
		return true
	}
	s.router.mu.RLock()
	node := s.router.byID[leaf.Subject.CommonName]
	s.router.mu.RUnlock()
	return node == nil
}

type streamPeerMode uint8

const (
	peerFullIdentity streamPeerMode = iota
	peerSlimDirectory
	peerPolicyRead
	peerActiveExecutionNode
)

func (s *Server) streamPeer(r *http.Request, mode streamPeerMode) (string, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	cert := r.TLS.PeerCertificates[0]
	m := s.membership()
	if m.Revoked(cert) || controlstreams.Matches(m.ControllerIdentities, cert) || m.MetricsIdentity != nil && m.MetricsIdentity.Matches(cert) {
		return "", false
	}
	id := cert.Subject.CommonName
	if controlstreams.Matches(m.DataGatewayIdentities, cert) {
		switch mode {
		case peerFullIdentity, peerSlimDirectory, peerPolicyRead:
			return id, true
		default:
			return "", false
		}
	}
	if mode == peerSlimDirectory || id == "" || id == s.cfg.ControllerIdentity || s.reservedStreamIdentity(id) {
		return "", false
	}
	s.router.mu.RLock()
	n := s.router.byID[id]
	remote := n != nil && n.config.Address != ""
	active := remote && !s.isNodeFencedLocked(n)
	s.router.mu.RUnlock()
	switch mode {
	case peerPolicyRead, peerActiveExecutionNode:
		return id, active
	case peerFullIdentity:
		// Revocation must still reach a fenced worker, even between the
		// registry commit and the signed stream CAS. This is not authority
		// to poll policy or obtain credentials.
		if n != nil {
			return id, remote
		}
		if s.cfg.NodeFailover != nil && s.cfg.NodeFailover.FencedIncarnations[id] != "" {
			return id, true
		}
		if s.directory != nil {
			if d := s.directory.current.Load(); d != nil {
				for _, t := range d.RecentTombstones {
					if t.NodeID == id && time.Since(t.FencedAt) <= recentTombstoneWindow {
						return id, true
					}
				}
				if d.Revision >= m.DirectoryRevision {
					return id, d.ByID[id].FencedIncarnation != ""
				}
			}
		}
		return id, m.FencedIncarnations[id] != "" && time.Since(m.IssuedAt) <= recentTombstoneWindow
	default:
		return "", false
	}
}

// ReadStreamSigningSeed loads an owned 0600 raw or base64 Ed25519 seed.
// The caller must clear the returned bytes after use.
func ReadStreamSigningSeed(path string) ([]byte, error) {
	raw, err := core.ReadPrivateReloadFile(path)
	if err != nil {
		return nil, errors.New("cannot read private stream signing key")
	}
	if len(raw) == ed25519.SeedSize {
		return raw, nil
	}
	defer clear(raw)
	encoded := bytes.TrimSpace(raw)
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(seed, encoded)
	if err != nil || n != ed25519.SeedSize {
		clear(seed)
		return nil, errors.New("stream signing key must be an Ed25519 seed")
	}
	return seed[:n], nil
}

func loadStreamSigner(cfg *Config) (*streamSigner, error) {
	seed, err := ReadStreamSigningSeed(cfg.StreamSigningKeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	keys, err := controlstreams.SignerVerifyKeys(cfg.StreamSigningKeyID, key.Public().(ed25519.PublicKey), cfg.PreviousStreamVerifyKeys)
	if err != nil {
		clear(key)
		return nil, err
	}
	return &streamSigner{key: key, id: cfg.StreamSigningKeyID, path: cfg.StreamSigningKeyFile, verifyKeys: keys}, nil
}

// Hash only the mounted authority declaration. Roles and serials are sets;
// endpoint order matters for failover. Never include the clock, live directory,
// accumulated revocations or signer bytes in this restart comparison.
func bootstrapDigest(cfg *Config, legacySignerID string) (string, error) {
	canonical := identityConfig(cfg)
	canonical.SignerKeyID = legacySignerID
	byIdentity := func(a, b controlstreams.RoleIdentity) int {
		if n := strings.Compare(a.CommonName, b.CommonName); n != 0 {
			return n
		}
		return strings.Compare(a.SPIFFESAN, b.SPIFFESAN)
	}
	canonical.ControllerIdentities = slices.Clone(canonical.ControllerIdentities)
	canonical.DataGatewayIdentities = slices.Clone(canonical.DataGatewayIdentities)
	slices.SortFunc(canonical.ControllerIdentities, byIdentity)
	slices.SortFunc(canonical.DataGatewayIdentities, byIdentity)
	canonical.RevokedSerials = slices.Clone(canonical.RevokedSerials)
	slices.Sort(canonical.RevokedSerials)
	canonical.RevokedSerials = slices.Compact(canonical.RevokedSerials)
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Stage the entire signer off-lock. Only a verified, committed head can make
// the candidate live. Credential ticks must not reapply the mounted roles.
func (s *Server) reloadIdentity(ctx context.Context, cfg *Config, applyRoles bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stream := &s.identityStream
	if (cfg.StreamSigningKeyFile == "") != (s.cfg.StreamSigningKeyFile == "") {
		return errors.New("enabling or disabling stream signing requires restart")
	}
	if cfg.StreamSigningKeyFile == "" {
		if applyRoles {
			next := identityConfig(cfg)
			stream.unsigned.Store(&next)
		}
		return nil
	}
	candidate, err := loadStreamSigner(cfg)
	if err != nil {
		return err
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	defer func() {
		if stream.signer != candidate {
			clear(candidate.key)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if stream.closed {
		return errors.New("identity stream closed")
	}
	active := stream.signer
	if active != nil && candidate.id == active.id && candidate.path == active.path && maps.Equal(candidate.verifyKeys, active.verifyKeys) {
		if !applyRoles {
			return nil
		}
		return s.refreshIdentityLocked(ctx, cfg, active)
	}
	if !applyRoles {
		cfg = nil
	}
	err = s.refreshIdentityLocked(ctx, cfg, candidate)
	if errors.Is(err, store.ErrConflict) {
		// A competing bootstrap/renewal committed first. Re-evaluate the
		// mounted roles and boot marker against its authenticated head.
		return s.refreshIdentityLocked(ctx, cfg, candidate)
	}
	return err
}

// Membership has a distinct store, writer lock and wakeup channel. A slow or
// rejected governance change never delays fence publication. Directory entries
// come only from authenticated owners and the versioned registry snapshot.
func (s *Server) refreshIdentity(ctx context.Context, cfg *Config) error {
	if cfg != nil {
		return s.reloadIdentity(ctx, cfg, true)
	}
	stream := &s.identityStream
	refresh := func() error {
		stream.mu.Lock()
		defer stream.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if stream.signer == nil {
			return nil
		}
		return s.refreshIdentityLocked(ctx, nil, stream.signer)
	}
	err := refresh()
	if !errors.Is(err, store.ErrConflict) {
		return err
	}
	// Sync takes the same writer lock. Never recurse while holding it,
	// and never let the winning renewal swallow a newer local fence.
	if err := s.syncIdentityHead(ctx); err != nil {
		return err
	}
	if s.directory != nil && s.directory.AppliedRevision() > s.membership().DirectoryRevision {
		return refresh()
	}
	return nil
}

func (stream *identityStream) renewalDue(head controlstreams.IdentityTopologySnapshot, now time.Time) bool {
	return head.ExpiresAt == nil || head.ExpiresAt.Sub(now) <= stream.renewMargin
}

func (s *Server) refreshIdentityLocked(ctx context.Context, cfg *Config, signer *streamSigner) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stream := &s.identityStream
	if stream.renewMargin == 0 {
		if stream.ttl == 0 {
			stream.ttl = controlstreams.IdentitySnapshotTTL
		}
		if stream.ttl < 30*time.Second || stream.ttl > controlstreams.MaxIdentitySnapshotTTL {
			return errors.New("invalid identity snapshot lifetime")
		}
		// Choose once per replica, not on each 250ms tick.
		stream.renewMargin = stream.ttl/2 + rand.N(stream.ttl/10)
	}
	rotating := stream.signer != nil && signer != stream.signer
	previous := stream.current.Load()
	var directory *NodeDirectorySnapshot
	if s.directory != nil {
		directory = s.directory.current.Load()
	}
	var dirRev uint64
	if directory != nil {
		dirRev = directory.Revision
	}
	now := time.Now()
	var probe controlstreams.IdentityTopologySnapshot
	var staticChanged bool
	if directory == nil {
		s.populateIdentityDirectory(&probe, nil, dirRev)
		staticChanged = stream.staticFences == nil || !stream.sameStatic(&probe)
	}
	if cfg == nil && !rotating && previous != nil && previous.full.DirectoryRevision == dirRev &&
		stream.projected == directory && !staticChanged && !stream.renewalDue(previous.full, now) {
		return nil
	}
	if s.directory != nil && s.directory.stale(now) {
		return errors.New("cannot sign a stale node directory")
	}
	stored, err := s.policy.db.IdentityHead(ctx, s.cfg.ClusterID)
	if err != nil {
		return err
	}
	if stored.Revision > 0 {
		if err := stored.Verify(signer.verifyKeys, s.cfg.ClusterID); err != nil {
			return err
		}
	}
	if previous != nil && stored.Revision < previous.full.Revision {
		return errors.New("identity stream rollback")
	}
	var digest string
	var record bool
	applyConfig := cfg != nil
	if cfg != nil && previous == nil {
		digest, err = bootstrapDigest(cfg, "")
		if err != nil {
			return err
		}
		if stored.Revision == 0 {
			record = true
		} else {
			applyConfig, record, err = s.policy.db.IdentityBootstrap(ctx, s.cfg.ClusterID, digest)
			if err != nil {
				return err
			}
			// v0.8 included the signer ID in this per-replica marker.
			// Migrate an unchanged mount without undoing a newer live role
			// declaration just because the signing key was rotated.
			if applyConfig {
				legacy, err := bootstrapDigest(cfg, stored.SignerKeyID)
				if err != nil {
					return err
				}
				applyConfig, _, err = s.policy.db.IdentityBootstrap(ctx, s.cfg.ClusterID, legacy)
				if err != nil {
					return err
				}
			}
		}
	}
	next := stored
	if applyConfig {
		next = identityConfig(cfg)
		// A controller rollout must not undo a revocation merely because an
		// older replica still has the previous bootstrap JSON.
		next.RevokedSerials = append(slices.Clone(stored.RevokedSerials), next.RevokedSerials...)
		slices.Sort(next.RevokedSerials)
		next.RevokedSerials = slices.Compact(next.RevokedSerials)
	}
	switch {
	case dirRev < stored.DirectoryRevision && s.cfg.PostgresDSNFile != "", directory == nil && !staticChanged:
		// Renew or rotate roles against the latest verified shared directory.
		next.DirectoryRevision = stored.DirectoryRevision
		next.NodeDirectory = stored.NodeDirectory
		next.FencedIncarnations = stored.FencedIncarnations
	case directory != nil:
		s.populateIdentityDirectory(&next, directory, dirRev)
	case s.cfg.PostgresDSNFile != "" && stored.Revision != 0 && !stream.sameStatic(&stored):
		stream.rebaseStatic(&next, &stored, &probe)
	default:
		next.NodeDirectory = probe.NodeDirectory
		next.FencedIncarnations = probe.FencedIncarnations
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The previous signer may authenticate a stored head, never a new write.
	next.SignerKeyID = signer.id
	same := !rotating && stored.Revision != 0 && !stream.renewalDue(stored, time.Now()) && stored.DirectoryRevision == next.DirectoryRevision &&
		slices.Equal(stored.NodeDirectory, next.NodeDirectory) && maps.Equal(stored.FencedIncarnations, next.FencedIncarnations) &&
		slices.Equal(stored.ControlPlaneURLs, next.ControlPlaneURLs) && slices.Equal(stored.ControllerIdentities, next.ControllerIdentities) &&
		slices.Equal(stored.DataGatewayIdentities, next.DataGatewayIdentities) && slices.Equal(stored.RevokedSerials, next.RevokedSerials) &&
		stored.SignerKeyID == next.SignerKeyID && equalMetricsRole(stored.MetricsIdentity, next.MetricsIdentity)
	if same {
		next = stored
	} else {
		next.Revision = stored.Revision + 1
		next.IssuedAt = time.Now().UTC()
		if s.directory != nil && s.directory.stale(next.IssuedAt) {
			return errors.New("cannot sign a stale node directory")
		}
		exp := next.IssuedAt.Add(stream.ttl)
		next.ExpiresAt = &exp
		if err := next.Sign(signer.key); err != nil {
			return err
		}
	}
	if record {
		err = s.policy.db.RecordIdentityBootstrap(ctx, next, digest, !same)
	} else if !same {
		err = s.policy.db.PutIdentity(ctx, next)
	}
	if err != nil {
		return err
	}
	if err := stream.install(next, signer); err != nil {
		return err
	}
	stream.projected = directory
	stream.staticNodes, stream.staticFences = probe.NodeDirectory, probe.FencedIncarnations
	return nil
}

func (stream *identityStream) sameStatic(view *controlstreams.IdentityTopologySnapshot) bool {
	return slices.Equal(stream.staticNodes, view.NodeDirectory) && maps.Equal(stream.staticFences, view.FencedIncarnations)
}

// Apply only locally changed owners and fences when a peer has also published.
// An unchanged mount on restart cannot replace a newer shared incarnation.
func (stream *identityStream) rebaseStatic(next, stored, local *controlstreams.IdentityTopologySnapshot) {
	fences := make(map[string]string, len(stored.FencedIncarnations))
	maps.Copy(fences, stored.FencedIncarnations)
	for id, old := range stream.staticFences {
		if local.FencedIncarnations[id] == "" && fences[id] == old {
			delete(fences, id)
		}
	}
	for id, inc := range local.FencedIncarnations {
		if old := stream.staticFences[id]; inc != old && (fences[id] == "" || fences[id] == old) {
			fences[id] = inc
		}
	}
	rows := make(map[string]controlstreams.NodeDirectoryRow, len(stored.NodeDirectory))
	for _, row := range stored.NodeDirectory {
		rows[row.NodeID] = row
	}
	old := make(map[string]controlstreams.NodeDirectoryRow, len(stream.staticNodes))
	for _, row := range stream.staticNodes {
		old[row.NodeID] = row
	}
	for _, row := range local.NodeDirectory {
		id := row.NodeID
		if row != old[id] && (stream.staticFences != nil || rows[id].NodeID == "") {
			rows[id] = row
		}
		delete(old, id)
	}
	for id, row := range old {
		if rows[id] == row {
			delete(rows, id)
		}
	}
	next.FencedIncarnations = fences
	next.NodeDirectory = nil
	for id, row := range rows {
		if fences[id] != row.Incarnation {
			next.NodeDirectory = append(next.NodeDirectory, row)
		}
	}
	sortIdentityDirectory(next.NodeDirectory)
}

func (s *Server) populateIdentityDirectory(next *controlstreams.IdentityTopologySnapshot, directory *NodeDirectorySnapshot, dirRev uint64) {
	next.DirectoryRevision = dirRev
	next.NodeDirectory = nil
	next.FencedIncarnations = make(map[string]string)
	if directory != nil {
		maps.Copy(next.FencedIncarnations, directory.FencedIncarnations)
	}
	// An absent node's tombstone must not displace an explicit operator fence.
	// Installed owners below still take precedence when currently fenced.
	if s.cfg.NodeFailover != nil {
		maps.Copy(next.FencedIncarnations, s.cfg.NodeFailover.FencedIncarnations)
	}
	s.router.mu.RLock()
	for _, n := range s.router.byID {
		id, inc := n.config.ID, n.info.Owner.Incarnation
		// applyNodeDirectory ignores registry rows that collide with a
		// statically pinned node. Project the same authority here.
		if !n.registered && directory != nil && directory.FencedIncarnations[id] != "" {
			delete(next.FencedIncarnations, id)
			if s.cfg.NodeFailover != nil && s.cfg.NodeFailover.FencedIncarnations[id] != "" {
				next.FencedIncarnations[id] = s.cfg.NodeFailover.FencedIncarnations[id]
			}
		}
		if s.isNodeFencedLocked(n) {
			next.FencedIncarnations[id] = inc
			continue
		}
		if n.config.Address == "" || inc == "" || next.FencedIncarnations[id] == inc {
			continue
		}
		next.NodeDirectory = append(next.NodeDirectory, controlstreams.NodeDirectoryRow{NodeID: id, Identity: id, Incarnation: inc, URL: n.config.Address})
	}
	s.router.mu.RUnlock()
	sortIdentityDirectory(next.NodeDirectory)
}

func sortIdentityDirectory(rows []controlstreams.NodeDirectoryRow) {
	slices.SortFunc(rows, func(a, b controlstreams.NodeDirectoryRow) int { return strings.Compare(a.NodeID, b.NodeID) })
}

// install is serialized with the CAS writer. The directory projection gets
// its own signature; omitting fields from a full signed response is not safe.
func (stream *identityStream) install(next controlstreams.IdentityTopologySnapshot, signer *streamSigner) error {
	previous := stream.current.Load()
	if previous != nil && previous.full.Revision >= next.Revision {
		return nil
	}
	slim := next
	slim.ControlPlaneURLs, slim.ControllerIdentities, slim.DataGatewayIdentities, slim.MetricsIdentity, slim.RevokedSerials = nil, nil, nil, nil, nil
	slim.SignerKeyID = signer.id
	if err := slim.Sign(signer.key); err != nil {
		return err
	}
	old := stream.signer
	stream.signer = signer
	stream.current.Store(&signedMembership{full: next, directory: slim, changed: make(chan struct{})})
	if old != nil && old != signer {
		clear(old.key)
	}
	if previous != nil {
		close(previous.changed)
	}
	return nil
}

func (s *Server) syncIdentityHead(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stream := &s.identityStream
	current := stream.current.Load()
	next, err := s.policy.db.IdentitySince(ctx, s.cfg.ClusterID, current.full.Revision)
	if err != nil || next.Revision == 0 {
		return err
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if stream.closed || next.Revision <= stream.current.Load().full.Revision {
		return nil
	}
	if err := next.Verify(stream.signer.verifyKeys, s.cfg.ClusterID); err != nil {
		return err
	}
	return stream.install(next, stream.signer)
}

func equalMetricsRole(a, b *controlstreams.RoleIdentity) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (s *Server) watchIdentity(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var replicas <-chan time.Time
	if s.cfg.PostgresDSNFile != "" {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		replicas = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			refreshCtx, cancel := context.WithTimeout(ctx, controllerStreamRefreshTimeout)
			err := s.refreshIdentity(refreshCtx, nil)
			cancel()
			if err != nil && ctx.Err() == nil {
				s.directoryError(err)
			}
		case <-replicas:
			refreshCtx, cancel := context.WithTimeout(ctx, controllerStreamRefreshTimeout)
			err := s.syncIdentityHead(refreshCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				s.directoryError(err)
			}
		}
	}
}

func (s *Server) directoryError(err error) {
	if s.directory != nil && s.directory.cfg.OnError != nil {
		s.directory.cfg.OnError(err)
	}
}

func (s *Server) getIdentity(w http.ResponseWriter, r *http.Request) {
	mode := peerFullIdentity
	if r.URL.Path == "/internal/streams/node-directory" {
		mode = peerSlimDirectory
	}
	if _, ok := s.streamPeer(r, mode); !ok {
		reject(w, 403, "stream certificate required")
		return
	}
	since, ok := streamSince(w, r)
	if !ok {
		return
	}
	if s.directory != nil && s.directory.AppliedRevision() > s.membership().DirectoryRevision {
		if err := s.refreshIdentity(r.Context(), nil); err != nil {
			reject(w, 503, "directory update unavailable")
			return
		}
	}
	p := s.identityStream.current.Load()
	if p == nil {
		reject(w, 503, "identity stream unavailable")
		return
	}
	if p.full.Revision <= since && (strings.HasSuffix(r.URL.Path, "/watch") || r.URL.Query().Get("watch") == "1") {
		waitStream(r, p.changed)
		if _, ok := s.streamPeer(r, mode); !ok {
			reject(w, 403, "stream certificate required")
			return
		}
		p = s.identityStream.current.Load()
	}
	if !time.Now().Before(p.full.EffectiveExpiresAt(controlstreams.IdentitySnapshotTTL)) {
		reject(w, 503, "identity stream expired")
		return
	}
	if p.full.Revision <= since {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if mode == peerSlimDirectory {
		writeJSON(w, 200, p.directory)
	} else {
		writeJSON(w, 200, p.full)
	}
}

// BindControllerTLS makes one-shot clients and non-watched servers use the
// same role checks as the live reloader, including a URI-only SPIFFE leaf.
// The caller supplies a normalized configuration.
func (cfg *Config) BindControllerTLS() error {
	if cfg.TLS == nil || cfg.hot != nil || len(cfg.ControllerIdentities) == 0 {
		return nil
	}
	files := *cfg.TLS
	match := identityConfig(cfg).ControllerMatches
	if _, err := nodeagent.NewReloaderTLSWithRoles(&files, cfg.ControllerIdentity, match, match); err != nil {
		return err
	}
	cfg.TLS = &files
	return nil
}

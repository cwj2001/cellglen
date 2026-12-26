package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type signedMembership struct {
	full, directory controlstreams.IdentityTopologySnapshot
	changed         chan struct{}
}

type identityStream struct {
	mu       sync.Mutex
	current  atomic.Pointer[signedMembership]
	unsigned atomic.Pointer[controlstreams.IdentityTopologySnapshot]
	key      ed25519.PrivateKey
}

func identityConfig(cfg *Config) controlstreams.IdentityTopologySnapshot {
	return controlstreams.IdentityTopologySnapshot{
		SchemaVersion: 1, ClusterID: cfg.ClusterID, ControlPlaneURLs: cfg.ControlPlaneURLs,
		ControllerIdentities:  controlstreams.Controllers(cfg.ControllerIdentity, cfg.ControllerIdentities),
		DataGatewayIdentities: cfg.DataGatewayIdentities, MetricsIdentity: cfg.MetricsIdentity,
		RevokedSerials: cfg.RevokedSerials, SignerKeyID: cfg.StreamSigningKeyID,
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

func (s *Server) streamPeer(r *http.Request, directory bool) (string, bool) {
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
		return id, true
	}
	if directory || id == "" {
		return "", false
	}
	s.router.mu.RLock()
	n := s.router.byID[id]
	ok := n != nil && n.config.Address != "" && n.registryFencedAt.IsZero()
	s.router.mu.RUnlock()
	return id, ok
}

func loadStreamSigningKey(path string) (ed25519.PrivateKey, error) {
	b, err := core.ReadPrivateReloadFile(path)
	if err != nil {
		return nil, errors.New("cannot read private stream signing key")
	}
	defer clear(b)
	if len(b) != ed25519.SeedSize {
		b, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		defer clear(b)
	}
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("stream signing key must be an Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// Hash only the mounted authority declaration. Roles and serials are sets;
// endpoint order matters for failover. Never include the clock, live directory,
// accumulated revocations or signer bytes in this restart comparison.
func bootstrapDigest(cfg *Config) (string, error) {
	canonical := identityConfig(cfg)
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

func (s *Server) initIdentityStream(ctx context.Context) error {
	if s.cfg.StreamSigningKeyFile == "" {
		return nil
	}
	key, err := loadStreamSigningKey(s.cfg.StreamSigningKeyFile)
	if err != nil {
		return err
	}
	s.identityStream.key = key
	return s.refreshIdentity(ctx, &s.cfg)
}

// Membership has a distinct store, writer lock and wakeup channel. A slow or
// rejected governance change never delays fence publication. Directory entries
// come only from authenticated owners and the versioned registry snapshot.
func (s *Server) refreshIdentity(ctx context.Context, cfg *Config) error {
	stream := &s.identityStream
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.key == nil {
		if cfg != nil {
			next := identityConfig(cfg)
			stream.unsigned.Store(&next)
		}
		return nil
	}
	previous := stream.current.Load()
	var directory *NodeDirectorySnapshot
	if s.directory != nil {
		directory = s.directory.current.Load()
	}
	var dirRev uint64
	if directory != nil {
		dirRev = directory.Revision
	}
	if cfg == nil && previous != nil && previous.full.DirectoryRevision == dirRev {
		return nil
	}
	stored, err := s.policy.db.IdentityHead(ctx, s.cfg.ClusterID)
	if err != nil {
		return err
	}
	if stored.Revision > 0 {
		public := stream.key.Public().(ed25519.PublicKey)
		if err := stored.Verify(map[string]string{stored.SignerKeyID: base64.StdEncoding.EncodeToString(public)}, s.cfg.ClusterID); err != nil {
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
		digest, err = bootstrapDigest(cfg)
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
	if dirRev < stored.DirectoryRevision && s.cfg.PostgresDSNFile != "" {
		// The registry poll can lag another replica's published fence.
		// Apply the new roles without ever reconstructing an older directory.
		next.DirectoryRevision = stored.DirectoryRevision
		next.NodeDirectory = stored.NodeDirectory
		next.FencedIncarnations = stored.FencedIncarnations
	} else {
		s.populateIdentityDirectory(&next, directory, dirRev)
	}
	same := stored.Revision != 0 && stored.DirectoryRevision == next.DirectoryRevision &&
		slices.Equal(stored.NodeDirectory, next.NodeDirectory) && maps.Equal(stored.FencedIncarnations, next.FencedIncarnations) &&
		slices.Equal(stored.ControlPlaneURLs, next.ControlPlaneURLs) && slices.Equal(stored.ControllerIdentities, next.ControllerIdentities) &&
		slices.Equal(stored.DataGatewayIdentities, next.DataGatewayIdentities) && slices.Equal(stored.RevokedSerials, next.RevokedSerials) &&
		stored.SignerKeyID == next.SignerKeyID && equalMetricsRole(stored.MetricsIdentity, next.MetricsIdentity)
	if same {
		next = stored
	} else {
		next.Revision = stored.Revision + 1
		next.IssuedAt = time.Now().UTC()
		if err := next.Sign(stream.key); err != nil {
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
	return stream.install(next)
}

func (s *Server) populateIdentityDirectory(next *controlstreams.IdentityTopologySnapshot, directory *NodeDirectorySnapshot, dirRev uint64) {
	next.DirectoryRevision = dirRev
	next.NodeDirectory = nil
	next.FencedIncarnations = make(map[string]string)
	if directory != nil {
		maps.Copy(next.FencedIncarnations, directory.FencedIncarnations)
	}
	if s.cfg.NodeFailover != nil {
		maps.Copy(next.FencedIncarnations, s.cfg.NodeFailover.FencedIncarnations)
	}
	s.router.mu.RLock()
	for _, n := range s.router.byID {
		id, inc := n.config.ID, n.info.Owner.Incarnation
		if n.config.Address == "" || inc == "" || !n.registryFencedAt.IsZero() || next.FencedIncarnations[id] == inc {
			continue
		}
		next.NodeDirectory = append(next.NodeDirectory, controlstreams.NodeDirectoryRow{NodeID: id, Identity: id, Incarnation: inc, URL: n.config.Address})
	}
	s.router.mu.RUnlock()
	slices.SortFunc(next.NodeDirectory, func(a, b controlstreams.NodeDirectoryRow) int { return strings.Compare(a.NodeID, b.NodeID) })
}

// install is serialized with the CAS writer. The directory projection gets
// its own signature; omitting fields from a full signed response is not safe.
func (stream *identityStream) install(next controlstreams.IdentityTopologySnapshot) error {
	previous := stream.current.Load()
	if previous != nil && previous.full.Revision >= next.Revision {
		return nil
	}
	slim := next
	slim.ControlPlaneURLs, slim.ControllerIdentities, slim.DataGatewayIdentities, slim.MetricsIdentity, slim.RevokedSerials = nil, nil, nil, nil, nil
	if err := slim.Sign(stream.key); err != nil {
		return err
	}
	stream.current.Store(&signedMembership{full: next, directory: slim, changed: make(chan struct{})})
	if previous != nil {
		close(previous.changed)
	}
	return nil
}

func (s *Server) syncIdentityHead(ctx context.Context) error {
	stream := &s.identityStream
	current := stream.current.Load()
	next, err := s.policy.db.IdentitySince(ctx, s.cfg.ClusterID, current.full.Revision)
	if err != nil || next.Revision == 0 {
		return err
	}
	public := stream.key.Public().(ed25519.PublicKey)
	if err := next.Verify(map[string]string{next.SignerKeyID: base64.StdEncoding.EncodeToString(public)}, s.cfg.ClusterID); err != nil {
		return err
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.install(next)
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
			if err := s.refreshIdentity(ctx, nil); err != nil && ctx.Err() == nil {
				s.directoryError(err)
			}
		case <-replicas:
			if err := s.syncIdentityHead(ctx); err != nil && ctx.Err() == nil {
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
	slim := r.URL.Path == "/internal/streams/node-directory"
	if _, ok := s.streamPeer(r, slim); !ok {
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
		if _, ok := s.streamPeer(r, slim); !ok {
			reject(w, 403, "stream certificate required")
			return
		}
		p = s.identityStream.current.Load()
	}
	if p.full.Revision <= since {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if slim {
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

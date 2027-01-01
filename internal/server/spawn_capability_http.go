package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type authPrincipalKey struct{}
type principalAdmin struct{}
type principalSpawn struct{ claims SpawnCapabilityClaims }

func spawnPrincipal(ctx context.Context) *principalSpawn {
	p, _ := ctx.Value(authPrincipalKey{}).(*principalSpawn)
	return p
}

func spawnTokenFromRequest(r *http.Request) string {
	values := r.Header.Values(spawnTokenHeader)
	bearer := r.Header.Values("Authorization")
	if len(values) != 0 {
		if len(values) == 1 && len(bearer) == 0 {
			return values[0]
		}
		return ""
	}
	if len(bearer) == 1 {
		if scheme, token, ok := strings.Cut(bearer[0], " "); ok && strings.EqualFold(scheme, "Bearer") {
			return strings.TrimLeft(token, " ")
		}
	}
	return ""
}

func (s *sandboxGateway) spawnOrAPI(next http.HandlerFunc) http.HandlerFunc {
	admin := s.api(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if _, present := r.Header[http.CanonicalHeaderKey("X-API-KEY")]; present || r.Method == http.MethodHead {
			admin(w, r)
			return
		}
		token := spawnTokenFromRequest(r)
		if token == "" && len(r.Header.Values(spawnTokenHeader)) == 0 && len(r.Header.Values("Authorization")) == 0 {
			admin(w, r)
			return
		}
		claims, err := s.spawnKeys.verify(token, time.Now())
		if err != nil {
			reject(w, http.StatusUnauthorized, "invalid spawn capability")
			return
		}
		if _, ok := s.liveSpawnDeadline(w, r.Context(), claims); !ok {
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), authPrincipalKey{}, &principalSpawn{claims: claims}))
		s.managementInput(next)(w, r)
	}
}

func spawnEffectiveDeadline(parent core.Instance, claims SpawnCapabilityClaims, now time.Time) (time.Time, bool) {
	deadline := claims.ParentExpiresAt
	if parent.ExpiresAt.Before(deadline) {
		deadline = parent.ExpiresAt
	}
	return deadline, parent.ID == claims.ParentID && parent.State == "running" && now.Before(deadline)
}

func (s *sandboxGateway) liveSpawnDeadline(w http.ResponseWriter, ctx context.Context, claims SpawnCapabilityClaims) (time.Time, bool) {
	parent, err := s.owned(ctx, claims.ParentID)
	deadline, live := spawnEffectiveDeadline(parent, claims, time.Now())
	if err != nil || !live {
		reject(w, http.StatusUnauthorized, "invalid spawn capability")
		return time.Time{}, false
	}
	return deadline, true
}

func (p *principalSpawn) owns(instance core.Instance) bool {
	// Admin snapshot restores/forks can carry forward source metadata. A
	// same-ID migration retains lineage, but a new execution does not.
	return instance.ID != "" && instance.Metadata[spawnChildMetadata] == instance.ID && instance.Metadata[spawnParentMetadata] == p.claims.ParentID
}

func (s *sandboxGateway) checkSpawnChild(w http.ResponseWriter, r *http.Request, p *principalSpawn) bool {
	id := r.PathValue("id")
	child, err := s.owned(r.Context(), id)
	if child.ID != id || !p.owns(child) || err != nil && child.State != "failed" {
		reject(w, http.StatusNotFound, "sandbox not found")
		return false
	}
	return true
}

func scopedSpawnIdentity(p *principalSpawn, key string) string {
	digest := sha256.Sum256([]byte(p.claims.CapabilityID + ":" + key))
	return hex.EncodeToString(digest[:])
}

func spawnRoot(parent core.Instance) string {
	if parent.Metadata[spawnChildMetadata] == parent.ID && identifier.MatchString(parent.Metadata[spawnRootMetadata]) {
		return parent.Metadata[spawnRootMetadata]
	}
	return parent.ID
}

type spawnCapabilityOptions struct {
	Depth            int            `json:"depth"`
	MaxChildren      int            `json:"maxChildren"`
	AllowedTemplates []string       `json:"allowedTemplates"`
	NetworkCeiling   egress.Ceiling `json:"networkCeiling"`
}

var errSpawnCapabilityOptions = errors.New("invalid spawn capability options")

func (o *spawnCapabilityOptions) UnmarshalJSON(raw []byte) error {
	fields, err := createIntentObject(raw, "depth", "maxChildren", "allowedTemplates", "networkCeiling")
	if err != nil || !createIntentRequired(fields, "depth", &o.Depth) || !createIntentRequired(fields, "maxChildren", &o.MaxChildren) ||
		o.Depth < 1 || o.Depth > MaxSpawnDepth || o.MaxChildren < 1 || o.MaxChildren > MaxSpawnChildrenLimit {
		return errSpawnCapabilityOptions
	}
	if _, present := fields["allowedTemplates"]; present && (!createIntentRequired(fields, "allowedTemplates", &o.AllowedTemplates) || !validSpawnTemplates(o.AllowedTemplates)) {
		return errSpawnCapabilityOptions
	}
	if raw, present := fields["networkCeiling"]; present {
		if _, emptyErr := createIntentObject(raw); emptyErr != nil {
			ceiling, err := egress.DecodeCeiling(raw)
			if err != nil {
				return errSpawnCapabilityOptions
			}
			o.NetworkCeiling = ceiling
		}
	}
	slices.Sort(o.AllowedTemplates)
	o.AllowedTemplates = slices.Compact(o.AllowedTemplates)
	return nil
}

func (o *spawnCapabilityOptions) constrain(parent egress.Ceiling) error {
	ceiling, err := egress.IntersectSpawnCeilings(parent, o.NetworkCeiling)
	if err != nil {
		return errSpawnCapabilityOptions
	}
	o.NetworkCeiling = ceiling
	// Leave room for fixed claim fields and IDs before creating a sandbox.
	payload, err := json.Marshal(o)
	if err != nil || len(payload) > maxSpawnClaimBytes-1024 {
		return errSpawnCapabilityOptions
	}
	return nil
}

func (s *sandboxGateway) mintSpawnCapability(w http.ResponseWriter, r *http.Request) {
	if s.spawnKeys == nil {
		reject(w, http.StatusNotImplemented, "spawn capabilities are disabled")
		return
	}
	var options spawnCapabilityOptions
	if err := decode(w, r, &options); err != nil || options.constrain(s.cfg.Egress) != nil {
		reject(w, http.StatusBadRequest, errSpawnCapabilityOptions.Error())
		return
	}
	parent, err := s.owned(r.Context(), r.PathValue("id"))
	if s.rejectIfFailed(w, parent, err) {
		return
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	now := time.Now()
	if parent.State != "running" || !now.Before(parent.ExpiresAt) {
		reject(w, http.StatusConflict, "spawn capability requires a running parent")
		return
	}
	token, err := s.spawnKeys.mint(options, parent.ID, spawnRoot(parent), parent.ExpiresAt, now)
	if err != nil {
		reject(w, http.StatusServiceUnavailable, "spawn capability unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"spawnCapability": token})
}

func (s *sandboxGateway) authorizeSpawnCreate(w http.ResponseWriter, r *http.Request, p *principalSpawn, q *createRequest, template string) (*egress.Ceiling, *spawnCapabilityOptions) {
	claims := p.claims
	if claims.RemainingDepth < 1 || q.Image != "" || core.IsSnapshotID(template) || !slices.Contains(claims.AllowedTemplates, template) {
		reject(w, http.StatusForbidden, "template is not permitted by the spawn capability")
		return nil, nil
	}
	if q.SpawnCapability != nil || q.SharedDirs != nil || q.Volumes != nil || q.VolumeMounts != nil || q.Deterministic != nil || q.hasNetworkRules ||
		q.StorageBindingID != "" || q.StorageMode != "" && q.StorageMode != "none" || q.autoPauseEnabled() || q.AutoPauseMemory || asyncRequested(r) {
		reject(w, http.StatusForbidden, "creation options are not permitted by the spawn capability")
		return nil, nil
	}
	cluster := s.cfg.Egress
	if err := egress.CheckSpawnRequest(q.egress, cluster, claims.NetworkCeiling); err != nil {
		reject(w, http.StatusForbidden, "egress is not permitted by the spawn capability")
		return nil, nil
	}
	if q.SubSpawn != nil && claims.RemainingDepth <= 1 {
		reject(w, http.StatusForbidden, "spawn capability depth does not permit delegation")
		return nil, nil
	}
	// Bind node grants and delegated tokens to both the signed ceiling and
	// the current controller policy, which may have narrowed since issuance.
	bound, err := egress.IntersectSpawnCeilings(cluster, claims.NetworkCeiling)
	if err != nil {
		reject(w, http.StatusForbidden, "spawn network ceiling unavailable")
		return nil, nil
	}
	if q.SubSpawn == nil {
		return &bound, nil
	}
	sub := *q.SubSpawn
	sub.Depth = min(sub.Depth, claims.RemainingDepth-1)
	sub.MaxChildren = min(sub.MaxChildren, claims.MaxChildren)
	disallowed := func(template string) bool { return !slices.Contains(claims.AllowedTemplates, template) }
	if slices.ContainsFunc(sub.AllowedTemplates, disallowed) {
		sub.AllowedTemplates = slices.DeleteFunc(slices.Clone(sub.AllowedTemplates), disallowed)
	}
	if err := sub.constrain(bound); err != nil {
		reject(w, http.StatusBadRequest, err.Error())
		return nil, nil
	}
	return &bound, &sub
}

func (s *sandboxGateway) prepareSpawnDispatch(w http.ResponseWriter, ctx context.Context, principal *principalSpawn, bound *egress.Ceiling, command *nodeagent.CreateRequest, remote bool) func(error) {
	claims := principal.claims
	release, commit, err := s.spawnQuota.TryReserveChild(ctx, claims)
	if errors.Is(err, errSpawnQuotaExceeded) {
		reject(w, http.StatusTooManyRequests, "spawn quota exceeded")
		return nil
	}
	if err != nil {
		recordWriteError(w, err)
		reject(w, http.StatusServiceUnavailable, "spawn quota unavailable")
		return nil
	}
	// Placement, key binding and quota storage can all wait. Re-read the
	// parent after them and carry an absolute cap across the node boundary.
	deadline, ok := s.liveSpawnDeadline(w, ctx, claims)
	if !ok {
		release()
		return nil
	}
	command.TimeoutSeconds = min(command.TimeoutSeconds, int(time.Until(deadline)/time.Second))
	if command.TimeoutSeconds < 1 {
		release()
		reject(w, http.StatusForbidden, "no usable lifetime remains under the spawn capability")
		return nil
	}
	command.ExpiresNoLaterThan = deadline.UTC()
	command.SpawnNetworkCeiling = bound
	metadata := make(map[string]string, len(command.Metadata)+3)
	maps.Copy(metadata, command.Metadata)
	metadata[spawnParentMetadata] = claims.ParentID
	metadata[spawnRootMetadata] = claims.RootID
	metadata[spawnChildMetadata] = command.ID
	command.Metadata = metadata
	return func(err error) {
		var failure *nodeagent.Error
		if nodeagent.NotAccepted(err) && errors.As(err, &failure) && (!remote || failure.AuthenticatedDisposition()) &&
			!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
			failure.Code != "execution_failed" && failure.Code != "expired" {
			release()
		} else {
			commit()
		}
	}
}

func (s *sandboxGateway) spawnCreateResponse(w http.ResponseWriter, r *http.Request, instance core.Instance, key string, options *spawnCapabilityOptions) {
	descriptor, ok := s.descriptor(instance, false)
	if !ok {
		reject(w, http.StatusConflict, versionUnavailableMessage(instance, key))
		return
	}
	now := time.Now()
	if instance.State != "running" || !now.Before(instance.ExpiresAt) {
		reject(w, http.StatusConflict, "sandbox expired before capability issuance")
		return
	}
	token, err := s.spawnKeys.mint(*options, instance.ID, spawnRoot(instance), instance.ExpiresAt, now)
	if err != nil {
		reject(w, http.StatusServiceUnavailable, "spawn capability unavailable")
		return
	}
	descriptor["spawnCapability"] = token
	s.meterCreate(&instance, false)
	writeJSON(w, http.StatusCreated, descriptor)
}

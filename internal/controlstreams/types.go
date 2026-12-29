// Package controlstreams defines the independent membership and policy protocols.
package controlstreams

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/cwj2001/cellglen/internal/qos"
)

type ScopeKind string

const (
	ScopeCluster ScopeKind = "cluster"
	ScopeCanary  ScopeKind = "canary"
	ScopeNode    ScopeKind = "node"
)

// Stream 1: Machine-generated identity & topology membership.
type IdentityTopologySnapshot struct {
	DirectoryRevision     uint64             `json:"directoryRevision,omitempty"`
	SchemaVersion         int                `json:"schemaVersion"` // 1
	ClusterID             string             `json:"clusterId"`
	Revision              uint64             `json:"revision"` // Monotonic, strictly increasing.
	IssuedAt              time.Time          `json:"issuedAt"`
	ExpiresAt             *time.Time         `json:"expiresAt,omitempty"`
	ControlPlaneURLs      []string           `json:"controlPlaneUrls,omitempty"`
	ControllerIdentities  []RoleIdentity     `json:"controllerIdentities,omitempty"` // Dual-identity rotation / SPIFFE SAN.
	DataGatewayIdentities []RoleIdentity     `json:"dataGatewayIdentities,omitempty"`
	MetricsIdentity       *RoleIdentity      `json:"metricsIdentity,omitempty"`
	NodeDirectory         []NodeDirectoryRow `json:"nodeDirectory"` // Active, non-fenced rows for gateway.
	FencedIncarnations    map[string]string  `json:"fencedIncarnations,omitempty"`
	RevokedSerials        []string           `json:"revokedSerials,omitempty"`
	SignerKeyID           string             `json:"signerKeyId"`
	Signature             []byte             `json:"signature,omitempty"` // Ed25519 over canonical JSON minus signature.
}

type RoleIdentity struct {
	CommonName string `json:"commonName,omitempty"`
	SPIFFESAN  string `json:"spiffeSan,omitempty"` // e.g. spiffe://cluster/role/controller
	NotAfter   int64  `json:"notAfter,omitempty"`
}

type NodeDirectoryRow struct {
	NodeID      string `json:"nodeId"`
	Incarnation string `json:"incarnation"`
	Identity    string `json:"identity"`
	URL         string `json:"url"`
}

// Stream 2: Operator data-plane, L7 egressBroker, governance & observability policy.
type PolicyBundle struct {
	SchemaVersion      int                        `json:"schemaVersion"` // 1
	ClusterID          string                     `json:"clusterId"`
	Revision           uint64                     `json:"revision"` // Immutable revision ID.
	ParentRevision     uint64                     `json:"parentRevision,omitempty"`
	RollbackToRevision uint64                     `json:"rollbackToRevision,omitempty"`
	Scope              PolicyScope                `json:"scope"`
	IssuedAt           time.Time                  `json:"issuedAt"`
	DataPlane          *DataPlanePolicy           `json:"dataPlane,omitempty"`
	EgressBrokerRoutes []DynamicEgressBrokerRoute `json:"egressBrokerRoutes,omitzero"` // Non-secret or vault-ref only; NO host paths.
	Governance         *GovernancePolicy          `json:"governance,omitempty"`
	Observability      *ObservabilityPolicy       `json:"observability,omitempty"`
}

type PolicyScope struct {
	Kind     ScopeKind         `json:"kind"`               // cluster | canary | node
	Selector map[string]string `json:"selector,omitempty"` // Used when kind == canary.
	NodeID   string            `json:"nodeId,omitempty"`   // Used when kind == node.
}

type DataPlanePolicy struct {
	SandboxDomain           *string                  `json:"sandboxDomain,omitempty"`
	TCPDomain               *string                  `json:"tcpDomain,omitempty"`
	PublicAppPorts          []int                    `json:"publicAppPorts,omitzero"`
	AllowedWebSocketOrigins []string                 `json:"allowedWebSocketOrigins,omitzero"`
	StorageBindings         []StorageBindingMetadata `json:"storageBindings,omitzero"` // Metadata only; no host credentials/paths.
}

type StorageBindingMetadata struct {
	ID       string `json:"id"`
	ReadOnly bool   `json:"readOnly,omitempty"`
	Label    string `json:"label,omitempty"`
}

// Strictly forbids SecretFile, CAFile, or any arbitrary host filesystem path.
type DynamicEgressBrokerRoute struct {
	Name                 string         `json:"name"`
	Origin               string         `json:"origin"` // https:// only
	Secretless           bool           `json:"secretless,omitempty"`
	SecretRef            string         `json:"secretRef,omitempty"` // Controller vault secret name (resolved via provider) or empty if secretless.
	HeaderName           string         `json:"headerName,omitempty"`
	HeaderPrefix         string         `json:"headerPrefix,omitempty"`
	EnvVar               string         `json:"envVar,omitempty"`
	RequirePlaceholder   string         `json:"requirePlaceholder,omitempty"`
	AllowedMethods       []string       `json:"allowedMethods,omitempty"`
	AllowedPathPrefixes  []string       `json:"allowedPathPrefixes,omitempty"`
	AllowWebSockets      bool           `json:"allowWebSockets,omitempty"`
	CAPEM                string         `json:"caPem,omitempty"` // Inline PEM validated via x509.CertPool.
	AllowPrivateUpstream bool           `json:"allowPrivateUpstream,omitempty"`
	AllowedPrivateCIDRs  []netip.Prefix `json:"allowedPrivateCIDRs,omitempty"`
}

type TemplateQoSPolicy struct {
	TemplateID string          `json:"templateId"`
	QoS        qos.WorkloadQoS `json:"qos"`
}

type GovernancePolicy struct {
	WriteGuard                 json.RawMessage     `json:"writeGuard,omitempty"`
	BurstPressure              json.RawMessage     `json:"burstPressure,omitempty"`
	MaxConcurrentCreates       *int                `json:"maxConcurrentCreates,omitempty"`
	MaxInstances               *int                `json:"maxInstances,omitempty"`
	MaxAsyncQueued             *int                `json:"maxAsyncQueued,omitempty"`
	DefaultTimeoutSeconds      *int                `json:"defaultTimeoutSeconds,omitempty"`
	MaxTimeoutSeconds          *int                `json:"maxTimeoutSeconds,omitempty"`
	StartupOverflow            json.RawMessage     `json:"startupOverflow,omitempty"`
	BalloonReclaim             json.RawMessage     `json:"balloonReclaim,omitempty"`
	PSI                        json.RawMessage     `json:"psi,omitempty"`
	TieredDemotion             json.RawMessage     `json:"tieredDemotion,omitempty"`
	MaxConcurrentGuestRequests *int                `json:"maxConcurrentGuestRequests,omitempty"`
	AutoPauseRetentionSeconds  *int                `json:"autoPauseRetentionSeconds,omitempty"`
	TemplateQoS                []TemplateQoSPolicy `json:"templateQoS,omitzero"`
}

type ObservabilityPolicy struct {
	PhaseTrace     *bool           `json:"phaseTrace,omitempty"`
	OTLP           json.RawMessage `json:"otlp,omitempty"`
	EventSink      json.RawMessage `json:"eventSink,omitempty"`
	SandboxMetrics json.RawMessage `json:"sandboxMetrics,omitempty"`
}

// PolicyACK is sent on the next authenticated heartbeat, never as a write credential.
type PolicyACK struct {
	Revision        uint64 `json:"revision"`
	Status          string `json:"status"`
	Reason          string `json:"reason,omitempty"`
	AppliedRevision uint64 `json:"appliedRevision,omitempty"`
}

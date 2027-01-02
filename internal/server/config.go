package server

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Config describes one controller and its operator-configured execution nodes.
// An empty Nodes list selects the local engine unless the registry is enabled.
type Config struct {
	Listen                       string                              `json:"listen"`
	DataDir                      string                              `json:"dataDir"`
	PostgresDSNFile              string                              `json:"postgresDsnFile,omitempty"`
	PostgresSchema               string                              `json:"postgresSchema,omitempty"`
	PostgresTLSPolicy            string                              `json:"postgresTlsPolicy,omitempty"`
	PostgresMaxOpenConns         PostgresPoolLimit                   `json:"postgresMaxOpenConns,omitempty"`
	PostgresMaxIdleConns         PostgresPoolLimit                   `json:"postgresMaxIdleConns,omitempty"`
	TemplateID                   string                              `json:"templateId"`
	TemplateAliases              map[string]string                   `json:"templateAliases,omitempty"`
	ManagementBodyTimeoutSeconds int                                 `json:"managementBodyTimeoutSeconds"`
	DefaultTimeoutSeconds        int                                 `json:"defaultTimeoutSeconds"`
	MaxTimeoutSeconds            int                                 `json:"maxTimeoutSeconds"`
	MaxInstances                 int                                 `json:"maxInstances"`
	MaxAsyncQueued               int                                 `json:"maxAsyncQueued,omitempty"`
	MaxSnapshots                 int                                 `json:"maxSnapshots"`
	MaxConcurrentGuestRequests   int                                 `json:"maxConcurrentGuestRequests,omitempty"`
	MaxConcurrentTCPTunnels      int                                 `json:"maxConcurrentTCPTunnels,omitempty"`
	Volumes                      *VolumesConfig                      `json:"volumes,omitempty"`
	AutoPauseRetentionSeconds    int                                 `json:"autoPauseRetentionSeconds,omitempty"`
	UnexpectedExitSweepSeconds   int                                 `json:"unexpectedExitSweepSeconds,omitempty"`
	PortMin                      int                                 `json:"portMin"`
	PortMax                      int                                 `json:"portMax"`
	HTTPPorts                    []int                               `json:"httpPorts,omitempty"`
	SandboxDomain                string                              `json:"sandboxDomain,omitempty"`
	TCPTLSListen                 string                              `json:"tcpTlsListen,omitempty"`
	TCPPublicPort                int                                 `json:"tcpPublicPort,omitempty"`
	TCPDomain                    string                              `json:"tcpDomain,omitempty"`
	TCPTLS                       *datagateway.PublicTLS              `json:"tcpTls,omitempty"`
	PublicAppPorts               []int                               `json:"publicAppPorts,omitempty"`
	AllowedWebSocketOrigins      []string                            `json:"allowedWebSocketOrigins,omitempty"`
	AllowScopedPortCookie        bool                                `json:"allowScopedPortCookie,omitempty"`
	ScopedPortCookieSameSite     string                              `json:"scopedPortCookieSameSite,omitempty"`
	ScopedPortCookieInsecure     bool                                `json:"-"`
	Worker                       worker.Config                       `json:"worker"`
	NodeResources                worker.NodeResourceConfig           `json:"nodeResources"`
	Conditions                   *nodeagent.NodeConditionConfig      `json:"conditions,omitempty"`
	APIKeySHA256                 string                              `json:"apiKeySha256"`
	MetricsAPIKeySHA256          string                              `json:"metricsApiKeySha256,omitempty"`
	MetricsTokenFile             string                              `json:"metricsTokenFile,omitempty"`
	SecretsKeyFile               string                              `json:"secretsKeyFile,omitempty"`
	PreviousAPIKeySHA256         string                              `json:"previousApiKeySha256,omitempty"`
	StorageBindings              []core.StorageBinding               `json:"storageBindings"`
	CheckpointStore              *checkpointstore.Config             `json:"checkpointStore,omitempty"`
	EnableRangeUFFDRestore       bool                                `json:"enableRangeUffdRestore,omitempty"`
	TieredDemotion               *nodeagent.TieredDemoterConfig      `json:"tieredDemotion,omitempty"`
	BalloonReclaim               *nodeagent.BalloonReclaimConfig     `json:"balloonReclaim,omitempty"`
	StandbyPool                  *nodeagent.StandbyPoolConfig        `json:"standbyPool,omitempty"`
	CheckpointGC                 *CheckpointGCConfig                 `json:"checkpointGC,omitempty"`
	TemplateBuild                *templatebuild.Config               `json:"templateBuild,omitempty"`
	OCIImageResolver             templatebuild.OCIImageResolver      `json:"-"`
	EgressBroker                 *egressbroker.Config                `json:"egressBroker,omitempty"`
	DefaultStorageBindingID      string                              `json:"defaultStorageBindingID"`
	DefaultStorageMode           string                              `json:"defaultStorageMode,omitempty"`
	ClusterID                    string                              `json:"clusterId,omitempty"`
	ControllerIdentity           string                              `json:"controllerIdentity,omitempty"`
	ControllerIdentities         []controlstreams.RoleIdentity       `json:"controllerIdentities,omitempty"`
	ControlPlaneURLs             []string                            `json:"controlPlaneUrls,omitempty"`
	DataGatewayIdentities        []controlstreams.RoleIdentity       `json:"dataGatewayIdentities,omitempty"`
	MetricsIdentity              *controlstreams.RoleIdentity        `json:"metricsIdentity,omitempty"`
	RevokedSerials               []string                            `json:"revokedSerials,omitempty"`
	StreamSigningKeyFile         string                              `json:"streamSigningKeyFile,omitempty"`
	StreamSigningKeyID           string                              `json:"streamSigningKeyId,omitempty"`
	PreviousStreamVerifyKeys     map[string]string                   `json:"previousStreamVerifyKeys,omitempty"`
	TLS                          *nodeagent.TLSFiles                 `json:"tls,omitempty"`
	Nodes                        []core.NodeConfig                   `json:"nodes,omitempty"`
	NodeLeaseSeconds             int                                 `json:"nodeLeaseSeconds,omitempty"`
	PlacementProfile             string                              `json:"placementProfile,omitempty"`
	PlacementP2C                 bool                                `json:"placementP2C,omitempty"`
	NodeLabels                   map[string]map[string]string        `json:"nodeLabels,omitempty"`
	NodeTaints                   map[string][]NodeTaint              `json:"nodeTaints,omitempty"`
	BurstPressure                *BurstPressureConfig                `json:"burstPressure,omitempty"`
	WriteGuard                   *WriteGuardConfig                   `json:"writeGuard,omitempty"`
	MaxConcurrentCreates         int                                 `json:"maxConcurrentCreates,omitempty"`
	MaxForkConcurrency           int                                 `json:"maxForkConcurrency,omitempty"`
	NodeFailover                 *NodeFailoverConfig                 `json:"nodeFailover,omitempty"`
	PhaseTrace                   bool                                `json:"phaseTrace,omitempty"`
	OTLP                         *observability.OTLPConfig           `json:"otlp,omitempty"`
	SandboxMetrics               *observability.SandboxMetricsConfig `json:"sandboxMetrics,omitempty"`
	NodeRegistry                 *NodeRegistryConfig                 `json:"nodeRegistry,omitempty"`
	EventSink                    *EventSinkConfig                    `json:"eventSink,omitempty"`

	SpawnCapabilityKeyFile         string         `json:"spawnCapabilityKeyFile,omitempty"`
	PreviousSpawnCapabilityKeyFile string         `json:"previousSpawnCapabilityKeyFile,omitempty"`
	Egress                         egress.Ceiling `json:"egress,omitzero"`

	hot *ServerHotReloader
}

func (Config) String() string               { return "server.Config{[REDACTED]}" }
func (c Config) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }
func (c Config) LogValue() slog.Value       { return slog.StringValue(c.String()) }

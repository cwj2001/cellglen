package server

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

const maxControllerConfigBytes = 1 << 20

// DecodeConfig validates serialized controller configuration with the same
// size limit, strict JSON decoder and field checks as Load.
func DecodeConfig(data []byte) (Config, error) {
	if len(data) > maxControllerConfigBytes {
		return Config{}, errors.New("configuration must be at most 1 MiB")
	}
	return decodeConfig(bytes.NewReader(data))
}

// presentConfigField records explicit null or zero values while decoding into
// the original field type, including its strict nested decoding.
type presentConfigField[T any] struct {
	value   T
	present bool
}

func (f *presentConfigField[T]) UnmarshalJSON(data []byte) error {
	f.present = true
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(&f.value)
}

type executionTuningPresence struct {
	standbyPool, rangeRestore, tieredDemotion, balloonReclaim bool
}

// DecodedConfig retains JSON field presence until field validation, without
// storing wire-only state in the runtime Config.
type DecodedConfig struct {
	Config          Config
	executionTuning executionTuningPresence
}

// DecodeConfigJSON decodes the controller wire format without normalizing or
// validating configuration fields. Call Normalize before using the result.
func DecodeConfigJSON(data []byte) (DecodedConfig, error) {
	if len(data) > maxControllerConfigBytes {
		return DecodedConfig{}, errors.New("configuration must be at most 1 MiB")
	}
	return decodeControllerJSON(bytes.NewReader(data))
}

func decodeControllerJSON(source io.Reader) (DecodedConfig, error) {
	var decoded DecodedConfig
	fields := struct {
		*Config
		TemplateAliases templateAliasesJSON                                 `json:"templateAliases"`
		StandbyPool     presentConfigField[*nodeagent.StandbyPoolConfig]    `json:"standbyPool"`
		RangeRestore    presentConfigField[bool]                            `json:"enableRangeUffdRestore"`
		TieredDemotion  presentConfigField[*nodeagent.TieredDemoterConfig]  `json:"tieredDemotion"`
		BalloonReclaim  presentConfigField[*nodeagent.BalloonReclaimConfig] `json:"balloonReclaim"`
	}{Config: &decoded.Config}
	decoder := json.NewDecoder(source)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fields); err != nil {
		return decoded, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return decoded, errors.New("configuration must contain one JSON object")
	}
	decoded.Config.TemplateAliases = fields.TemplateAliases.values
	decoded.Config.StandbyPool = fields.StandbyPool.value
	decoded.Config.EnableRangeUFFDRestore = fields.RangeRestore.value
	decoded.Config.TieredDemotion = fields.TieredDemotion.value
	decoded.Config.BalloonReclaim = fields.BalloonReclaim.value
	decoded.executionTuning = executionTuningPresence{
		standbyPool:    fields.StandbyPool.present,
		rangeRestore:   fields.RangeRestore.present,
		tieredDemotion: fields.TieredDemotion.present,
		balloonReclaim: fields.BalloonReclaim.present,
	}
	return decoded, nil
}

func decodeConfig(source io.Reader) (Config, error) {
	decoded, err := decodeControllerJSON(source)
	cfg := decoded.Config
	if err != nil {
		return cfg, err
	}
	if err := cfg.validateExecutionTuning(decoded.executionTuning); err != nil {
		return cfg, err
	}
	if cfg.ManagementBodyTimeoutSeconds, err = managementjson.NormalizeAllowanceSeconds(cfg.ManagementBodyTimeoutSeconds); err != nil {
		return cfg, err
	}
	if err := cfg.validateTelemetry(); err != nil {
		return cfg, err
	}
	if err := cfg.normalizeScopedPortCookie(); err != nil {
		return cfg, err
	}
	if err := cfg.validateSpawnConfig(); err != nil {
		return cfg, err
	}
	if err := cfg.validatePostgresPool(); err != nil {
		return cfg, err
	}
	if err := ValidateTemplateAliases(cfg.TemplateAliases); err != nil {
		return cfg, err
	}
	return cfg, validateSchedulingConfig(cfg)
}

func (cfg Config) validateExecutionTuning(present executionTuningPresence) error {
	if len(cfg.Nodes) != 0 || cfg.NodeRegistry.enabled() {
		var field string
		switch {
		case present.standbyPool || cfg.StandbyPool != nil:
			field = "standbyPool"
		case present.rangeRestore || cfg.EnableRangeUFFDRestore:
			field = "enableRangeUffdRestore"
		case present.tieredDemotion || cfg.TieredDemotion != nil:
			field = "tieredDemotion"
		case present.balloonReclaim || cfg.BalloonReclaim != nil:
			field = "balloonReclaim"
		default:
			return nil
		}
		return fmt.Errorf("configure %s on each remote execution node", field)
	}
	return (nodeagent.Config{
		StandbyPool:    cfg.StandbyPool,
		TieredDemotion: cfg.TieredDemotion,
		BalloonReclaim: cfg.BalloonReclaim,
	}).ValidateExecutionTuning()
}

// PostgresPoolLimit reserves zero for omission. A value field, unlike *int,
// receives explicit JSON null on every decode path, including reload.
type PostgresPoolLimit int

func (l *PostgresPoolLimit) UnmarshalJSON(data []byte) error {
	n, err := strconv.Atoi(string(data))
	if err != nil || n == 0 {
		return errors.New("postgresMaxOpenConns and postgresMaxIdleConns must be nonzero integers when specified")
	}
	*l = PostgresPoolLimit(n)
	return nil
}

func (cfg *Config) postgresPool() (open, idle int) {
	if cfg.PostgresDSNFile == "" {
		return 0, 0
	}
	open = cmp.Or(int(cfg.PostgresMaxOpenConns), store.DefaultPostgresMaxOpenConns)
	idle = cmp.Or(int(cfg.PostgresMaxIdleConns), min(store.DefaultPostgresMaxIdleConns, open))
	return open, idle
}

func (cfg *Config) validatePostgresPool() error {
	if cfg.PostgresDSNFile == "" {
		if cfg.PostgresMaxOpenConns != 0 || cfg.PostgresMaxIdleConns != 0 {
			return errors.New("postgresMaxOpenConns and postgresMaxIdleConns require postgresDsnFile")
		}
		return nil
	}
	open, idle := cfg.postgresPool()
	if open < 4 || open > 256 {
		return errors.New("postgresMaxOpenConns must be between 4 and 256")
	}
	if idle < 1 || idle > open {
		return errors.New("postgresMaxIdleConns must be between 1 and postgresMaxOpenConns")
	}
	return nil
}

func (cfg Config) validateTelemetry() error {
	if err := observability.ValidatePrometheusAuth(cfg.MetricsAPIKeySHA256, cfg.MetricsTokenFile); err != nil {
		return err
	}
	if err := cfg.OTLP.Validate(); err != nil {
		return err
	}
	if err := cfg.EventSink.validate(); err != nil {
		return err
	}
	if err := cfg.SandboxMetrics.Validate(); err != nil {
		return err
	}
	if m, s := cfg.SandboxMetrics, cfg.EventSink; m != nil && s != nil && m.JSONLPath != "" && s.OutboxDir != "" &&
		filepath.Dir(filepath.Clean(m.JSONLPath)) == filepath.Clean(s.OutboxDir) {
		return errors.New("sandboxMetrics and eventSink outboxDir require separate directories")
	}
	if m := cfg.SandboxMetrics; m != nil && m.Enabled {
		if len(cfg.Nodes) != 0 || cfg.NodeRegistry.enabled() {
			return errors.New("configure sandboxMetrics on each remote execution node")
		}
		if cfg.NodeResources.RuntimeCPU == nil {
			return errors.New("sandboxMetrics requires delegated nodeResources.runtimeCPU")
		}
		if s := cfg.EventSink; m.JSONLPath != "" && s != nil && s.JSONLPath != "" &&
			filepath.Dir(m.JSONLPath) == filepath.Dir(filepath.Clean(s.JSONLPath)) {
			return errors.New("sandboxMetrics and eventSink JSONL require separate directories")
		}
	}
	return nil
}

func validateSchedulingConfig(cfg Config) error {
	if err := cfg.Conditions.Validate(); err != nil {
		return err
	}
	for id, labels := range cfg.NodeLabels {
		if !identifier.MatchString(id) {
			return errors.New("nodeLabels requires a valid node ID")
		}
		if err := ValidateNodeLabels(labels); err != nil {
			return fmt.Errorf("nodeLabels[%s]: %w", id, err)
		}
	}
	for id, taints := range cfg.NodeTaints {
		if !identifier.MatchString(id) {
			return errors.New("nodeTaints requires a valid node ID")
		}
		local := len(cfg.Nodes) == 0 && !cfg.NodeRegistry.enabled() && id == "local"
		if !local && !cfg.NodeRegistry.enabled() && !slices.ContainsFunc(cfg.Nodes, func(n core.NodeConfig) bool { return n.ID == id }) {
			return fmt.Errorf("nodeTaints[%s]: unknown execution node", id)
		}
		if err := ValidateNodeTaints(taints); err != nil {
			return fmt.Errorf("nodeTaints[%s]: %w", id, err)
		}
	}
	if cfg.PlacementP2C && cfg.PlacementProfile != "capacity-v1" {
		return errors.New("placementP2C requires placementProfile capacity-v1")
	}
	if cfg.MaxAsyncQueued < 0 || cfg.MaxAsyncQueued > 4096 {
		return errors.New("maxAsyncQueued must be between 0 and 4096")
	}
	if cfg.MaxConcurrentCreates < 0 || cfg.MaxConcurrentCreates > maxSelectionHints {
		return fmt.Errorf("maxConcurrentCreates must be between 0 and %d", maxSelectionHints)
	}
	if cfg.WriteGuard != nil {
		if err := cfg.WriteGuard.validate(); err != nil {
			return fmt.Errorf("writeGuard: %w", err)
		}
	}
	return nil
}

func validRemoteProfile(node core.NodeConfig, template string, profile imagespec.Profile) bool {
	return (node.TemplateID == "" || core.ValidStaticTemplateID(node.TemplateID)) &&
		(template == "" || node.TemplateID == "" || node.TemplateID == template) &&
		node.CPUCount >= 1 && node.CPUCount <= 255 && node.MemoryMB >= 128 && node.MemoryMB < 1<<43 && node.DiskSizeMB >= 1 &&
		(template == "" || node.TemplateID != template || (node.CPUCount == profile.CPUCount && node.MemoryMB == profile.MemoryMB && node.DiskSizeMB == profile.DiskSizeMB)) &&
		node.MaxInstances >= 1 && node.PortMin >= 1024 && node.PortMax <= 65535 && node.PortMax >= node.PortMin
}

// tcpAdvertisedEndpoint does not configure a bind or TLS identity. A local
// listener is still validated even when an explicit public port overrides it.
func (cfg *Config) tcpAdvertisedEndpoint() (string, uint16, error) {
	if cfg.TCPPublicPort < 0 || cfg.TCPPublicPort > 65535 {
		return "", 0, errors.New("tcpPublicPort must be between 1 and 65535 when configured")
	}
	if cfg.TCPTLSListen != "" {
		domain, port, err := datagateway.TCPListenerEndpoint(cfg.TCPTLSListen, cfg.TCPDomain, cfg.SandboxDomain)
		if err != nil {
			return "", 0, err
		}
		if cfg.TCPPublicPort != 0 {
			port = uint16(cfg.TCPPublicPort)
		}
		return domain, port, nil
	}
	if cfg.TCPPublicPort != 0 {
		domain, err := datagateway.NormalizeTCPDomain(cfg.TCPDomain)
		if err != nil {
			return "", 0, errors.New("tcpPublicPort without tcpTlsListen requires a valid tcpDomain")
		}
		return domain, uint16(cfg.TCPPublicPort), nil
	}
	if cfg.TCPDomain != "" {
		return "", 0, errors.New("tcpDomain requires tcpTlsListen or tcpPublicPort")
	}
	return "", 0, nil
}

func (cfg *Config) defaultControllerIdentity() {
	if cfg.ControllerIdentity != "" || len(cfg.ControllerIdentities) == 0 {
		return
	}
	role := cfg.ControllerIdentities[0]
	cfg.ControllerIdentity = role.CommonName
	if cfg.ControllerIdentity == "" {
		cfg.ControllerIdentity = role.SPIFFESAN
	}
}

const defaultMaxForkConcurrency = 8
const maxForkConcurrency = 16

func (cfg *Config) forkConcurrency() int {
	if cfg.MaxForkConcurrency == 0 {
		return defaultMaxForkConcurrency
	}
	return cfg.MaxForkConcurrency
}

func (cfg *Config) validateSpawnConfig() error {
	if cfg.PreviousSpawnCapabilityKeyFile != "" && cfg.SpawnCapabilityKeyFile == "" {
		return errors.New("previousSpawnCapabilityKeyFile requires spawnCapabilityKeyFile")
	}
	for _, path := range []string{cfg.SpawnCapabilityKeyFile, cfg.PreviousSpawnCapabilityKeyFile} {
		if path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/") {
			return errors.New("spawn capability key files must use canonical absolute paths")
		}
	}
	if err := egress.ValidateSpawnCeiling(cfg.Egress); err != nil {
		return fmt.Errorf("invalid spawn egress ceiling: %w", err)
	}
	return nil
}

func (cfg *Config) normalizeScopedPortCookie() error {
	site, err := guestproxy.NormalizeScopedPortCookieSameSite(cfg.ScopedPortCookieSameSite,
		cfg.TLS != nil && cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" && !cfg.ScopedPortCookieInsecure)
	cfg.ScopedPortCookieSameSite = site
	return err
}

// NormalizeConfigFields applies controller defaults and validates configuration
// fields without reading referenced files or constructing runtime resources.
func NormalizeConfigFields(cfg Config) (Config, error) {
	return normalizeConfigFields(cfg, executionTuningPresence{})
}

// Normalize validates and applies defaults, including checks on explicitly
// supplied execution-only fields that cannot be used on remote controllers.
func (c DecodedConfig) Normalize() (Config, error) {
	return normalizeConfigFields(c.Config, c.executionTuning)
}

func normalizeConfigFields(cfg Config, present executionTuningPresence) (Config, error) {
	if err := ValidateTemplateAliases(cfg.TemplateAliases); err != nil {
		return cfg, err
	}
	if err := cfg.validateSpawnConfig(); err != nil {
		return cfg, err
	}
	if err := cfg.normalizeScopedPortCookie(); err != nil {
		return cfg, err
	}
	var err error
	cfg.defaultControllerIdentity()
	if cfg.StreamSigningKeyFile != "" {
		if cfg.ClusterID == "" || cfg.TLS == nil || len(cfg.ControlPlaneURLs) == 0 || !filepath.IsAbs(cfg.StreamSigningKeyFile) || filepath.Clean(cfg.StreamSigningKeyFile) != cfg.StreamSigningKeyFile || cfg.StreamSigningKeyFile == "/" {
			return cfg, errors.New("stream signing requires TLS, clusterId, controlPlaneUrls and a private absolute key file")
		}
		if cfg.StreamSigningKeyID == "" {
			cfg.StreamSigningKeyID = controlstreams.DefaultSignerKeyID
		}
		if err := controlstreams.ValidateSigner(cfg.StreamSigningKeyID, cfg.PreviousStreamVerifyKeys); err != nil {
			return cfg, err
		}
	} else if cfg.StreamSigningKeyID != "" || len(cfg.PreviousStreamVerifyKeys) != 0 {
		return cfg, errors.New("stream signer options require streamSigningKeyFile")
	}
	if cfg.SecretsKeyFile != "" && (!filepath.IsAbs(cfg.SecretsKeyFile) || filepath.Clean(cfg.SecretsKeyFile) != cfg.SecretsKeyFile || cfg.SecretsKeyFile == "/") {
		return cfg, errors.New("secretsKeyFile must be a canonical absolute path")
	}
	if err := cfg.NodeRegistry.validate(&cfg); err != nil {
		return cfg, err
	}
	membership := identityConfig(&cfg)
	if err := membership.ValidateRoles(); err != nil {
		return cfg, err
	}
	if len(cfg.ControllerIdentities) > 0 && !controlstreams.AllowsName(cfg.ControllerIdentities, cfg.ControllerIdentity) {
		return cfg, errors.New("controllerIdentity must be an allowed controller")
	}
	if cfg.ManagementBodyTimeoutSeconds, err = managementjson.NormalizeAllowanceSeconds(cfg.ManagementBodyTimeoutSeconds); err != nil {
		return cfg, err
	}
	if err := validateSchedulingConfig(cfg); err != nil {
		return cfg, err
	}
	if err := cfg.validateTelemetry(); err != nil {
		return cfg, err
	}
	remote := len(cfg.Nodes) != 0 || cfg.NodeRegistry.enabled()
	if err := cfg.validateExecutionTuning(present); err != nil {
		return cfg, err
	}
	if cfg.NodeFailover != nil && cfg.CheckpointStore == nil && (cfg.NodeFailover.Observer == nil || cfg.NodeFailover.Relocator == nil) {
		return cfg, errors.New("nodeFailover requires a shared checkpointStore")
	}
	if cfg.CheckpointGC, err = normalizeCheckpointGC(cfg.CheckpointGC, cfg.CheckpointStore != nil); err != nil {
		return cfg, err
	}
	if cfg.PlacementProfile != "" && cfg.PlacementProfile != "capacity-v1" {
		return cfg, errors.New("placementProfile must be empty or capacity-v1")
	}
	cfg.MaxForkConcurrency = cfg.forkConcurrency()
	if cfg.MaxForkConcurrency < 1 || cfg.MaxForkConcurrency > maxForkConcurrency {
		return cfg, errors.New("maxForkConcurrency must be between 1 and 16")
	}
	if cfg.AutoPauseRetentionSeconds < 0 {
		return cfg, errors.New("autoPauseRetentionSeconds must not be negative")
	}
	if remote && cfg.AutoPauseRetentionSeconds != 0 {
		return cfg, errors.New("configure autoPauseRetentionSeconds on each remote execution node")
	}
	if remote && cfg.UnexpectedExitSweepSeconds != 0 {
		return cfg, errors.New("configure unexpectedExitSweepSeconds on each remote execution node")
	}
	if !remote {
		if cfg.UnexpectedExitSweepSeconds, err = nodeagent.NormalizeUnexpectedExitSweepSeconds(cfg.UnexpectedExitSweepSeconds); err != nil {
			return cfg, err
		}
	}
	if cfg.MaxConcurrentTCPTunnels < 0 {
		return cfg, errors.New("maxConcurrentTCPTunnels must not be negative")
	}
	if cfg.MaxConcurrentGuestRequests < 0 {
		return cfg, errors.New("maxConcurrentGuestRequests must not be negative")
	}
	if remote && cfg.MaxConcurrentGuestRequests != 0 {
		return cfg, errors.New("configure maxConcurrentGuestRequests on each remote execution node")
	}
	if remote && cfg.EgressBroker != nil {
		return cfg, errors.New("configure egressBroker on each remote execution node")
	}
	if cfg.EgressBroker != nil {
		if err := egressbroker.ValidateConfigFields(*cfg.EgressBroker); err != nil {
			return cfg, err
		}
	}
	if cfg.TemplateBuild != nil {
		liveSlots := 0
		if !remote {
			liveSlots = cfg.MaxInstances
		}
		build, err := templatebuild.NormalizeConfigFieldsForWorker(*cfg.TemplateBuild, liveSlots)
		if err != nil {
			return cfg, fmt.Errorf("templateBuild: %w", err)
		}
		cfg.TemplateBuild = &build
	}
	if cfg.MaxSnapshots == 0 {
		cfg.MaxSnapshots = 32
	}
	if cfg.MaxSnapshots < 1 {
		return cfg, errors.New("invalid snapshot capacity")
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return cfg, errors.New("listen must be a host:port")
	}
	ip := net.ParseIP(host)
	if cfg.TLS == nil && (ip == nil || !ip.IsLoopback()) {
		return cfg, errors.New("plaintext listener must bind loopback")
	}
	if remote && len(cfg.Worker.Templates) != 0 {
		return cfg, errors.New("configure worker.templates on each remote execution node")
	}
	if cfg.Worker.SharedFS != nil {
		if remote && cfg.Worker.SharedFS.Enabled {
			return cfg, errors.New("configure worker.sharedFS on each remote execution node")
		}
		if err := cfg.Worker.SharedFS.Validate(); err != nil {
			return cfg, err
		}
	}
	if err := worker.ValidateTemplatesFields(cfg.Worker, false); err != nil {
		return cfg, err
	}
	cfg.Worker.Templates = worker.NormalizeTemplates(cfg.Worker.Templates)
	if cfg.TemplateID != "" {
		if !core.ValidStaticTemplateID(cfg.TemplateID) {
			return cfg, errors.New("invalid configured templateId")
		}
		if len(cfg.Worker.Templates) > 0 {
			found := false
			for _, t := range cfg.Worker.Templates {
				if t.ID == cfg.TemplateID {
					if t.CPUCount != cfg.Worker.CPUCount || t.MemoryMB != cfg.Worker.MemoryMB || t.DiskSizeMB != cfg.Worker.DiskSizeMB {
						return cfg, errors.New("default template geometry does not match worker profile")
					}
					found = true
					break
				}
			}
			if !found {
				return cfg, errors.New("default templateId must appear in worker.templates")
			}
		}
	} else if !remote && len(cfg.Worker.Templates) == 0 {
		return cfg, errors.New("invalid configured templateId")
	}
	if cfg.DefaultTimeoutSeconds < 1 || cfg.MaxTimeoutSeconds < cfg.DefaultTimeoutSeconds || cfg.MaxTimeoutSeconds > 86400 {
		return cfg, errors.New("invalid timeout limits")
	}
	if remote && len(cfg.HTTPPorts) != 0 {
		return cfg, errors.New("HTTP port declarations belong to each remote node configuration")
	}
	if len(cfg.HTTPPorts) != 0 {
		declared, err := core.DeclaredGuestPorts(cfg.HTTPPorts)
		if err != nil {
			return cfg, err
		}
		cfg.HTTPPorts = declared[:0]
		for _, port := range declared {
			if port != core.EnvdPort {
				cfg.HTTPPorts = append(cfg.HTTPPorts, port)
			}
		}
	} else {
		cfg.HTTPPorts = nil
	}
	cfg.SandboxDomain, err = guestproxy.NormalizeSandboxDomain(cfg.SandboxDomain)
	if err != nil {
		return cfg, err
	}
	cfg.TCPDomain, _, err = cfg.tcpAdvertisedEndpoint()
	if err != nil {
		return cfg, err
	}
	if cfg.TCPTLSListen != "" {
		if cfg.TCPTLS != nil {
			if cfg.TCPTLS.CertFile == "" || cfg.TCPTLS.KeyFile == "" {
				return cfg, errors.New("tcpTls requires certFile and keyFile")
			}
		} else if cfg.TLS == nil {
			return cfg, errors.New("colocated TCP listener requires a TLS identity")
		}
	} else if cfg.TCPTLS != nil {
		return cfg, errors.New("tcpTls requires tcpTlsListen")
	}
	cfg.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(cfg.PublicAppPorts)
	if err != nil {
		return cfg, err
	}
	if err := datagateway.ValidateWebSocketOrigins(cfg.AllowedWebSocketOrigins); err != nil {
		return cfg, err
	}
	if !remote {
		for _, port := range cfg.PublicAppPorts {
			if _, ok := slices.BinarySearch(cfg.HTTPPorts, port); !ok {
				return cfg, errors.New("publicAppPorts must be declared in httpPorts")
			}
		}
	}
	if cfg.PlacementProfile == "capacity-v1" && (len(cfg.HTTPPorts) > nodeagent.PlacementMaxHTTPPorts || len(cfg.StorageBindings) > nodeagent.PlacementMaxStorageBindings) {
		return cfg, errors.New("capacity-v1 exceeds supported HTTP declaration or storage binding bounds")
	}
	if cfg.MaxInstances < 1 || (!remote && (cfg.PortMin < 1024 || cfg.PortMax > 65535 || cfg.PortMax < cfg.PortMin)) {
		return cfg, errors.New("invalid instance or port limits")
	}
	if cfg.Worker.CPUCount < 1 || cfg.Worker.CPUCount > 255 || cfg.Worker.MemoryMB < 128 || cfg.Worker.MemoryMB >= 1<<43 || cfg.Worker.DiskSizeMB < 1 || cfg.Worker.OperationTimeoutSeconds < 1 || cfg.Worker.OperationTimeoutSeconds > 3600 {
		return cfg, errors.New("valid template resource metadata and operation timeout are required")
	}
	if cfg.NodeLeaseSeconds == 0 {
		cfg.NodeLeaseSeconds = 15
	}
	if cfg.NodeLeaseSeconds < 3 || cfg.NodeLeaseSeconds > 300 {
		return cfg, errors.New("nodeLeaseSeconds must be between 3 and 300")
	}
	if err := cfg.validatePostgresPool(); err != nil {
		return cfg, err
	}
	if _, err := store.NormalizeTLSPolicy(cfg.PostgresTLSPolicy); err != nil {
		return cfg, err
	}
	if len(cfg.Nodes) == 0 && cfg.PostgresDSNFile == "" && cfg.PostgresSchema != "" {
		return cfg, errors.New("postgresSchema requires postgresDsnFile")
	}
	if len(cfg.Nodes) == 0 && cfg.PostgresDSNFile == "" && cfg.PostgresTLSPolicy != "" {
		return cfg, errors.New("postgresTlsPolicy requires postgresDsnFile")
	}
	if len(cfg.Nodes) != 0 && (cfg.TLS == nil || cfg.ControllerIdentity == "" || cfg.ClusterID == "") {
		return cfg, errors.New("remote nodes require TLS, controllerIdentity and clusterId")
	}
	if cfg.TLS != nil && cfg.ControllerIdentity == "" {
		return cfg, errors.New("TLS requires controllerIdentity")
	}
	profile := imagespec.Profile{CPUCount: cfg.Worker.CPUCount, MemoryMB: cfg.Worker.MemoryMB, DiskSizeMB: cfg.Worker.DiskSizeMB}
	for _, node := range cfg.Nodes {
		if !identifier.MatchString(node.ID) || controlstreams.AllowsName(membership.ControllerIdentities, node.ID) || controlstreams.AllowsName(membership.DataGatewayIdentities, node.ID) || membership.MetricsIdentity != nil && membership.MetricsIdentity.CommonName == node.ID || node.Address == "" || !validRemoteProfile(node, cfg.TemplateID, profile) {
			return cfg, errors.New("configured nodes must have distinct identities, HTTPS endpoints and the configured template geometry")
		}
	}
	var digest [32]byte
	if len(cfg.APIKeySHA256) != hex.EncodedLen(len(digest)) {
		return cfg, errors.New("management service API key must be a SHA256 hex digest")
	}
	if _, err := hex.Decode(digest[:], []byte(cfg.APIKeySHA256)); err != nil {
		return cfg, errors.New("management service API key must be a SHA256 hex digest")
	}
	if cfg.PreviousAPIKeySHA256 != "" {
		if len(cfg.PreviousAPIKeySHA256) != hex.EncodedLen(len(digest)) {
			return cfg, errors.New("previous management service API key must be a SHA256 hex digest")
		}
		if _, err := hex.Decode(digest[:], []byte(cfg.PreviousAPIKeySHA256)); err != nil {
			return cfg, errors.New("previous management service API key must be a SHA256 hex digest")
		}
	}
	bindings := make(map[string]bool, len(cfg.StorageBindings))
	for _, binding := range cfg.StorageBindings {
		if !identifier.MatchString(binding.ID) {
			return cfg, errors.New("invalid storage binding ID")
		}
		if bindings[binding.ID] {
			return cfg, errors.New("duplicate storage binding ID")
		}
		if !remote {
			if err := worker.ValidateStorage(binding.Storage); err != nil {
				return cfg, fmt.Errorf("storage binding: %w", err)
			}
		}
		bindings[binding.ID] = true
	}
	if cfg.DefaultStorageBindingID != "" && !bindings[cfg.DefaultStorageBindingID] {
		return cfg, errors.New("defaultStorageBindingID must select a configured storage binding")
	}
	if cfg.DefaultStorageMode != "" && cfg.DefaultStorageMode != "none" {
		return cfg, errors.New("defaultStorageMode must be empty or none")
	}
	if cfg.DefaultStorageMode == "none" && cfg.DefaultStorageBindingID != "" {
		return cfg, errors.New("defaultStorageMode none conflicts with defaultStorageBindingID")
	}
	return cfg, nil
}

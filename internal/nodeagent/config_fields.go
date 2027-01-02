package nodeagent

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

func (c Config) validateTelemetry() error {
	if err := c.OTLP.Validate(); err != nil {
		return err
	}
	if s := c.EventSink; s != nil && (s.HTTPEndpoint != "" || s.hasHTTPExportFiles()) {
		if err := observability.ValidateHTTPExportSecurity(s.HTTPEndpoint, s.HeadersFile, s.CAFile); err != nil {
			return fmt.Errorf("eventSink: %w", err)
		}
	}
	if err := c.SandboxMetrics.Validate(); err != nil {
		return err
	}
	if m, s := c.SandboxMetrics, c.EventSink; m != nil && s != nil && m.JSONLPath != "" && s.OutboxDir != "" &&
		filepath.Dir(filepath.Clean(m.JSONLPath)) == filepath.Clean(s.OutboxDir) {
		return errors.New("sandboxMetrics and eventSink outboxDir require separate directories")
	}
	if m := c.SandboxMetrics; m != nil && m.Enabled {
		if c.NodeResources.RuntimeCPU == nil {
			return errors.New("sandboxMetrics requires delegated nodeResources.runtimeCPU")
		}
		if s := c.EventSink; m.JSONLPath != "" && s != nil && s.JSONLPath != "" &&
			filepath.Dir(m.JSONLPath) == filepath.Dir(filepath.Clean(s.JSONLPath)) {
			return errors.New("sandboxMetrics and eventSink JSONL require separate directories")
		}
	}
	if role := c.MetricsIdentity; role != "" && (!identifier.MatchString(role) || role == c.ControllerIdentity || role == c.ID || slices.Contains(c.DataGatewayIdentities, role)) {
		return errors.New("metricsIdentity requires a distinct metrics-only certificate role")
	}
	return nil
}

// Validate checks the condition options without probing devices. A nil config
// selects the physical-pressure defaults; a non-nil config uses explicit thresholds.
func (p *NodeConditionConfig) Validate() error {
	if p != nil && (!(0 <= p.MemoryPressurePercent && p.MemoryPressurePercent <= 100 &&
		0 <= p.DiskPressurePercent && p.DiskPressurePercent <= 100) || strings.ContainsRune(p.KVMDevicePath, 0)) {
		return errors.New("invalid node conditions configuration")
	}
	return nil
}

func (p *StandbyPoolConfig) validate() error {
	if p == nil || !p.Enabled {
		return nil
	}
	if p.MaxTotalStandbys < 1 || p.MaxTotalStandbys > 32767 {
		return errors.New("standbyPool.maxTotalStandbys must be between 1 and 32767")
	}
	if p.MaxMemoryBytes < 1 {
		return errors.New("standbyPool.maxMemoryBytes must be positive")
	}
	if p.IdleTTLSeconds < 1 || int64(p.IdleTTLSeconds) > math.MaxInt64/int64(time.Second) {
		return errors.New("standbyPool.idleTTLSeconds must be positive and fit a duration")
	}
	if len(p.Templates) == 0 || len(p.Templates) > p.MaxTotalStandbys {
		return errors.New("standbyPool.templates must contain between 1 and maxTotalStandbys entries")
	}

	// Configured IDs include managed IDs that may not have been published locally yet.
	seen := make(map[string]struct{}, len(p.Templates))
	remaining := p.MaxTotalStandbys
	for i, t := range p.Templates {
		if !core.ValidStaticTemplateID(t.TemplateID) {
			return fmt.Errorf("invalid standbyPool.templates[%d].templateId", i)
		}
		if _, duplicate := seen[t.TemplateID]; duplicate {
			return fmt.Errorf("duplicate standbyPool.templates[%d].templateId", i)
		}
		seen[t.TemplateID] = struct{}{}
		if t.TargetCount < 1 {
			return fmt.Errorf("standbyPool.templates[%d].targetCount must be positive", i)
		}
		if t.TargetCount > remaining {
			return errors.New("standbyPool total targetCount exceeds maxTotalStandbys")
		}
		remaining -= t.TargetCount
	}
	return nil
}

// RequiresRestart reports whether a reload would change an active standby
// pool. Standby settings have no effect while both configurations disable it.
func (p *StandbyPoolConfig) RequiresRestart(next *StandbyPoolConfig) bool {
	return (p != nil && p.Enabled || next != nil && next.Enabled) && !reflect.DeepEqual(p, next)
}

// ValidateExecutionTuning checks execution settings shared by standalone
// nodes and embedded controllers without opening runtime resources.
func (c Config) ValidateExecutionTuning() error {
	if err := c.StandbyPool.validate(); err != nil {
		return err
	}
	if c.TieredDemotion != nil {
		if err := c.TieredDemotion.Validate(); err != nil {
			return fmt.Errorf("tieredDemotion: %w", err)
		}
	}
	if c.BalloonReclaim != nil {
		cfg := *c.BalloonReclaim
		if err := cfg.normalize(); err != nil {
			return fmt.Errorf("balloonReclaim: %w", err)
		}
	}
	return nil
}

// NormalizeUnexpectedExitSweepSeconds applies the same policy to standalone
// and embedded execution. A negative one disables both periodic and OOM scans.
func NormalizeUnexpectedExitSweepSeconds(seconds int) (int, error) {
	if seconds < -1 || seconds > 300 {
		return 0, errors.New("unexpectedExitSweepSeconds must be -1, 0 (default), or between 1 and 300")
	}
	if seconds == 0 {
		return 5, nil
	}
	return seconds, nil
}

// NormalizeConfigFields applies node defaults and validates configuration fields
// without opening transports, journals, storage credentials or engine resources.
func NormalizeConfigFields(c Config, local bool) (Config, error) {
	if !local {
		if len(c.ControlPlaneURLs) == 0 {
			c.ControlPlaneURLs = []string{c.ControlPlaneURL}
		} else if c.ControlPlaneURL != "" && c.ControlPlaneURL != c.ControlPlaneURLs[0] {
			return c, errors.New("controlPlaneUrl conflicts with first controlPlaneUrls entry")
		}
		c.ControlPlaneURL = c.ControlPlaneURLs[0]
		c.ControllerIdentities = controlstreams.Controllers(c.ControllerIdentity, c.ControllerIdentities)
		if len(c.ControllerIdentities) == 0 {
			return c, errors.New("missing controller role")
		}
		if c.ControllerIdentity == "" {
			c.ControllerIdentity = c.ControllerIdentities[0].CommonName
			if c.ControllerIdentity == "" {
				c.ControllerIdentity = c.ControllerIdentities[0].SPIFFESAN
			}
		}
		if !controlstreams.AllowsName(c.ControllerIdentities, c.ControllerIdentity) || controlstreams.AllowsName(c.ControllerIdentities, c.ID) {
			return c, errors.New("controllerIdentity outside allowed controller roles")
		}
		if err := bootstrapIdentity(c).ValidateRoles(); err != nil {
			return c, err
		}
		if len(c.StreamVerifyKeys) != 0 {
			if err := controlstreams.ValidateBootstrap(c.ControlPlaneURLs, c.ControllerIdentities, c.StreamVerifyKeys); err != nil {
				return c, err
			}
		}
	}
	if c.LKGDir == "" {
		c.LKGDir = filepath.Join(c.StateDir, "lkg")
	} else if !filepath.IsAbs(c.LKGDir) || filepath.Clean(c.LKGDir) != c.LKGDir || c.LKGDir == "/" {
		return c, errors.New("lkgDir must be a canonical absolute directory")
	}
	if err := c.validateTelemetry(); err != nil {
		return c, err
	}
	var err error
	if c.ManagementBodyTimeoutSeconds, err = managementjson.NormalizeAllowanceSeconds(c.ManagementBodyTimeoutSeconds); err != nil {
		return c, err
	}
	if !identifier.MatchString(c.ID) || c.ClusterID == "" || c.PortMin < 1024 || c.PortMax < c.PortMin || c.PortMax > 65535 || (!local && (c.ControllerIdentity == "" || c.ControllerIdentity == c.ID || c.Listen == "")) {
		return c, errors.New("invalid node agent identity or profile")
	}
	if err := worker.ValidateTemplatesFields(c.Worker, false); err != nil {
		return c, err
	}
	c.Worker.Templates = worker.NormalizeTemplates(c.Worker.Templates)
	if cfg := c.Worker.SharedFS; cfg != nil {
		if err := cfg.Validate(); err != nil {
			return c, err
		}
		// The private journal and the admission projection must describe
		// the same immutable grants as the worker's pinned export manager.
		cloned := *cfg
		cloned.Exports = slices.Clone(cfg.Exports)
		c.Worker.SharedFS = &cloned
	}
	if (len(c.Worker.Templates) == 0 || c.TemplateID != "") && !core.ValidStaticTemplateID(c.TemplateID) {
		return c, errors.New("invalid node agent identity or profile")
	}
	if len(c.Worker.Templates) != 0 && c.TemplateID != "" {
		found := false
		for _, t := range c.Worker.Templates {
			if t.ID == c.TemplateID {
				if t.CPUCount != c.Worker.CPUCount || t.MemoryMB != c.Worker.MemoryMB || t.DiskSizeMB != c.Worker.DiskSizeMB {
					return c, errors.New("default template geometry does not match worker profile")
				}
				found = true
				break
			}
		}
		if !found {
			return c, errors.New("default templateId must appear in worker.templates")
		}
	}
	roles := make(map[string]bool, len(c.DataGatewayIdentities))
	for _, role := range c.DataGatewayIdentities {
		if role == "" || role == c.ControllerIdentity || role == c.ID || roles[role] {
			return c, errors.New("invalid data gateway role identity")
		}
		roles[role] = true
	}
	if len(c.HTTPPorts) != 0 {
		declared, err := core.DeclaredGuestPorts(c.HTTPPorts)
		if err != nil {
			return c, err
		}
		c.HTTPPorts = declared[:0]
		for _, port := range declared {
			if port != core.EnvdPort {
				c.HTTPPorts = append(c.HTTPPorts, port)
			}
		}
	} else {
		c.HTTPPorts = nil
	}
	c.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(c.PublicAppPorts)
	if err != nil {
		return c, err
	}
	for _, port := range c.PublicAppPorts {
		if _, ok := slices.BinarySearch(c.HTTPPorts, port); !ok {
			return c, errors.New("publicAppPorts must be declared in httpPorts")
		}
	}
	if c.MaxInstances == 0 {
		portCount := len(c.HTTPPorts) + 1
		if c.PortMax-c.PortMin+1 < portCount {
			return c, errors.New("host port range cannot reserve the declared port set")
		}
		c.MaxInstances = (c.PortMax - c.PortMin + 1) / portCount
	}
	if c.MaxSnapshots == 0 {
		c.MaxSnapshots = c.MaxInstances
	}
	if c.MaxInstances < 1 || c.MaxSnapshots < 1 {
		return c, errors.New("invalid node limits")
	}
	if c.MaxAsyncQueued < 0 || c.MaxAsyncQueued > 4096 {
		return c, errors.New("maxAsyncQueued must be between 0 and 4096")
	}
	if c.MaxAsyncQueued == 0 {
		c.MaxAsyncQueued = max(64, 4*min(1024, c.MaxInstances))
	}
	if c.AutoPauseRetentionSeconds < 0 {
		return c, errors.New("autoPauseRetentionSeconds must not be negative")
	}
	if c.SharedChunkCacheBytes < 0 {
		return c, errors.New("sharedChunkCacheBytes must not be negative")
	}
	if c.DynamicRulesKeyFile != "" && (strings.TrimSpace(c.DynamicRulesKeyFile) == "" || strings.ContainsRune(c.DynamicRulesKeyFile, 0)) {
		return c, errors.New("invalid dynamicRulesKeyFile")
	}
	if len(c.DynamicRulesKey) != 0 && len(c.DynamicRulesKey) != egressbroker.RulesEnvelopeKeySize {
		return c, errors.New("invalid dynamic rules key size")
	}
	if err := c.Conditions.Validate(); err != nil {
		return c, err
	}
	if s := c.EventSink; s != nil {
		if s.JSONLPath != "" && s.HTTPEndpoint != "" {
			return c, errors.New("event sink requires at most one destination")
		}
		if s.MaxBytes < 0 || s.MaxBackups < 0 || s.QueueSize < 0 || s.BatchSize < 0 || s.FlushIntervalMs < 0 || int64(s.FlushIntervalMs) > (1<<63-1)/1_000_000 {
			return c, errors.New("invalid event sink limits")
		}
		if path := s.JSONLPath; path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0)) {
			return c, errors.New("event sink jsonlPath must be a canonical absolute file path")
		}
		if dir := s.OutboxDir; dir != "" && (s.HTTPEndpoint == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || strings.ContainsRune(dir, 0)) {
			return c, errors.New("event sink outboxDir requires HTTP and a canonical absolute directory path")
		}
	}
	if c.PSI != nil {
		if _, err := NewPSIPressureController(c.PSI.PSIPressureConfig); err != nil {
			return c, err
		}
		if root := c.PSI.CgroupRoot; root != "" && (!filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsRune(root, 0)) {
			return c, errors.New("PSI cgroupRoot must be a canonical absolute path")
		}
	}
	if err := c.ValidateExecutionTuning(); err != nil {
		return c, err
	}
	if pool := c.StandbyPool; pool != nil && pool.Enabled {
		cloned := *pool
		cloned.Templates = slices.Clone(pool.Templates)
		c.StandbyPool = &cloned
	}
	if c.Volumes != nil {
		cfg := *c.Volumes
		if cfg.MaxTotalBytes < 0 {
			return c, errors.New("invalid volume capacity")
		}
		cfg.Backend, cfg.CatalogMode, err = resolveVolumeCatalogMode(cfg, local)
		if err != nil {
			return c, err
		}
		if cfg.Backend == "object" {
			if cfg.MaxTotalBytes > 0 {
				return c, errors.New(`volumes.maxTotalBytes is only supported with backend "local"`)
			}
			if !local && cfg.CatalogMode == VolumeCatalogLocalSQLite {
				return c, errors.New(`remote volumes with backend "object" cannot use catalogMode "local-sqlite"`)
			}
		}
		c.Volumes = &cfg
	}
	if c.MaxConcurrentGuestRequests < 0 {
		return c, errors.New("invalid maximum concurrent guest requests")
	}
	if c.HeartbeatIntervalSeconds == 0 {
		c.HeartbeatIntervalSeconds = 5
	}
	if c.HeartbeatIntervalSeconds < 1 || c.HeartbeatIntervalSeconds > 300 {
		return c, errors.New("invalid heartbeat interval")
	}
	if c.UnexpectedExitSweepSeconds, err = NormalizeUnexpectedExitSweepSeconds(c.UnexpectedExitSweepSeconds); err != nil {
		return c, err
	}
	bindings := make(map[string]bool, len(c.StorageBindings))
	for _, binding := range c.StorageBindings {
		if !identifier.MatchString(binding.ID) {
			return c, errors.New("invalid storage binding resource ID")
		}
		if bindings[binding.ID] {
			return c, errors.New("duplicate storage binding resource ID")
		}
		if err := worker.ValidateStorage(binding.Storage); err != nil {
			return c, errors.New("invalid node storage binding")
		}
		bindings[binding.ID] = true
	}
	if c.TemplateCacheMaxBytes < 0 {
		return c, errors.New("templateCacheMaxBytes must not be negative")
	}
	if c.TemplateStore != nil {
		if err := c.TemplateStore.Validate(); err != nil {
			return c, err
		}
		if c.TemplateCacheDir == "" {
			c.TemplateCacheDir = filepath.Join(c.StateDir, "template-cache")
		}
	}
	if c.TemplateCacheDir != "" {
		if err := validateTemplateCacheDir(c, c.TemplateCacheDir, false); err != nil {
			return c, err
		}
	}
	if c.EgressBroker != nil {
		if err := egressbroker.ValidateConfigFields(*c.EgressBroker); err != nil {
			return c, err
		}
	}
	return c, nil
}

// Field-only validation must also work for configurations on another host.
// At startup repeat the check against the existing filesystem ancestors.
func validateTemplateCacheDir(c Config, cache string, localPaths bool) error {
	if !filepath.IsAbs(cache) || filepath.Clean(cache) != cache || cache == "/" || strings.ContainsRune(cache, 0) {
		return errors.New("nodeagent templateCacheDir must be a canonical absolute non-root path")
	}
	if localPaths {
		if resolved, err := resolveTemplatePath(cache); err != nil || resolved != cache {
			return errors.New("nodeagent templateCacheDir must not traverse symlinks")
		}
	}
	contains := func(parent, path string) bool {
		return parent == path || parent == "/" || strings.HasPrefix(path, parent+"/")
	}
	// StateDir itself may contain a dedicated cache, but never the reverse.
	paths := []string{c.StateDir, c.Worker.Home, c.Worker.TemplateDir, c.Worker.BaseStoreDir, c.NodeResources.StateDir,
		c.Worker.Firecracker, c.Worker.Kernel, c.Worker.Helper, c.TLS.KeyFile, c.TLS.CertFile, c.TLS.CAFile, c.DynamicRulesKeyFile}
	if c.EventSink != nil {
		paths = append(paths, c.EventSink.JSONLPath, c.EventSink.OutboxDir, c.EventSink.HeadersFile, c.EventSink.CAFile)
	}
	if c.SandboxMetrics != nil {
		paths = append(paths, c.SandboxMetrics.JSONLPath)
	}
	if c.OTLP != nil {
		paths = append(paths, c.OTLP.HeadersFile, c.OTLP.CAFile)
	}
	for _, name := range []string{"agent.lock", "agent.sqlite", "agent.sqlite-wal", "agent.sqlite-shm", "agent.sqlite-journal",
		"egress-audit.sqlite", "egress-audit.sqlite-journal", "outcomes", "checkpoint-downloads", "checkpoint-exports",
		"volume-data", "staged-volumes"} {
		paths = append(paths, filepath.Join(c.StateDir, name))
	}
	for _, spec := range c.Worker.Templates {
		paths = append(paths, spec.Dir)
	}
	if cfg := c.Worker.SharedFS; cfg != nil && cfg.Enabled {
		for _, export := range cfg.Exports {
			paths = append(paths, export.HostPath)
		}
	}
	if c.TemplateStore != nil {
		paths = append(paths, c.TemplateStore.LocalDir)
		if s := c.TemplateStore.S3; s != nil {
			paths = append(paths, s.CredentialsFile, s.CAFile, s.WebIdentityTokenFile)
		}
	}
	if s := c.CheckpointStore; s != nil {
		paths = append(paths, s.CredentialsFile, s.CAFile, s.WebIdentityTokenFile)
	}
	for _, binding := range c.StorageBindings {
		paths = append(paths, binding.Storage.CredentialsFile, binding.Storage.CAFile)
	}
	for i, path := range paths {
		if path == "" {
			continue
		}
		path = filepath.Clean(path)
		if localPaths {
			var err error
			path, err = resolveTemplatePath(path)
			if err != nil {
				return errors.New("cannot verify nodeagent templateCacheDir isolation")
			}
		}
		if contains(cache, path) || i != 0 && contains(path, cache) {
			return errors.New("nodeagent templateCacheDir overlaps an authoritative path")
		}
	}
	return nil
}

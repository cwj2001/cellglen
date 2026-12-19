package server

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

func validateConfiguredLabels(cfg Config) error {
	for id, labels := range cfg.NodeLabels {
		if !identifier.MatchString(id) {
			return errors.New("nodeLabels requires a valid node ID")
		}
		if err := ValidateNodeLabels(labels); err != nil {
			return fmt.Errorf("nodeLabels[%s]: %w", id, err)
		}
	}
	return nil
}

// NormalizeConfigFields applies controller defaults and validates configuration
// fields without reading referenced files or constructing runtime resources.
func NormalizeConfigFields(cfg Config) (Config, error) {
	if _, err := managementjson.Allowance(cfg.ManagementBodyTimeoutSeconds); err != nil {
		return cfg, err
	}
	if err := validateConfiguredLabels(cfg); err != nil {
		return cfg, err
	}
	if cfg.NodeFailover != nil && cfg.CheckpointStore == nil && (cfg.NodeFailover.Observer == nil || cfg.NodeFailover.Relocator == nil) {
		return cfg, errors.New("nodeFailover requires a shared checkpointStore")
	}
	if cfg.PlacementProfile != "" && cfg.PlacementProfile != "capacity-v1" {
		return cfg, errors.New("placementProfile must be empty or capacity-v1")
	}
	if cfg.PlacementProfile == "capacity-v1" && len(cfg.Nodes) > nodeagent.PlacementMaxNodes {
		return cfg, errors.New("capacity-v1 supports at most 64 execution nodes")
	}
	if cfg.AutoPauseRetentionSeconds < 0 {
		return cfg, errors.New("autoPauseRetentionSeconds must not be negative")
	}
	if len(cfg.Nodes) != 0 && cfg.AutoPauseRetentionSeconds != 0 {
		return cfg, errors.New("configure autoPauseRetentionSeconds on each remote execution node")
	}
	if cfg.MaxConcurrentTCPTunnels < 0 {
		return cfg, errors.New("maxConcurrentTCPTunnels must not be negative")
	}
	if cfg.MaxConcurrentGuestRequests < 0 {
		return cfg, errors.New("maxConcurrentGuestRequests must not be negative")
	}
	if len(cfg.Nodes) != 0 && cfg.MaxConcurrentGuestRequests != 0 {
		return cfg, errors.New("configure maxConcurrentGuestRequests on each remote execution node")
	}
	if len(cfg.Nodes) != 0 && cfg.EgressBroker != nil {
		return cfg, errors.New("configure egressBroker on each remote execution node")
	}
	if cfg.EgressBroker != nil {
		if err := egressbroker.ValidateConfigFields(*cfg.EgressBroker); err != nil {
			return cfg, err
		}
	}
	if cfg.TemplateBuild != nil {
		liveSlots := 0
		if len(cfg.Nodes) == 0 {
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
	if len(cfg.Nodes) != 0 && len(cfg.Worker.Templates) != 0 {
		return cfg, errors.New("configure worker.templates on each remote execution node")
	}
	if err := worker.ValidateTemplatesFields(cfg.Worker, false); err != nil {
		return cfg, err
	}
	cfg.Worker.Templates = worker.NormalizeTemplates(cfg.Worker.Templates)
	if cfg.TemplateID != "" {
		if !identifier.MatchString(cfg.TemplateID) {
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
	} else if len(cfg.Nodes) == 0 && len(cfg.Worker.Templates) == 0 {
		return cfg, errors.New("invalid configured templateId")
	}
	if cfg.DefaultTimeoutSeconds < 1 || cfg.MaxTimeoutSeconds < cfg.DefaultTimeoutSeconds || cfg.MaxTimeoutSeconds > 86400 {
		return cfg, errors.New("invalid timeout limits")
	}
	if len(cfg.Nodes) != 0 && len(cfg.HTTPPorts) != 0 {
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
	cfg.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(cfg.PublicAppPorts)
	if err != nil {
		return cfg, err
	}
	if len(cfg.Nodes) == 0 {
		for _, port := range cfg.PublicAppPorts {
			if _, ok := slices.BinarySearch(cfg.HTTPPorts, port); !ok {
				return cfg, errors.New("publicAppPorts must be declared in httpPorts")
			}
		}
	}
	if cfg.PlacementProfile == "capacity-v1" && (len(cfg.HTTPPorts) > nodeagent.PlacementMaxHTTPPorts || len(cfg.StorageBindings) > nodeagent.PlacementMaxStorageBindings) {
		return cfg, errors.New("capacity-v1 exceeds supported HTTP declaration or storage binding bounds")
	}
	if cfg.MaxInstances < 1 || (len(cfg.Nodes) == 0 && (cfg.PortMin < 1024 || cfg.PortMax > 65535 || cfg.PortMax < cfg.PortMin)) {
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
	for _, node := range cfg.Nodes {
		if !identifier.MatchString(node.ID) || node.ID == cfg.ControllerIdentity || node.Address == "" ||
			(node.TemplateID != "" && !identifier.MatchString(node.TemplateID)) ||
			(cfg.TemplateID != "" && node.TemplateID != "" && node.TemplateID != cfg.TemplateID) ||
			node.CPUCount < 1 || node.CPUCount > 255 || node.MemoryMB < 128 || node.MemoryMB >= 1<<43 || node.DiskSizeMB < 1 ||
			(cfg.TemplateID != "" && node.TemplateID == cfg.TemplateID && (node.CPUCount != cfg.Worker.CPUCount || node.MemoryMB != cfg.Worker.MemoryMB || node.DiskSizeMB != cfg.Worker.DiskSizeMB)) ||
			node.MaxInstances < 1 || node.PortMin < 1024 || node.PortMax > 65535 || node.PortMax < node.PortMin {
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
		if len(cfg.Nodes) == 0 {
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

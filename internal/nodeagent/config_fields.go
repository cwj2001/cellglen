package nodeagent

import (
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/worker"
	"path/filepath"
	"slices"
	"strings"
)

// NormalizeConfigFields applies node defaults and validates configuration fields
// without opening transports, journals, storage credentials or engine resources.
func NormalizeConfigFields(c Config, local bool) (Config, error) {
	if !local || c.ManagementBodyTimeoutSeconds != 0 {
		if _, err := managementjson.Allowance(c.ManagementBodyTimeoutSeconds); err != nil {
			return c, err
		}
	}
	if !identifier.MatchString(c.ID) || c.ClusterID == "" || c.PortMin < 1024 || c.PortMax < c.PortMin || c.PortMax > 65535 || (!local && (c.ControllerIdentity == "" || c.ControllerIdentity == c.ID || c.Listen == "")) {
		return c, errors.New("invalid node agent identity or profile")
	}
	if err := worker.ValidateTemplatesFields(c.Worker, false); err != nil {
		return c, err
	}
	c.Worker.Templates = worker.NormalizeTemplates(c.Worker.Templates)
	if len(c.Worker.Templates) == 0 {
		if !identifier.MatchString(c.TemplateID) {
			return c, errors.New("invalid node agent identity or profile")
		}
	} else if c.TemplateID != "" {
		if !identifier.MatchString(c.TemplateID) {
			return c, errors.New("invalid node agent identity or profile")
		}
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
	if !local {
		if _, err := endpoint(c.ControlPlaneURL); err != nil {
			return c, err
		}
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
	var err error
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
	if c.AutoPauseRetentionSeconds < 0 {
		return c, errors.New("autoPauseRetentionSeconds must not be negative")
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
	if c.TemplateStore != nil {
		if err := c.TemplateStore.Validate(); err != nil {
			return c, err
		}
		if c.TemplateCacheDir == "" {
			c.TemplateCacheDir = filepath.Join(c.StateDir, "template-cache")
		}
	}
	if c.TemplateCacheDir != "" && (!filepath.IsAbs(c.TemplateCacheDir) ||
		filepath.Clean(c.TemplateCacheDir) != c.TemplateCacheDir || c.TemplateCacheDir == "/" || strings.ContainsRune(c.TemplateCacheDir, 0)) {
		return c, errors.New("nodeagent templateCacheDir must be a canonical absolute non-root path")
	}
	if c.EgressBroker != nil {
		if err := egressbroker.ValidateConfigFields(*c.EgressBroker); err != nil {
			return c, err
		}
	}
	return c, nil
}

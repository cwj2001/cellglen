// Package deploymentcheck validates supplied deployment configuration without
// opening any configured material, persistent authority, or network endpoint.
package deploymentcheck

import (
	"net"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/worker"
)

const maxNodes = 1024

// Options names the only files that Check may read. References inside those
// files are configuration values, not additional read permissions.
type Options struct {
	Controller               string
	Nodes                    []string
	Gateway                  string
	Local                    bool
	AllowExamplePlaceholders bool
}

type Problem struct {
	Role  string `json:"role"`
	Index int    `json:"index"`
	Code  string `json:"code"`
}

// Result reports static configuration checks, never deployment admission.
// Problem values are fixed codes and input ordinals, not operator-supplied data.
type Result struct {
	SchemaVersion int       `json:"schemaVersion"`
	OK            bool      `json:"ok"`
	Mode          string    `json:"mode"`
	Checked       []string  `json:"checked"`
	NotChecked    []string  `json:"notChecked"`
	Problems      []Problem `json:"problems"`
}

func newResult(example bool) Result {
	mode := "deployment"
	if example {
		mode = "example"
	}
	return Result{
		SchemaVersion: 1, Mode: mode, Checked: []string{}, Problems: []Problem{},
		NotChecked: []string{
			"tls_material", "native_artifacts", "configured_path_permissions",
			"postgresql", "node_registration", "capacity_readiness",
			"saved_owner_incarnation", "persisted_authority_obligations",
			"physical_path_aliases", "storage_backend_access", "routing_manifest_contents",
			"checkpoint_runtime_compatibility",
			"controller_execution_only_worker_fields", "storage_credential_equivalence",
		},
	}
}

func (r *Result) reject(role string, index int, code string) {
	// Bound diagnostics independently of the inventory size. No error includes
	// a path, JSON member, credential, or raw decoder message.
	if len(r.Problems) < 128 {
		r.Problems = append(r.Problems, Problem{Role: role, Index: index, Code: code})
	}
}

// Check reads one controller, its static node inventory and any supplied
// registry nodes (plus an optional gateway), or a single-host local profile.
// It does not call any runtime constructor or inspect referenced paths.
func Check(options Options) Result {
	r := newResult(options.AllowExamplePlaceholders)
	if options.Local {
		return checkLocal(options, r)
	}
	if options.Controller == "" || len(options.Nodes) > maxNodes {
		r.reject("arguments", 0, "invalid_inputs")
		return r
	}
	decoded, controllerErr := loadControllerConfig(options.Controller)
	controller := &decoded.Config
	nodes := make([]nodeagent.Config, len(options.Nodes))
	var gateway datagateway.Config
	if controllerErr != nil {
		r.reject("controller", 0, "invalid_input")
	}
	for i, path := range options.Nodes {
		if loadConfig(path, 2<<20, &nodes[i]) != nil {
			r.reject("node", i, "invalid_input")
		}
	}
	if options.Gateway != "" && loadConfig(options.Gateway, 2<<20, &gateway) != nil {
		r.reject("gateway", 0, "invalid_input")
	}
	if len(r.Problems) != 0 {
		r.NotChecked = append(r.NotChecked, "field_rules", "coordinated_remote_profile")
		return r
	}
	r.Checked = append(r.Checked, "strict_config_inputs")

	if !options.AllowExamplePlaceholders {
		if hasPlaceholder(reflect.ValueOf(controller)) {
			r.reject("controller", 0, "example_placeholder")
		}
		for i := range nodes {
			if hasPlaceholder(reflect.ValueOf(nodes[i])) {
				r.reject("node", i, "example_placeholder")
			}
		}
		if options.Gateway != "" && hasPlaceholder(reflect.ValueOf(gateway)) {
			r.reject("gateway", 0, "example_placeholder")
		}
	} else {
		// Substitute only exact instructional values in these transient copies.
		if controller.APIKeySHA256 == "REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES" {
			controller.APIKeySHA256 = strings.Repeat("0", 64)
		}
		for i := range gateway.Nodes {
			if gateway.Nodes[i].Incarnation == "REPLACE_WITH_REGISTERED_NODE_INCARNATION" {
				gateway.Nodes[i].Incarnation = "example-incarnation"
			}
		}
	}
	if len(r.Problems) != 0 {
		r.NotChecked = append(r.NotChecked, "field_rules", "coordinated_remote_profile")
		return r
	}
	r.Checked = append(r.Checked, "placeholder_policy")

	normalized, err := decoded.Normalize()
	if err != nil || controllerFields(normalized) != "" {
		r.reject("controller", 0, "invalid_fields")
	}
	for i := range nodes {
		nodes[i], err = nodeagent.NormalizeConfigFields(nodes[i], false)
		if err != nil || nodeFields(nodes[i]) != "" {
			r.reject("node", i, "invalid_fields")
		}
	}
	if options.Gateway != "" {
		gateway, err = datagateway.NormalizeConfigFields(gateway)
		if err != nil || gatewayFields(gateway) != "" {
			r.reject("gateway", 0, "invalid_fields")
		}
	}
	if len(r.Problems) != 0 {
		r.NotChecked = append(r.NotChecked, "coordinated_remote_profile")
		return r
	}
	r.Checked = append(r.Checked, "field_rules")
	coordinated(&r, normalized, nodes, gateway, options.Gateway != "")
	if len(r.Problems) == 0 {
		r.Checked = append(r.Checked, "coordinated_remote_profile")
		r.OK = true
	}
	return r
}

func loadControllerConfig(path string) (server.DecodedConfig, error) {
	data, err := readConfigJSON(path, 1<<20, reflect.TypeFor[server.Config]())
	if err != nil {
		return server.DecodedConfig{}, err
	}
	return server.DecodeConfigJSON(data)
}

func hasPlaceholder(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil() && hasPlaceholder(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && hasPlaceholder(v.Field(i)) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if hasPlaceholder(v.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			if hasPlaceholder(key) || hasPlaceholder(v.MapIndex(key)) {
				return true
			}
		}
	case reflect.String:
		switch v.String() {
		case "REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES",
			"REPLACE_WITH_REGISTERED_NODE_INCARNATION",
			"/srv/cellglen/bin/replace-admitted-engine",
			"/srv/cellglen/runtime/replace-admitted-firmware",
			"replace-pristine-group:replace-full-member",
			"replace-with-persisted-incarnation":
			return true
		}
	}
	return false
}

func absolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

func tlsPaths(files nodeagent.TLSFiles) bool {
	return absolute(files.CertFile) && absolute(files.KeyFile) && absolute(files.CAFile)
}

// listenPort validates the selected offline deployment profile; it does not
// attempt name resolution, a bind, or a reachability check.
func listenPort(address string) (string, bool) {
	_, port, err := net.SplitHostPort(address)
	n, numberErr := strconv.Atoi(port)
	return port, err == nil && numberErr == nil && n > 0 && n <= 65535 && port == strconv.Itoa(n)
}

func origin(raw string) (string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if _, valid := listenPort(net.JoinHostPort(u.Hostname(), port)); !valid {
		return "", "", false
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), port, true
}

func checkLocal(options Options, r Result) Result {
	if options.Controller == "" || len(options.Nodes) != 0 || options.Gateway != "" {
		r.reject("arguments", 0, "invalid_inputs")
		return r
	}
	decoded, err := loadControllerConfig(options.Controller)
	if err != nil {
		r.reject("controller", 0, "invalid_input")
		r.NotChecked = append(r.NotChecked, "field_rules", "local_single_host_profile")
		return r
	}
	controller := &decoded.Config
	r.Checked = append(r.Checked, "strict_config_inputs")
	if !options.AllowExamplePlaceholders {
		if hasPlaceholder(reflect.ValueOf(controller)) {
			r.reject("controller", 0, "example_placeholder")
			r.NotChecked = append(r.NotChecked, "field_rules", "local_single_host_profile")
			return r
		}
	} else {
		if controller.APIKeySHA256 == "REPLACE_WITH_SHA256_HEX_OF_EXACT_ISSUED_RAW_KEY_BYTES" {
			controller.APIKeySHA256 = strings.Repeat("0", 64)
		}
	}
	r.Checked = append(r.Checked, "placeholder_policy")
	normalized, err := decoded.Normalize()
	if err != nil || localControllerFields(normalized) != "" {
		r.reject("controller", 0, "invalid_fields")
		r.NotChecked = append(r.NotChecked, "local_single_host_profile")
		return r
	}
	if normalized.PostgresDSNFile == "" {
		r.NotChecked = append(r.NotChecked, "local_policy_store")
	}
	r.Checked = append(r.Checked, "field_rules", "local_single_host_profile")
	r.OK = true
	return r
}

func localControllerFields(c server.Config) string {
	if len(c.Nodes) != 0 || controllerRegistry(c) || !absolute(c.DataDir) || c.DataDir == "/" {
		return "local_profile"
	}
	if c.TLS != nil && (!tlsPaths(*c.TLS) || c.ControllerIdentity == "") {
		return "tls"
	}
	if _, ok := listenPort(c.Listen); !ok {
		return "listen"
	}
	if c.PostgresDSNFile != "" {
		if !absolute(c.PostgresDSNFile) {
			return "postgres_dsn"
		}
		if _, err := store.NormalizeSchemaName(c.PostgresSchema); err != nil {
			return "postgres_schema"
		}
		if _, err := store.NormalizeTLSPolicy(c.PostgresTLSPolicy); err != nil {
			return "postgres_tls_policy"
		}
	} else if c.PostgresSchema != "" {
		return "postgres_schema"
	} else if c.PostgresTLSPolicy != "" {
		return "postgres_tls_policy"
	}
	if worker.ValidateConfigFields(c.Worker) != nil {
		return "worker"
	}
	if _, err := worker.NormalizeResourceConfigFields(c.NodeResources); err != nil {
		return "resources"
	}
	execDir := filepath.Join(c.DataDir, "execution")
	authorities := []string{c.DataDir, execDir, c.NodeResources.StateDir, c.Worker.Home}
	seen := make(map[string]bool, len(authorities)+len(c.Worker.Templates)+1)
	for _, p := range authorities {
		if !absolute(p) || p == "/" || seen[p] {
			return "authority_paths"
		}
		seen[p] = true
	}
	if c.Worker.TemplateDir != "" && seen[c.Worker.TemplateDir] {
		return "authority_paths"
	}
	for _, t := range c.Worker.Templates {
		if seen[t.Dir] {
			return "authority_paths"
		}
	}
	for _, b := range c.StorageBindings {
		if worker.ValidateStorage(b.Storage) != nil {
			return "storage"
		}
	}
	if c.CheckpointStore != nil && checkpointstore.ValidateConfigFields(*c.CheckpointStore) != nil {
		return "checkpoint_store"
	}
	if c.EgressBroker != nil {
		for _, r := range c.EgressBroker.Routes {
			if seen[r.SecretFile] || (r.CAFile != "" && seen[r.CAFile]) {
				return "authority_paths"
			}
		}
	}
	return ""
}

func controllerRegistry(c server.Config) bool {
	return c.NodeRegistry != nil && c.NodeRegistry.Enabled
}

func controllerFields(c server.Config) string {
	if len(c.Nodes) > maxNodes || (len(c.Nodes) == 0 && !controllerRegistry(c)) ||
		c.TLS == nil || !tlsPaths(*c.TLS) || !absolute(c.DataDir) ||
		((len(c.Nodes) != 0 || c.PostgresDSNFile != "") && !absolute(c.PostgresDSNFile)) {
		return "remote_profile"
	}
	if _, ok := listenPort(c.Listen); !ok {
		return "listen"
	}
	for _, raw := range c.ControlPlaneURLs {
		if _, _, ok := origin(raw); !ok {
			return "controller_origin"
		}
	}
	if _, err := store.NormalizeSchemaName(c.PostgresSchema); err != nil {
		return "postgres_schema"
	}
	if _, err := store.NormalizeTLSPolicy(c.PostgresTLSPolicy); err != nil {
		return "postgres_tls_policy"
	}
	for _, b := range c.StorageBindings {
		if worker.ValidateStorage(b.Storage) != nil {
			return "storage"
		}
	}
	if c.NodeResources.StateDir != "" || c.NodeResources.MemoryPolicy != "" || c.NodeResources.MemoryPoolBytes != 0 {
		if _, err := worker.NormalizeResourceConfigFields(c.NodeResources); err != nil {
			return "resources"
		}
	}
	if c.CheckpointStore != nil && checkpointstore.ValidateConfigFields(*c.CheckpointStore) != nil {
		return "checkpoint_store"
	}
	return ""
}

func nodeFields(c nodeagent.Config) string {
	if !absolute(c.StateDir) || !tlsPaths(c.TLS) {
		return "references"
	}
	if _, ok := listenPort(c.Listen); !ok {
		return "listen"
	}
	for _, raw := range c.ControlPlaneURLs {
		if _, _, ok := origin(raw); !ok {
			return "controller_origin"
		}
	}
	if worker.ValidateConfigFields(c.Worker) != nil {
		return "worker"
	}
	if _, err := worker.NormalizeResourceConfigFields(c.NodeResources); err != nil {
		return "resources"
	}
	if c.StateDir == c.NodeResources.StateDir || c.Worker.Home == c.NodeResources.StateDir || c.Worker.Home == c.StateDir {
		return "authority_paths"
	}
	if c.Worker.TemplateDir != "" && (c.Worker.TemplateDir == c.StateDir || c.Worker.TemplateDir == c.NodeResources.StateDir || c.Worker.TemplateDir == c.Worker.Home) {
		return "authority_paths"
	}
	for _, t := range c.Worker.Templates {
		if t.Dir == c.StateDir || t.Dir == c.NodeResources.StateDir || t.Dir == c.Worker.Home {
			return "authority_paths"
		}
	}
	if c.CheckpointStore != nil && checkpointstore.ValidateConfigFields(*c.CheckpointStore) != nil {
		return "checkpoint_store"
	}
	if c.EgressBroker != nil {
		for _, r := range c.EgressBroker.Routes {
			if r.SecretFile == c.StateDir || r.SecretFile == c.NodeResources.StateDir || r.SecretFile == c.Worker.Home ||
				(r.CAFile != "" && (r.CAFile == c.StateDir || r.CAFile == c.NodeResources.StateDir || r.CAFile == c.Worker.Home)) {
				return "authority_paths"
			}
		}
	}
	return ""
}

func gatewayFields(c datagateway.Config) string {
	if !tlsPaths(c.TLS) || !absolute(c.PublicTLS.CertFile) || !absolute(c.PublicTLS.KeyFile) {
		return "references"
	}
	if _, ok := listenPort(c.Listen); !ok {
		return "listen"
	}
	if c.DirectoryMode == "controller" {
		for _, raw := range c.ControlPlaneURLs {
			if _, _, ok := origin(raw); !ok {
				return "controller_origin"
			}
		}
	}
	return ""
}

func coordinated(r *Result, c server.Config, nodes []nodeagent.Config, g datagateway.Config, hasGateway bool) {
	registry := controllerRegistry(c)
	if len(c.Nodes) > len(nodes) || (len(c.Nodes) != len(nodes) && !registry) {
		r.reject("controller", 0, "node_inventory_mismatch")
		return
	}
	inventory := make(map[string]core.NodeConfig, len(c.Nodes))
	origins := make(map[string]bool, len(c.Nodes))
	for _, n := range c.Nodes {
		o, _, ok := origin(n.Address)
		if _, duplicate := inventory[n.ID]; duplicate || !ok || origins[o] {
			r.reject("controller", 0, "invalid_node_directory")
			return
		}
		inventory[n.ID], origins[o] = n, true
	}
	seen := make(map[string]bool, len(nodes))
	var controllerOrigin string
	controllerPort, _ := listenPort(c.Listen)
	if len(c.ControlPlaneURLs) != 0 {
		controllerOrigin, controllerPort, _ = origin(c.ControlPlaneURLs[0])
	}
	controllers := controlstreams.Controllers(c.ControllerIdentity, c.ControllerIdentities)
	bindings := make(map[string]core.Storage, len(c.StorageBindings))
	for _, binding := range c.StorageBindings {
		bindings[binding.ID] = binding.Storage
	}
	defaultTemplateCovered := c.TemplateID == ""
	for i, n := range nodes {
		entry, exists := inventory[n.ID]
		if (!exists && !registry) || seen[n.ID] {
			r.reject("node", i, "node_inventory_mismatch")
			continue
		}
		seen[n.ID] = true
		if n.ClusterID != c.ClusterID || !trustsController(n.ControllerIdentities, c.ControllerIdentity, controllers) ||
			controlstreams.AllowsName(controllers, n.ID) {
			r.reject("node", i, "role_or_cluster_mismatch")
			continue
		}
		if len(n.StreamVerifyKeys) != 0 && n.StreamVerifyKeys[c.StreamSigningKeyID] == "" {
			r.reject("node", i, "stream_signer_mismatch")
			continue
		}
		management, managementPort, _ := origin(n.ControlPlaneURL)
		if controllerOrigin == "" {
			controllerOrigin = management
		}
		if management != controllerOrigin || managementPort != controllerPort {
			r.reject("node", i, "controller_origin_mismatch")
			continue
		}
		_, nodePort, _ := origin(entry.Address)
		bindPort, _ := listenPort(n.Listen)
		if exists && nodePort != bindPort {
			r.reject("node", i, "node_origin_mismatch")
			continue
		}
		if (c.TemplateID != "" && n.TemplateID != "" && n.TemplateID != c.TemplateID) ||
			n.Worker.OperationTimeoutSeconds != c.Worker.OperationTimeoutSeconds ||
			(exists && (entry.TemplateID != n.TemplateID || entry.CPUCount != n.Worker.CPUCount ||
				entry.MemoryMB != n.Worker.MemoryMB || entry.DiskSizeMB != n.Worker.DiskSizeMB)) ||
			(!exists && c.TemplateID != "" && n.TemplateID == c.TemplateID && (c.Worker.CPUCount != n.Worker.CPUCount ||
				c.Worker.MemoryMB != n.Worker.MemoryMB || c.Worker.DiskSizeMB != n.Worker.DiskSizeMB)) {
			r.reject("node", i, "worker_profile_mismatch")
			continue
		}
		if c.TemplateID != "" {
			if n.TemplateID == c.TemplateID {
				defaultTemplateCovered = true
			} else {
				for _, t := range n.Worker.Templates {
					if t.ID == c.TemplateID {
						defaultTemplateCovered = true
						break
					}
				}
			}
		}
		if exists && (entry.PortMin != n.PortMin || entry.PortMax != n.PortMax || entry.MaxInstances != n.MaxInstances) {
			r.reject("node", i, "node_limits_mismatch")
			continue
		}
		if !sameBindings(bindings, n.StorageBindings) {
			r.reject("node", i, "storage_bindings_mismatch")
			continue
		}
	}
	for id := range inventory {
		if !seen[id] {
			r.reject("controller", 0, "node_inventory_mismatch")
			break
		}
	}
	if !registry && !defaultTemplateCovered {
		r.reject("controller", 0, "default_template_unavailable")
	}
	if !hasGateway {
		return
	}
	controllerDirectory := g.DirectoryMode == "controller"
	postgresDirectory := g.DirectoryMode == "postgres"
	if g.ClusterID != c.ClusterID || controlstreams.AllowsName(controllers, g.GatewayIdentity) ||
		(postgresDirectory && !registry) || (!controllerDirectory && len(g.Nodes) != len(inventory)) {
		r.reject("gateway", 0, "gateway_directory_mismatch")
		return
	}
	if controllerDirectory {
		if c.StreamSigningKeyFile == "" || g.StreamVerifyKeys[c.StreamSigningKeyID] == "" ||
			!controlstreams.AllowsName(c.DataGatewayIdentities, g.GatewayIdentity) ||
			!trustsController(g.ControllerIdentities, c.ControllerIdentity, controllers) {
			r.reject("gateway", 0, "gateway_directory_mismatch")
			return
		}
		management, port, valid := origin(g.ControlPlaneURLs[0])
		if !valid || port != controllerPort || (controllerOrigin != "" && management != controllerOrigin) {
			r.reject("gateway", 0, "gateway_directory_mismatch")
			return
		}
	}
	for _, entry := range g.Nodes {
		directory, configured := inventory[entry.ID]
		actual, _, valid := origin(entry.URL)
		expected, _, _ := origin(directory.Address)
		if !configured || !valid || actual != expected || entry.Identity != entry.ID {
			r.reject("gateway", 0, "gateway_directory_mismatch")
			return
		}
	}
	for _, n := range nodes {
		_, static := inventory[n.ID]
		if n.ID == g.GatewayIdentity || ((static || controllerDirectory || postgresDirectory) &&
			!slices.Contains(n.DataGatewayIdentities, g.GatewayIdentity) &&
			!(controllerDirectory && len(n.StreamVerifyKeys) != 0)) {
			r.reject("gateway", 0, "gateway_directory_mismatch")
			return
		}
	}
}

func trustsController(trusted []controlstreams.RoleIdentity, name string, roles []controlstreams.RoleIdentity) bool {
	if controlstreams.AllowsName(trusted, name) {
		return true
	}
	now := time.Now().Unix()
	return slices.ContainsFunc(roles, func(active controlstreams.RoleIdentity) bool {
		return active.CommonName == name && active.SPIFFESAN != "" && (active.NotAfter == 0 || active.NotAfter > now) &&
			slices.ContainsFunc(trusted, func(role controlstreams.RoleIdentity) bool {
				return role.SPIFFESAN == active.SPIFFESAN && (role.NotAfter == 0 || role.NotAfter > now)
			})
	})
}

func sameBindings(expected map[string]core.Storage, actual []core.StorageBinding) bool {
	if len(expected) != len(actual) {
		return false
	}
	for _, binding := range actual {
		a, found := expected[binding.ID]
		b := binding.Storage
		if !found || a.Endpoint != b.Endpoint || a.Bucket != b.Bucket || a.Region != b.Region ||
			a.ReadinessSHA256 != b.ReadinessSHA256 || !slices.Equal(a.Addresses, b.Addresses) {
			return false
		}
		// Credential/CA locations belong to each host; matching path strings
		// cannot establish their bytes, trust or backend permissions.
	}
	return true
}

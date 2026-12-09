// Package imagespec defines immutable image preparation and runtime contracts.
// It contains no instance ownership, credentials, execution state or transport.
package imagespec

const (
	AgentMode       = "agent"
	ApplicationMode = "application"
)

// Profile is the fixed runtime geometry represented by a Full template.
type Profile struct {
	CPUCount   int `json:"cpuCount"`
	MemoryMB   int `json:"memoryMB"`
	DiskSizeMB int `json:"diskSizeMB"`
}

// Probe checks application readiness, not merely the platform agent's health.
// Kind is "http" (guest loopback, 2xx only) or "command" (an argv, exit zero).
type Probe struct {
	Kind           string   `json:"kind"`
	Port           int      `json:"port,omitempty"`
	Path           string   `json:"path,omitempty"`
	Command        []string `json:"command,omitempty"`
	TimeoutSeconds int      `json:"timeoutSeconds,omitempty"`
}

// ImageConfig preserves source OCI configuration independently of SDK defaults.
type ImageConfig struct {
	Env        []string `json:"env,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	User       string   `json:"user,omitempty"`
	WorkingDir string   `json:"workingDir,omitempty"`
}

type ImageIdentity struct {
	Reference string      `json:"reference"`
	Digest    string      `json:"digest"`
	Config    ImageConfig `json:"config"`
}

// RuntimePlan is frozen at publication. Only fresh provisioning launches it;
// snapshot restore resumes captured processes instead of starting them again.
type RuntimePlan struct {
	Mode       string   `json:"mode"`
	Command    []string `json:"command,omitempty"`
	User       string   `json:"user,omitempty"`
	WorkingDir string   `json:"workingDir,omitempty"`
	Readiness  *Probe   `json:"readiness,omitempty"`
}

type Archive struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type RuntimeIdentity struct {
	EngineSHA256   string `json:"engineSHA256"`
	FirmwareSHA256 string `json:"firmwareSHA256"`
	EnvdSHA256     string `json:"envdSHA256"`
	Architecture   string `json:"architecture"`
}

type Capabilities struct {
	ProcessEnvironment                  string `json:"processEnvironment"`
	StorageBootstrap                    string `json:"storageBootstrap"`
	AuthenticatedEmptyTransactionStatus int    `json:"authenticatedEmptyTransactionStatus"`
	ProbeVMRemoved                      bool   `json:"probeVMRemoved"`
	CapturedTemplateInitialized         bool   `json:"capturedTemplateInitialized"`
}

// Manifest v2 binds the source image and launch semantics to a prepared release.
// Previously published v1 records have no Image/Launch and retain agent semantics.
type Manifest struct {
	Version      int             `json:"version"`
	Template     string          `json:"template"`
	TemplateID   string          `json:"templateID,omitempty"`
	SnapshotID   string          `json:"snapshotID"`
	Archive      Archive         `json:"archive"`
	Runtime      RuntimeIdentity `json:"runtime"`
	Profile      Profile         `json:"profile"`
	Capabilities Capabilities    `json:"capabilities"`
	Image        *ImageIdentity  `json:"image,omitempty"`
	Launch       *RuntimePlan    `json:"launch,omitempty"`
}

// Release is a controller-owned immutable publication, not a running sandbox.
// Directory is private local material and must not be exposed in public results.
type Release struct {
	TemplateID     string   `json:"templateID"`
	ManifestSHA256 string   `json:"manifestSHA256"`
	Manifest       Manifest `json:"manifest"`
	Directory      string   `json:"-"`
}

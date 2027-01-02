// Package templatebuild builds immutable Firecracker templates and publishes
// verified bundles for execution nodes.
package templatebuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var (
	ErrInvalidSpec     = errors.New("invalid template build specification")
	ErrNotFound        = errors.New("template or build not found")
	ErrConflict        = errors.New("template ID or alias already in use")
	ErrBuildInProgress = errors.New("template build in progress")
	ErrBuildFailed     = errors.New("template build failed")
	ErrNotReady        = errors.New("template is not ready")
	ErrDeleting        = errors.New("template deletion in progress")
	ErrTemplateInUse   = errors.New("template in use")
	ErrDisabled        = errors.New("template builds disabled")
)

const (
	StatusBuilding = "building"
	StatusReady    = "ready"
	StatusError    = "error"
	StatusDeleting = "deleting"
)

const (
	DefaultTemplateLeaseHeartbeat = 30 * time.Second
	DefaultTemplateLeaseStaleTTL  = 2 * time.Minute
)

// MetadataReader exposes the shared namespace, including unpublished reservations.
type MetadataReader interface {
	LookupTemplate(ctx context.Context, name string) (BuildRecord, error)
	ListManagedTemplates(context.Context) ([]BuildRecord, error)
}

// TemplateRemoval is replayable work for an exact deleted build, not a
// request to remove whichever build now owns the public template ID.
type TemplateRemoval struct {
	TemplateID string
	BuildID    string
}

// MetadataStore fences mutations by the canonical template and build IDs.
// BeginTemplateDelete returns the previous record for removal or rollback.
type MetadataStore interface {
	MetadataReader
	ReserveTemplate(context.Context, BuildRecord) error
	HeartbeatTemplate(ctx context.Context, templateID, buildID, status string, now time.Time) error
	FailStaleTemplateBuild(ctx context.Context, templateID, buildID string, staleBefore, now time.Time) (bool, error)
	UpdateTemplateBuild(context.Context, BuildRecord) error
	BeginTemplateDelete(ctx context.Context, templateID string) (BuildRecord, error)
	AbortTemplateDelete(context.Context, BuildRecord) error
	CompleteTemplateDelete(context.Context, BuildRecord) error
}

type StoreConfig struct {
	LocalDir string                  `json:"localDir,omitempty"`
	S3       *checkpointstore.Config `json:"s3,omitempty"`
	Prefix   string                  `json:"prefix,omitempty"`
}

type FirecrackerBuildConfig struct {
	Helper            string                     `json:"helper"`
	Envd              string                     `json:"envd"`
	Source            string                     `json:"source"`
	BaseImageDiskPath string                     `json:"baseImageDiskPath,omitempty"`
	BaseStoreDir      string                     `json:"baseStoreDir,omitempty"`
	ContainerRuntime  string                     `json:"containerRuntime,omitempty"`
	OCI               *OCIRegistryConfig         `json:"oci,omitempty"`
	SlotMin           int                        `json:"slotMin,omitempty"`
	SlotMax           int                        `json:"slotMax,omitempty"`
	Group             string                     `json:"group,omitempty"`
	VolumeSlots       int                        `json:"volumeSlots,omitempty"`
	Balloon           *firecracker.BalloonConfig `json:"balloon,omitempty"`
	Vsock             bool                       `json:"vsock,omitempty"`
	autoSlots         bool                       // resolve the high end against the actual jail at startup
}

type Config struct {
	Enabled             bool                     `json:"enabled"`
	Backend             string                   `json:"backend"`           // firecracker or remote
	WorkDir             string                   `json:"workDir,omitempty"` // optional for remote
	Store               StoreConfig              `json:"store"`
	OCI                 *OCIRegistryConfig       `json:"oci,omitempty"`
	Firecracker         *FirecrackerBuildConfig  `json:"firecracker,omitempty"`
	Remote              *RemoteBuilderPoolConfig `json:"remote,omitempty"`
	MaxConcurrentBuilds int                      `json:"maxConcurrentBuilds,omitempty"`
	BuildTimeoutSeconds int                      `json:"buildTimeoutSeconds,omitempty"`
	MaxDockerfileBytes  int                      `json:"maxDockerfileBytes,omitempty"`
	DefaultCPUCount     int                      `json:"defaultCPUCount,omitempty"`
	DefaultMemoryMB     int                      `json:"defaultMemoryMB,omitempty"`
	DefaultDiskSizeMB   int                      `json:"defaultDiskSizeMB,omitempty"`
	MaxCPUCount         int                      `json:"maxCPUCount,omitempty"`
	MaxMemoryMB         int                      `json:"maxMemoryMB,omitempty"`
	MaxDiskSizeMB       int                      `json:"maxDiskSizeMB,omitempty"`
	AutoSyncNodes       *bool                    `json:"autoSyncNodes,omitempty"`
	Builder             Builder                  `json:"-"` // Explicit Go injection, never a wire option.
	HeartbeatInterval   time.Duration            `json:"-"`
	Clock               func() time.Time         `json:"-"`
}

type BuildSpec struct {
	TemplateID       string            `json:"templateID"`
	Alias            string            `json:"alias,omitempty"`
	Preset           string            `json:"preset,omitempty"`
	BaseImage        string            `json:"baseImage,omitempty"`
	Dockerfile       string            `json:"dockerfile,omitempty"`
	BuildArgs        map[string]string `json:"buildArgs,omitempty"`
	HasBuildArgs     bool              `json:"hasBuildArgs,omitempty"`
	HasDockerfile    bool              `json:"hasDockerfile,omitempty"`
	DockerfileSHA256 string            `json:"dockerfileSHA256,omitempty"`
	CPUCount         int               `json:"cpuCount,omitempty"`
	MemoryMB         int               `json:"memoryMB,omitempty"`
	DiskSizeMB       int               `json:"diskSizeMB,omitempty"`
	ShmMiB           int               `json:"shmMiB,omitempty"`
	ChromiumFlags    []string          `json:"chromiumFlags,omitempty"`
	StartCmd         string            `json:"startCmd,omitempty"`
	ReadyCmd         string            `json:"readyCmd,omitempty"`
	WithS3FS         bool              `json:"withS3FS,omitempty"`
	Tags             []string          `json:"tags,omitempty"`
}

// IsPureOCI works on both execution inputs and metadata without recipe bodies.
func (s BuildSpec) IsPureOCI() bool {
	return s.BaseImage != "" && s.Preset == "" && !s.HasBuildArgs && len(s.BuildArgs) == 0 &&
		!s.HasDockerfile && s.Dockerfile == "" && !s.WithS3FS && s.StartCmd == "" && s.ReadyCmd == ""
}

// SanitizeRecord projects execution inputs onto immutable build metadata.
// A summary may already have shed the body; never lose evidence of either input.
func SanitizeRecord(rec BuildRecord) BuildRecord {
	s := &rec.Spec
	if len(s.BuildArgs) != 0 && (rec.Error != "" || len(rec.Logs) != 0 || len(rec.SyncErrors) != 0) {
		redact := newBuildArgRedactor(s.BuildArgs)
		rec.Error = redact.replace(rec.Error)
		rec.Logs = redact.replaceLogs(rec.Logs)
		rec.SyncErrors = redact.replaceMap(rec.SyncErrors)
	}
	s.HasBuildArgs = s.HasBuildArgs || len(s.BuildArgs) != 0
	s.BuildArgs = nil
	if s.Dockerfile != "" && s.DockerfileSHA256 == "" {
		digest := sha256.Sum256([]byte(s.Dockerfile))
		s.DockerfileSHA256 = hex.EncodeToString(digest[:])
	}
	s.HasDockerfile = s.HasDockerfile || s.DockerfileSHA256 != ""
	return rec
}

type BuildRequest struct {
	Spec    BuildSpec
	BuildID string
	OutDir  string
}

// PublishedBuilder builds and publishes to the shared artifact store without
// sending the bundle through the controller.
type PublishedBuilder interface {
	BuildAndPublish(ctx context.Context, req BuildRequest, logf func(string)) (BundleManifest, error)
}

type BuildArtifact struct {
	Dir      string
	Manifest fctemplate.Manifest
}

// BuildRecord is a point-in-time view. LogOffset is the absolute index of
// Logs[0], including any lines already evicted from the bounded history.
type BuildRecord struct {
	Spec           BuildSpec
	BuildID        string
	Status         string
	Error          string
	ManifestSHA256 string
	BundleSHA256   string
	BundleBytes    int64
	Logs           []string
	LogTimes       []time.Time
	LogOffset      int
	SyncedNodes    []string
	SyncErrors     map[string]string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	FinishedAt     time.Time
}

// Equal compares all published fields, including file order and the creation instant.
func (m BundleManifest) Equal(other BundleManifest) bool {
	return m.Schema == other.Schema && m.TemplateID == other.TemplateID && m.BuildID == other.BuildID &&
		m.ManifestSHA256 == other.ManifestSHA256 && m.CreatedAt.Equal(other.CreatedAt) &&
		m.Profile == other.Profile && m.TemplateManifest == other.TemplateManifest &&
		slices.Equal(m.Files, other.Files) && m.BundleBytes == other.BundleBytes && m.BundleSHA256 == other.BundleSHA256
}

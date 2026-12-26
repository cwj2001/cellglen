// Package checkpointstore publishes private full and incremental native archives.
// A receipt is public-safe; the archive, fork specification and manifest are not.
// Only a committed manifest constitutes publication. No native actions occur here.
package checkpointstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/minio/minio-go/v7"
)

// Config is host-only operator configuration, never guest business storage.
// Static auth uses an owned single-link 0600 JSON CredentialsFile.
// IAM auth uses an EC2 instance role or STS with an IRSA web identity token.
// CAFile is a non-writable single-link PEM certificate (0644/0600, caller or root owned).
// Endpoint must be HTTPS by default (TLS 1.2+); setting AllowInsecureHTTP permits
// explicit plaintext HTTP endpoints without CAFile while retaining host pinning.
// Addresses optionally pins numeric destination IPs; TLS still verifies Endpoint's
// hostname. MaxArchiveBytes is required.
type Config struct {
	Endpoint, Bucket, Region, Prefix, CredentialsFile, CAFile string
	AuthMode                                                  string `json:"authMode,omitempty"`
	RoleARN                                                   string `json:"roleArn,omitempty"`
	WebIdentityTokenFile                                      string `json:"webIdentityTokenFile,omitempty"`
	Addresses                                                 []string
	MaxArchiveBytes                                           int64
	// PreallocateMaterializedArchive allocates the verified archive length plus
	// its one-byte overflow check before download, without changing logical size.
	// Unsupported filesystems fail closed. This covers only the transport file,
	// not aggregate disk headroom, journal capacity, or native expansion.
	PreallocateMaterializedArchive bool
	// AllowInsecureHTTP explicitly opts in to plaintext http:// S3/MinIO endpoints
	// (default false: HTTPS required). Emits a startup warning and forbids CAFile.
	AllowInsecureHTTP bool `json:"allowInsecureHttp,omitempty"`
	// ParallelZstdWorkers selects automatic archive compression (0), a single
	// stream (1), or independent frames compressed by 2–64 workers.
	ParallelZstdWorkers int `json:"parallelZstdWorkers,omitempty"`
}

type RuntimeIdentity struct {
	Architecture    string `json:"architecture"`
	Format          string `json:"format"`
	EngineSHA256    string `json:"engineSHA256"`
	FirmwareSHA256  string `json:"firmwareSHA256"`
	EnvdSHA256      string `json:"envdSHA256"`
	CPUCount        int    `json:"cpuCount"`
	MemoryMB        int    `json:"memoryMB"`
	DiskSizeMB      int    `json:"diskSizeMB"`
	RAMBytes        int64  `json:"ramBytes"`
	BaseImageSHA256 string `json:"baseImageSHA256,omitempty"`
}

// WorkspaceLeases is the source agent's observation at the capture cut.
// The zero value means no observation, not an empty set of leases.
type WorkspaceLeases string

const (
	WorkspaceFree   WorkspaceLeases = "absent"
	WorkspaceLeased WorkspaceLeases = "present"
)

// ForkSpec serializes captured secrets. Origin is audit identity, not execution
// permission. Version 4 adds immutable egress to the version 3 observation.
type ForkSpec struct {
	SourceID            string                  `json:"sourceID"`
	Origin              core.ExecutionOwner     `json:"origin"`
	AccessToken         string                  `json:"accessToken"`
	StorageBindingID    string                  `json:"storageBindingID"`
	StorageMode         string                  `json:"storageMode,omitempty"`
	Endpoint            string                  `json:"endpoint"`
	Bucket              string                  `json:"bucket"`
	TemplateID          string                  `json:"templateID"`
	Metadata            map[string]string       `json:"metadata"`
	EnvVars             map[string]string       `json:"envVars"`
	Runtime             RuntimeIdentity         `json:"runtime"`
	Version             int                     `json:"version,omitempty"`
	GuestPorts          []int                   `json:"guestPorts,omitempty"`
	EnvdObservation     core.EnvdObservation    `json:"envdObservation,omitzero"`
	Egress              *egress.Captured        `json:"egress,omitempty"`
	WorkspaceLeases     WorkspaceLeases         `json:"-"`
	RequiredLabels      map[string]string       `json:"-"`
	RequiredExpressions []core.LabelRequirement `json:"-"`
}

// Bind lease evidence to the same content digest without opening any of the
// frozen fork codecs to new fields. Version still identifies the inner fork.
type forkFields ForkSpec

type captureSpecV1 struct {
	CaptureVersion  int             `json:"captureVersion"`
	WorkspaceLeases WorkspaceLeases `json:"workspaceLeases"`
	Fork            forkFields      `json:"fork"`
}

// V2 binds the original hard placement separately from guest metadata.
// Absence of a workspace observation is still not proof of an empty workspace.
type captureSpecV2 struct {
	CaptureVersion  int             `json:"captureVersion"`
	WorkspaceLeases WorkspaceLeases `json:"workspaceLeases"`
	Placement       core.Placement  `json:"placement"`
	Fork            forkFields      `json:"fork"`
}

func (s ForkSpec) Placement() core.Placement {
	return core.Placement{Labels: s.RequiredLabels, Expressions: s.RequiredExpressions}
}

func (s ForkSpec) validCaptureMetadata() bool {
	if s.Version != 4 {
		return s.WorkspaceLeases == "" && s.Placement().IsZero()
	}
	return len(s.RequiredLabels)+len(s.RequiredExpressions) <= core.MaxPlacementConstraints &&
		(s.WorkspaceLeases == "" || s.WorkspaceLeases == WorkspaceFree || s.WorkspaceLeases == WorkspaceLeased)
}

// The historical shape is frozen: adding fields to ForkSpec cannot authorize
// those fields in old content-addressed specifications.
type historicalForkSpec struct {
	SourceID         string              `json:"sourceID"`
	Origin           core.ExecutionOwner `json:"origin"`
	AccessToken      string              `json:"accessToken"`
	StorageBindingID string              `json:"storageBindingID"`
	StorageMode      string              `json:"storageMode,omitempty"`
	Endpoint         string              `json:"endpoint"`
	Bucket           string              `json:"bucket"`
	TemplateID       string              `json:"templateID"`
	Metadata         map[string]string   `json:"metadata"`
	EnvVars          map[string]string   `json:"envVars"`
	Runtime          RuntimeIdentity     `json:"runtime"`
	Version          int                 `json:"version,omitempty"`
	GuestPorts       []int               `json:"guestPorts,omitempty"`
}

func (s ForkSpec) MarshalJSON() ([]byte, error) {
	if s.Version < 4 && s.Egress != nil || s.Version == 4 && (s.Egress == nil || egress.ValidateCaptured(*s.Egress) != nil) {
		return nil, ErrCorrupt
	}
	if s.Version < 3 && !s.EnvdObservation.IsZero() || !s.validCaptureMetadata() {
		return nil, ErrCorrupt
	}
	if placement := s.Placement(); !placement.IsZero() {
		return json.Marshal(captureSpecV2{2, s.WorkspaceLeases, placement, forkFields(s)})
	}
	if s.WorkspaceLeases != "" {
		return json.Marshal(captureSpecV1{1, s.WorkspaceLeases, forkFields(s)})
	}
	return json.Marshal(forkFields(s))
}

func forkMembers(data []byte) map[string]json.RawMessage {
	// Select the original schema before decoding its fields. Reject duplicate
	// declarations rather than letting JSON's last-key-wins rule select a codec.
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	members := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil
		}
		if _, duplicate := members[key]; duplicate {
			return nil
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil
		}
		members[key] = raw
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil
	}
	return members
}

func (s *ForkSpec) UnmarshalJSON(data []byte) error {
	members := forkMembers(data)
	var leases WorkspaceLeases
	var placement core.Placement
	if captureVersion, ok := members["captureVersion"]; ok {
		if raw := members["workspaceLeases"]; bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &leases) != nil {
			return ErrCorrupt
		}
		switch string(captureVersion) {
		case "1":
			if len(members) != 3 || leases == "" {
				return ErrCorrupt
			}
		case "2":
			raw := members["placement"]
			if len(members) != 4 || decodeStrict(raw, &placement) != nil || placement.IsZero() {
				return ErrCorrupt
			}
			// Do not allow duplicate or differently cased fields to weaken
			// a constraint during a decode/re-encode of the immutable spec.
			canonical, err := json.Marshal(placement)
			if err != nil || !bytes.Equal(raw, canonical) {
				return ErrCorrupt
			}
		default:
			return ErrCorrupt
		}
		data = members["fork"]
		members = forkMembers(data)
	}
	if members == nil {
		return ErrCorrupt
	}
	version := 0
	if raw, present := members["version"]; present {
		if json.Unmarshal(raw, &version) != nil || version != 2 && version != 3 && version != 4 {
			return ErrCorrupt
		}
	}
	if raw, present := members["egress"]; present {
		if version != 4 {
			return ErrCorrupt
		}
		if _, err := egress.DecodeCaptured(raw); err != nil {
			return ErrCorrupt
		}
	} else if version == 4 {
		return ErrCorrupt
	}
	var decoded ForkSpec
	if version < 3 {
		var old historicalForkSpec
		if decodeStrict(data, &old) != nil {
			return ErrCorrupt
		}
		decoded = ForkSpec{SourceID: old.SourceID, Origin: old.Origin, AccessToken: old.AccessToken, StorageBindingID: old.StorageBindingID, StorageMode: old.StorageMode, Endpoint: old.Endpoint, Bucket: old.Bucket, TemplateID: old.TemplateID, Metadata: old.Metadata, EnvVars: old.EnvVars, Runtime: old.Runtime, Version: old.Version, GuestPorts: old.GuestPorts}
	} else {
		if decodeStrict(data, (*forkFields)(&decoded)) != nil || decoded.Version != version {
			return ErrCorrupt
		}
	}
	decoded.WorkspaceLeases = leases
	decoded.RequiredLabels, decoded.RequiredExpressions = placement.Labels, placement.Expressions
	if !validSpec(decoded) {
		return ErrCorrupt
	}
	*s = decoded
	return nil
}

type Receipt struct {
	Version        int    `json:"version"`
	ID             string `json:"id"`
	ManifestSHA256 string `json:"manifestSHA256"`
}

type ParentRef struct {
	CheckpointID      string `json:"checkpointID"`
	BaseArchiveSHA256 string `json:"baseArchiveSHA256"`
	BaseArchiveBytes  int64  `json:"baseArchiveBytes"`
}

type Descriptor struct {
	ID                 string `json:"id"`
	Version            int    `json:"version,omitempty"`
	ParentCheckpointID string `json:"parentCheckpointID,omitempty"`
	BaseArchiveBytes   int64  `json:"baseArchiveBytes,omitempty"`
	BaseArchiveSHA256  string `json:"baseArchiveSHA256,omitempty"`
	// TemplateID comes from the verified committed fork, not a caller hint.
	TemplateID    string          `json:"templateID"`
	Runtime       RuntimeIdentity `json:"runtime"`
	GuestPorts    []int           `json:"guestPorts,omitempty"`
	ArchiveBytes  int64           `json:"archiveBytes"`
	ArchiveSHA256 string          `json:"archiveSHA256"`
}

// Bundle retains verified content until Close. Go consumers borrow OpenReader.
type Bundle struct {
	archive         *os.File
	archivePath     string
	baseArchive     *os.File
	baseArchivePath string
	incremental     bool
	Spec            ForkSpec
	mu              sync.Mutex
	stage           *os.File
	parent          *os.File
	stageName       string
	closed          bool
	closeErr        error
}

type Store struct {
	client      *minio.Client
	config      Config
	rangeClient RangeObjectClient
}

var (
	ErrInvalid           = errors.New("invalid checkpoint input")
	ErrConflict          = errors.New("checkpoint identity conflicts with committed content")
	ErrPinned            = errors.New("checkpoint is pinned by active remote-hibernated sandbox")
	ErrGCLeaseHeld       = errors.New("checkpoint GC lease is held by another runner")
	ErrNotFound          = errors.New("checkpoint is not published")
	ErrCorrupt           = errors.New("checkpoint content is invalid")
	ErrUnavailable       = errors.New("checkpoint store unavailable; publication may be unknown")
	ErrPrivatePath       = errors.New("checkpoint path is not privately owned")
	ErrArchiveAllocation = errors.New("checkpoint archive allocation failed")
)

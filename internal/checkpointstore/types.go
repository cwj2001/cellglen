// Package checkpointstore publishes private full and incremental native archives.
// A receipt is public-safe; the archive, fork specification and manifest are not.
// Only a committed manifest constitutes publication. No native actions occur here.
package checkpointstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/volumes"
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

// WorkspaceVolumeRef identifies a captured drive slot and its exact object image.
type WorkspaceVolumeRef struct {
	Slot           int    `json:"slot"`
	VolumeID       string `json:"volumeID"`
	MountPath      string `json:"mountPath"`
	ReadOnly       bool   `json:"readOnly,omitempty"`
	ManifestKey    string `json:"manifestKey"`
	ManifestSHA256 string `json:"manifestSHA256"`
	ImageSHA256    string `json:"imageSHA256"`
	SizeBytes      int64  `json:"sizeBytes"`
}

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
	WorkspaceVolumes    []WorkspaceVolumeRef    `json:"-"`
	RequiredLabels      map[string]string       `json:"-"`
	RequiredExpressions []core.LabelRequirement `json:"-"`
	RangeRestore        *RangeRestoreRef        `json:"-"`
}

// RangeRestoreRef binds the optional no-memory archives and authenticated RAM
// index to the private capture. Their keys derive from the manifest's archives.
type RangeRestoreRef struct {
	FormatVersion   int        `json:"formatVersion"`
	MetaArchive     objectRef  `json:"metaArchive"`
	BaseMetaArchive *objectRef `json:"baseMetaArchive,omitempty"`
	RangeObject     objectRef  `json:"rangeObject"`
	IndexSHA256     string     `json:"indexSHA256"`
}

// Equal compares the complete commitment, including an optional base by value.
func (r *RangeRestoreRef) Equal(other *RangeRestoreRef) bool {
	if r == nil || other == nil {
		return r == other
	}
	return r.FormatVersion == other.FormatVersion && r.MetaArchive == other.MetaArchive &&
		r.RangeObject == other.RangeObject && r.IndexSHA256 == other.IndexSHA256 &&
		(r.BaseMetaArchive == other.BaseMetaArchive || r.BaseMetaArchive != nil && other.BaseMetaArchive != nil && *r.BaseMetaArchive == *other.BaseMetaArchive)
}

func (r *RangeRestoreRef) valid() bool {
	return r.FormatVersion == 2 && r.MetaArchive.valid(maxObjectBytes) &&
		(r.BaseMetaArchive == nil || r.BaseMetaArchive.valid(maxObjectBytes)) &&
		r.RangeObject.valid(maxObjectBytes) && r.RangeObject.Bytes >= RangeChunkFooterSize && sha256Hex.MatchString(r.IndexSHA256)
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

// V3 also pins the object images required to restore the captured drives.
type captureSpecV3 struct {
	CaptureVersion   int                  `json:"captureVersion"`
	WorkspaceLeases  WorkspaceLeases      `json:"workspaceLeases"`
	Placement        core.Placement       `json:"placement,omitzero"`
	WorkspaceVolumes []WorkspaceVolumeRef `json:"workspaceVolumes"`
	Fork             forkFields           `json:"fork"`
}

type captureSpecV4 struct {
	CaptureVersion   int                  `json:"captureVersion"`
	WorkspaceLeases  WorkspaceLeases      `json:"workspaceLeases"`
	Placement        core.Placement       `json:"placement,omitzero"`
	WorkspaceVolumes []WorkspaceVolumeRef `json:"workspaceVolumes,omitempty"`
	RangeRestore     *RangeRestoreRef     `json:"rangeRestore"`
	Fork             forkFields           `json:"fork"`
}

func (s ForkSpec) Placement() core.Placement {
	return core.Placement{Labels: s.RequiredLabels, Expressions: s.RequiredExpressions}
}

func (s ForkSpec) validCaptureMetadata() bool {
	if s.RangeRestore != nil && !s.RangeRestore.valid() {
		return false
	}
	if s.Version != 4 {
		return s.WorkspaceLeases == "" && s.Placement().IsZero() && len(s.WorkspaceVolumes) == 0
	}
	if len(s.RequiredLabels)+len(s.RequiredExpressions) > core.MaxPlacementConstraints {
		return false
	}
	if len(s.WorkspaceVolumes) == 0 {
		return s.WorkspaceLeases == "" || s.WorkspaceLeases == WorkspaceFree || s.WorkspaceLeases == WorkspaceLeased
	}
	return s.WorkspaceLeases == WorkspaceLeased && validWorkspaceVolumes(s.WorkspaceVolumes)
}

func validWorkspaceVolumes(refs []WorkspaceVolumeRef) bool {
	if len(refs) > volumes.MaxVolumesPerSandbox {
		return false
	}
	var mounts [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	lastSlot := -1
	for i, ref := range refs {
		if ref.Slot <= lastSlot || ref.Slot >= len(mounts) || ref.MountPath == "" ||
			!sha256Hex.MatchString(ref.ManifestSHA256) || !sha256Hex.MatchString(ref.ImageSHA256) ||
			ref.SizeBytes <= 0 || ref.SizeBytes%(1<<20) != 0 || volumes.ValidateSizeMiB(ref.SizeBytes>>20) != nil ||
			!validWorkspaceManifestKey(ref.ManifestKey, ref.VolumeID) {
			return false
		}
		lastSlot = ref.Slot
		mounts[i] = volumes.VolumeMountSpec{VolumeID: ref.VolumeID, MountPath: ref.MountPath, ReadOnly: ref.ReadOnly}
	}
	_, err := volumes.ValidateVolumeMounts(mounts[:len(refs)])
	return err == nil
}

var workspaceManifestName = regexp.MustCompile(`^[0-9]{20}-[0-9]{20}\.json$`)

func validWorkspaceManifestKey(key, volumeID string) bool {
	if len(key) > 512 || !utf8.ValidString(key) || strings.HasPrefix(key, "/") || strings.Contains(key, "..") ||
		strings.ContainsRune(key, '\\') || strings.ContainsFunc(key, unicode.IsControl) || path.Clean(key) != key {
		return false
	}
	dir, name := path.Split(key)
	suffix := "volumes/" + volumeID + "/manifests/"
	return (dir == suffix || strings.HasSuffix(dir, "/"+suffix)) && workspaceManifestName.MatchString(name)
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
	placement := s.Placement()
	if s.RangeRestore != nil {
		return json.Marshal(captureSpecV4{4, s.WorkspaceLeases, placement, s.WorkspaceVolumes, s.RangeRestore, forkFields(s)})
	}
	if len(s.WorkspaceVolumes) != 0 {
		return json.Marshal(captureSpecV3{3, s.WorkspaceLeases, placement, s.WorkspaceVolumes, forkFields(s)})
	}
	if !placement.IsZero() {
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

// A weaker spelling, a duplicate field, or an explicit omitted value must
// not become new immutable metadata after decode and re-encode.
func decodeCanonicalCaptureField(raw json.RawMessage, target any) bool {
	if decodeStrict(raw, target) != nil {
		return false
	}
	canonical, err := json.Marshal(target)
	return err == nil && bytes.Equal(raw, canonical)
}

func (s *ForkSpec) UnmarshalJSON(data []byte) error {
	members := forkMembers(data)
	var leases WorkspaceLeases
	var placement core.Placement
	var refs []WorkspaceVolumeRef
	var restore *RangeRestoreRef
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
			if len(members) != 4 || !decodeCanonicalCaptureField(members["placement"], &placement) || placement.IsZero() {
				return ErrCorrupt
			}
		case "3", "4":
			fields := 3 // captureVersion, workspaceLeases, fork
			if string(captureVersion) == "4" {
				if !decodeCanonicalCaptureField(members["rangeRestore"], &restore) || restore == nil {
					return ErrCorrupt
				}
				fields++
			}
			if raw, present := members["placement"]; present {
				if !decodeCanonicalCaptureField(raw, &placement) || placement.IsZero() {
					return ErrCorrupt
				}
				fields++
			}
			if raw, present := members["workspaceVolumes"]; present || restore == nil {
				if !decodeCanonicalCaptureField(raw, &refs) || len(refs) == 0 {
					return ErrCorrupt
				}
				fields++
			}
			if len(members) != fields {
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
	decoded.WorkspaceVolumes = refs
	decoded.RangeRestore = restore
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

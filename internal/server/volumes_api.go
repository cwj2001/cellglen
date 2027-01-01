package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/volumes"
)

// VolumesConfig enables persistent workspace volumes.
type VolumesConfig struct {
	Enabled bool `json:"enabled"`
	// Backend selects image storage: "local" (default) or "object" (uses cfg.CheckpointStore's S3/MinIO bucket).
	Backend string `json:"backend,omitempty"`
	// ObjectSweep enables bounded cleanup in an exclusive, fully upgraded object prefix.
	ObjectSweep bool `json:"objectSweep,omitempty"`
}

type volumeAttachments []nodeagent.VolumeAttachmentRequest

func (v *volumeAttachments) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var specs []nodeagent.VolumeAttachmentRequest
	if err := dec.Decode(&specs); err != nil {
		return err
	}
	if _, err := nodeagent.ValidateVolumeMounts(specs); err != nil {
		return err
	}
	*v = specs
	return nil
}

type volumeAPI struct {
	manager *volumes.Manager
	store   volumes.Store
}

func openVolumes(ctx context.Context, cfg *Config, clusterStore *store.Store) (*volumeAPI, error) {
	if cfg.Volumes == nil || !cfg.Volumes.Enabled {
		return nil, nil
	}
	driver, err := openVolumeDriver(cfg)
	if err != nil {
		return nil, err
	}
	catalog, err := openVolumeStore(ctx, cfg, clusterStore)
	if err != nil {
		return nil, err
	}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver, ObjectSweep: cfg.Volumes.ObjectSweep})
	if err != nil {
		catalog.Close()
		return nil, err
	}
	return &volumeAPI{manager: manager, store: catalog}, nil
}

func openVolumeDriver(cfg *Config) (volumes.Driver, error) {
	if cfg.PostgresDSNFile != "" && cfg.Volumes.Backend != "object" {
		return nil, errors.New(`postgres volume catalog requires volumes.backend "object" for shared volume image storage`)
	}
	switch cfg.Volumes.Backend {
	case "", "local":
		return volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: cfg.DataDir})
	case "object":
		if cfg.CheckpointStore == nil {
			return nil, errors.New("object volume backend requires checkpointStore")
		}
		st, err := checkpointstore.Open(*cfg.CheckpointStore)
		if err != nil {
			return nil, err
		}
		rc, ok := st.RangeClient().(checkpointstore.MinIORangeObjectClient)
		if !ok {
			return nil, errors.New("checkpointStore does not provide a MinIO client")
		}
		client, err := volumes.NewMinIOObjectClient(rc.Client, rc.Bucket)
		if err != nil {
			return nil, err
		}
		return volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{
			Client: client, Prefix: path.Join(cfg.CheckpointStore.Prefix, "volume-store"), ScratchDir: cfg.DataDir,
		})
	default:
		return nil, fmt.Errorf("unknown volume backend %q", cfg.Volumes.Backend)
	}
}

func openVolumeStore(ctx context.Context, cfg *Config, clusterStore *store.Store) (volumes.Store, error) {
	sqlitePath := filepath.Join(cfg.DataDir, "volumes.sqlite")
	if cfg.PostgresDSNFile == "" {
		return volumes.OpenSQLiteStore(ctx, sqlitePath)
	}
	if _, err := os.Lstat(sqlitePath); err == nil {
		legacy, err := volumes.OpenSQLiteStore(ctx, sqlitePath)
		if err != nil {
			return nil, err
		}
		hasData, err := legacy.HasData(ctx)
		legacy.Close()
		if err != nil {
			return nil, err
		}
		if hasData {
			return nil, errors.New("unmigrated local volumes.sqlite exists in dataDir with volumes or leases; migrate or remove local volumes before switching to PostgreSQL")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if clusterStore != nil {
		if db := clusterStore.PostgresDB(); db != nil {
			return volumes.NewPostgresStore(ctx, db, clusterStore.DefaultStatementTimeoutInjected())
		}
	}
	pg, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
	if err != nil {
		return nil, err
	}
	schema, err := store.NormalizeSchemaName(cfg.PostgresSchema)
	if err != nil {
		return nil, err
	}
	pg.RuntimeParams["search_path"] = `"` + schema + `"`
	db := store.OpenRotatingDB(pg, cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
	store.ConfigurePostgresPool(db, 8, 2)
	return volumes.OpenPostgresStore(ctx, db, defaultStatementTimeoutInjected)
}

func (s *Server) registerVolumeRoutes(mux *http.ServeMux) {
	s.registerInternalVolumeRoutes(mux)
	if s.volumes != nil {
		mux.HandleFunc("POST /v2/volumes", s.writeAPI(s.volumes.create))
		mux.HandleFunc("GET /v2/volumes", s.api(s.volumes.list))
		mux.HandleFunc("GET /v2/volumes/{id}", s.api(s.volumes.get))
		mux.HandleFunc("DELETE /v2/volumes/{id}", s.writeAPI(s.volumes.delete))
	}
	mux.HandleFunc("POST /v1/volumes/{id}/force-detach", s.writeAPI(s.forceDetachVolume))
	mux.HandleFunc("POST /v2/volumes/{id}/force-detach", s.writeAPI(s.forceDetachVolume))
	live := func(next http.HandlerFunc) http.HandlerFunc {
		if s.volumes != nil {
			return next
		}
		return func(w http.ResponseWriter, _ *http.Request) {
			reject(w, http.StatusNotImplemented, "persistent workspace volumes are disabled")
		}
	}
	mux.HandleFunc("POST /v2/sandboxes/{id}/volumes/attach", s.writeAPI(s.traceHandler("volume.attach", live(s.attachSandboxVolume))))
	mux.HandleFunc("POST /v2/sandboxes/{id}/volumes/detach", s.writeAPI(s.traceHandler("volume.detach", live(s.detachSandboxVolume))))
	mux.HandleFunc("GET /v2/sandboxes/{id}/volumes", s.api(live(s.listSandboxVolumes)))
}

func (s *Server) sandboxVolumeService(id string) (nodeagent.LiveVolumeService, error) {
	node, err := s.router.resolve(id)
	if err != nil {
		return nil, err
	}
	service, ok := node.service.(nodeagent.LiveVolumeService)
	if !ok {
		return nil, nodeagent.ErrLiveVolumesUnsupported
	}
	return service, nil
}

func liveVolumeError(w http.ResponseWriter, err error) {
	if code := sandboxFailureCode(core.Instance{}, err); code != "" {
		rejectSandboxFailure(w, code)
		return
	}
	switch {
	case errors.Is(err, nodeagent.ErrNotFound):
		reject(w, http.StatusNotFound, "sandbox not found")
	case errors.Is(err, volumes.ErrAttachmentNotFound):
		reject(w, http.StatusNotFound, "sandbox volume attachment not found")
	case errors.Is(err, nodeagent.ErrConflict), errors.Is(err, volumes.ErrStaleFenceToken), errors.Is(err, volumes.ErrQuotaExceeded):
		reject(w, http.StatusConflict, "sandbox volume operation conflicts with current state")
	case errors.Is(err, nodeagent.ErrLiveVolumesUnsupported):
		reject(w, http.StatusNotImplemented, "live sandbox volumes are not supported by this node")
	default:
		volumeError(w, err)
	}
}

// Disallow duplicate keys and nulls, especially readOnly:null silently
// becoming a writable attachment. The sandbox identity comes only from the URL.
func decodeLiveVolume(w http.ResponseWriter, r *http.Request, attach bool) (nodeagent.VolumeAttachmentRequest, error) {
	var body nodeagent.VolumeAttachmentRequest
	var raw json.RawMessage
	if err := decode(w, r, &raw); err != nil {
		return body, err
	}
	fields, err := decodeStrictJSONObject(raw)
	if err != nil {
		return body, err
	}
	for k, v := range fields {
		if bytes.Equal(v, []byte("null")) {
			return body, volumes.ErrInvalidInput
		}
		switch k {
		case "volumeID", "volumeId":
			if body.VolumeID != "" || json.Unmarshal(v, &body.VolumeID) != nil || volumes.ValidateVolumeID(body.VolumeID) != nil {
				return body, volumes.ErrInvalidInput
			}
		case "readOnly":
			if !attach || json.Unmarshal(v, &body.ReadOnly) != nil {
				return body, volumes.ErrInvalidInput
			}
		case "mountPath":
			if !attach || json.Unmarshal(v, &body.MountPath) != nil {
				return body, volumes.ErrInvalidInput
			}
		default:
			return body, volumes.ErrInvalidInput
		}
	}
	if body.VolumeID == "" {
		return body, volumes.ErrInvalidInput
	}
	return body, nil
}

func (s *Server) attachSandboxVolume(w http.ResponseWriter, r *http.Request) {
	body, err := decodeLiveVolume(w, r, true)
	if err != nil {
		liveVolumeError(w, volumes.ErrInvalidInput)
		return
	}
	if body.MountPath == "" {
		body.MountPath = volumes.DefaultMountPath
	}
	if err := volumes.ValidateMountPath(body.MountPath); err != nil {
		liveVolumeError(w, err)
		return
	}

	id := r.PathValue("id")
	service, err := s.sandboxVolumeService(id)
	if err != nil {
		liveVolumeError(w, err)
		return
	}
	attachment, err := service.AttachSandboxVolume(r.Context(), nodeagent.LiveVolumeAttachRequest{
		SandboxID: id, VolumeID: body.VolumeID, MountPath: body.MountPath, ReadOnly: body.ReadOnly,
	})
	if err != nil {
		liveVolumeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, attachment)
}

func (s *Server) detachSandboxVolume(w http.ResponseWriter, r *http.Request) {
	body, err := decodeLiveVolume(w, r, false)
	if err != nil {
		liveVolumeError(w, volumes.ErrInvalidInput)
		return
	}

	id := r.PathValue("id")
	service, err := s.sandboxVolumeService(id)
	if err == nil {
		err = service.DetachSandboxVolume(r.Context(), nodeagent.LiveVolumeDetachRequest{SandboxID: id, VolumeID: body.VolumeID})
	}
	if err != nil {
		liveVolumeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"detached": true})
}

func (s *Server) listSandboxVolumes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	service, err := s.sandboxVolumeService(id)
	if err != nil {
		liveVolumeError(w, err)
		return
	}
	attachments, err := service.ListSandboxVolumes(r.Context(), id)
	if err != nil {
		liveVolumeError(w, err)
		return
	}
	if attachments == nil {
		attachments = []nodeagent.SandboxVolumeAttachment{}
	}
	writeJSON(w, http.StatusOK, struct {
		Volumes []nodeagent.SandboxVolumeAttachment `json:"volumes"`
	}{Volumes: attachments})
}

func volumeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, volumes.ErrInvalidInput):
		reject(w, 400, "invalid volume request")
	case errors.Is(err, volumes.ErrNotFound):
		reject(w, 404, "volume not found")
	case errors.Is(err, volumes.ErrAlreadyExists), errors.Is(err, volumes.ErrRevisionConflict),
		errors.Is(err, volumes.ErrVolumeInUse), errors.Is(err, volumes.ErrVolumeBusy), errors.Is(err, volumes.ErrUnsupportedState):
		reject(w, 409, "volume already exists, changed or in use")
	default:
		reject(w, 503, "volume service unavailable")
	}
}

const volumeMutationTimeout = 2 * time.Minute

func (v *volumeAPI) create(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), volumeMutationTimeout)
	defer cancel()
	var spec volumes.VolumeSpec
	if decode(w, r, &spec) != nil {
		reject(w, 400, "invalid volume specification")
		return
	}
	vol, err := v.manager.Create(ctx, spec)
	if err != nil {
		volumeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, vol)
}

func (v *volumeAPI) get(w http.ResponseWriter, r *http.Request) {
	vol, err := v.manager.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		volumeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vol)
}

func volumeListOptions(raw string) (volumes.ListOptions, error) {
	var opts volumes.ListOptions
	query, err := url.ParseQuery(raw)
	if err != nil {
		return opts, volumes.ErrInvalidInput
	}
	for key, values := range query {
		if key != "label" && (len(values) != 1 || values[0] == "") {
			return opts, volumes.ErrInvalidInput
		}
		switch key {
		case "limit":
			opts.Limit, err = strconv.Atoi(values[0])
			if err != nil || opts.Limit < 1 {
				return opts, volumes.ErrInvalidInput
			}
		case "cursor":
			opts.Cursor = values[0]
		case "state":
			opts.State = volumes.VolumeState(values[0])
		case "label":
			opts.Labels = make(map[string]string, len(values))
			for _, label := range values {
				k, value, ok := strings.Cut(label, "=")
				if _, duplicate := opts.Labels[k]; !ok || duplicate {
					return opts, volumes.ErrInvalidInput
				}
				opts.Labels[k] = value
			}
		default:
			return opts, volumes.ErrInvalidInput
		}
	}
	return opts, nil
}

func (v *volumeAPI) list(w http.ResponseWriter, r *http.Request) {
	opts, err := volumeListOptions(r.URL.RawQuery)
	if err != nil {
		volumeError(w, err)
		return
	}
	page, err := v.manager.List(r.Context(), opts)
	if err != nil {
		volumeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (v *volumeAPI) delete(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), volumeMutationTimeout)
	defer cancel()
	var revision uint64
	if r.URL.RawQuery != "" {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q) != 1 || len(q["expectedRevision"]) != 1 {
			reject(w, 400, "invalid volume delete query")
			return
		}
		revision, err = strconv.ParseUint(q.Get("expectedRevision"), 10, 64)
		if err != nil || revision == 0 {
			reject(w, 400, "invalid expected revision")
			return
		}
	}
	if err := v.manager.Delete(ctx, r.PathValue("id"), revision); err != nil {
		volumeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// VolumeAttachment describes a writable mount, not an E2B /dataset binding.
type VolumeAttachment struct {
	VolumeID  string `json:"volumeID"`
	MountPath string `json:"mountPath"`
}

func volumePathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func ValidateVolumeAttachments(mounts []VolumeAttachment) error {
	if len(mounts) > 8 {
		return volumes.ErrInvalidInput
	}
	for i, mount := range mounts {
		if err := volumes.ValidateVolumeID(mount.VolumeID); err != nil {
			return err
		}
		if err := volumes.ValidateMountPath(mount.MountPath); err != nil {
			return err
		}
		for _, previous := range mounts[:i] {
			if previous.VolumeID == mount.VolumeID || volumePathsOverlap(previous.MountPath, mount.MountPath) {
				return volumes.ErrInvalidInput
			}
		}
	}
	return nil
}

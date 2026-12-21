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

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/jackc/pgx/v5/stdlib"
)

// VolumesConfig enables persistent workspace volumes.
type VolumesConfig struct {
	Enabled bool `json:"enabled"`
	// Backend selects image storage: "local" (default) or "object" (uses cfg.CheckpointStore's S3/MinIO bucket).
	Backend string `json:"backend,omitempty"`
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

func openVolumes(ctx context.Context, cfg *Config) (*volumeAPI, error) {
	if cfg.Volumes == nil || !cfg.Volumes.Enabled {
		return nil, nil
	}
	driver, err := openVolumeDriver(cfg)
	if err != nil {
		return nil, err
	}
	catalog, err := openVolumeStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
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

func openVolumeStore(ctx context.Context, cfg *Config) (volumes.Store, error) {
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
	pg, err := store.ReadPostgresConfigWithPolicy(cfg.PostgresDSNFile, cfg.PostgresTLSPolicy)
	if err != nil {
		return nil, err
	}
	schema, err := store.NormalizeSchemaName(cfg.PostgresSchema)
	if err != nil {
		return nil, err
	}
	pg.RuntimeParams["search_path"] = `"` + schema + `"`
	db := stdlib.OpenDB(*pg)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	return volumes.OpenPostgresStore(ctx, db)
}

func (s *Server) registerVolumeRoutes(mux *http.ServeMux) {
	if s.volumes == nil {
		return
	}
	mux.HandleFunc("POST /v2/volumes", s.writeAPI(s.volumes.create))
	mux.HandleFunc("GET /v2/volumes", s.api(s.volumes.list))
	mux.HandleFunc("GET /v2/volumes/{id}", s.api(s.volumes.get))
	mux.HandleFunc("DELETE /v2/volumes/{id}", s.writeAPI(s.volumes.delete))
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

func (v *volumeAPI) create(w http.ResponseWriter, r *http.Request) {
	var spec volumes.VolumeSpec
	if decode(w, r, &spec) != nil {
		reject(w, 400, "invalid volume specification")
		return
	}
	vol, err := v.manager.Create(r.Context(), spec)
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
	if err := v.manager.Delete(r.Context(), r.PathValue("id"), revision); err != nil {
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

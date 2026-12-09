package worker

import (
	"encoding/json"
	"errors"
	"path/filepath"
)

// CheckpointImportFence binds one accepted invocation to the existing physical
// pool lease protocol. Version 1 inherits that same flock into IMPORT ONLY;
// reopening the pool after a node crash waits for every potential publisher.
// It is not evidence that a legacy invocation inherited the lease or succeeded.
type CheckpointImportFence struct {
	Version       int    `json:"version"`
	ArtifactID    string `json:"artifactID"`
	PoolUUID      string `json:"poolUUID"`
	NativeHome    string `json:"nativeHome"`
	ArchiveSHA256 string `json:"archiveSHA256"`
	GraphSHA256   string `json:"graphSHA256"`
}

func NewCheckpointImportFence(id, pool, home, archiveSHA256 string, graph CheckpointGraph) (CheckpointImportFence, error) {
	var fence CheckpointImportFence
	if !identifier.MatchString(id) || !poolUUID.MatchString(pool) || !filepath.IsAbs(home) || filepath.Clean(home) != home || !validSHA256(archiveSHA256) || len(graph.Members) == 0 {
		return fence, errors.New("checkpoint import lease identity invalid")
	}
	encoded, err := json.Marshal(graph)
	if err != nil {
		return fence, errors.New("checkpoint import graph identity invalid")
	}
	return CheckpointImportFence{Version: 1, ArtifactID: id, PoolUUID: pool, NativeHome: home, ArchiveSHA256: archiveSHA256, GraphSHA256: digestBytes(encoded)}, nil
}

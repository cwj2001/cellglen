package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"os"
	"path/filepath"
)

func (e *checkpointModel) PrepareCheckpointArchive(_ context.Context, source *os.File, path string, evidence worker.CheckpointCapture, maxArchiveBytes int64) error {
	var archive checkpointModelArchive
	if json.NewDecoder(io.NewSectionReader(source, 0, 1<<20)).Decode(&archive) != nil || archive.Evidence != evidence {
		return errors.New("model export capture identity changed")
	}
	seen := make(map[string]bool)
	for index, member := range archive.Graph.Members {
		if seen[member.ID] {
			return errors.New("duplicate immutable model member")
		}
		seen[member.ID] = true
		name := "ancestor-" + member.ID
		if member.ID == archive.Graph.HeadID {
			name = "capture"
		}
		archive.Graph.Members[index].Name = name
	}
	body, err := json.Marshal(archive)
	if err != nil {
		return err
	}
	if maxArchiveBytes <= 0 || int64(len(body))+1 > maxArchiveBytes {
		return worker.ErrCheckpointArchiveTooLarge
	}
	staged, err := os.CreateTemp(filepath.Dir(path), ".model-alias-")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	_, err = staged.Write(body)
	if err == nil {
		_, err = staged.Write([]byte{'\n'})
	}
	if err == nil {
		err = staged.Sync()
	}
	err = errors.Join(err, staged.Close())
	if err != nil {
		return err
	}
	return os.Rename(staged.Name(), path)
}

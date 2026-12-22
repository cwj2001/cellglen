//go:build !linux

package fctemplate

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"
)

type artifactStamp struct {
	size  int64
	mtime time.Time
}

func statArtifact(f *os.File) (artifactStamp, error) {
	info, err := f.Stat()
	if err != nil {
		return artifactStamp{}, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 {
		return artifactStamp{}, fmt.Errorf("invalid template artifact %s", f.Name())
	}
	return artifactStamp{info.Size(), info.ModTime()}, nil
}

// Size and mtime suffice for the portable before/after check, but not for
// reusing a digest across opens. Require full validation on these platforms.
func (artifactStamp) settle(ctx context.Context) error { return ctx.Err() }
func (artifactStamp) matches(string) bool              { return false }

func nextDataRange(_ io.Seeker, pos, size int64) (int64, int64, error) {
	return pos, size, nil
}

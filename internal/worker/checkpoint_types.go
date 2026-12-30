package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

// CheckpointScopeRemoteUFFD identifies a checkpoint that requires remote RAM.
const CheckpointScopeRemoteUFFD = "remote_uffd"

// CheckpointMember is one immutable capture in a checkpoint graph.
type CheckpointMember struct {
	ID       string `json:"id"`
	Digest   string `json:"digest"`
	Name     string `json:"name"`
	Scope    string `json:"scope"`
	ParentID string `json:"parentID,omitempty"`
}

// CheckpointGraph is the complete set of members an archive carries.
type CheckpointGraph struct {
	HeadID     string             `json:"headID"`
	CapturedAt time.Time          `json:"capturedAt"`
	Members    []CheckpointMember `json:"members"`
}

func (g CheckpointGraph) Head() (CheckpointMember, bool) {
	for _, member := range g.Members {
		if member.ID == g.HeadID {
			return member, true
		}
	}
	return CheckpointMember{}, false
}

// CheckpointCapture binds a local capture reference to its content identity
// and the runtime it can only be restored on.
type CheckpointCapture struct {
	Reference    string                          `json:"reference"`
	NativeID     string                          `json:"nativeID"`
	NativeDigest string                          `json:"nativeDigest"`
	Runtime      checkpointstore.RuntimeIdentity `json:"runtime"`
}

var ErrCheckpointArchiveTooLarge = errors.New("checkpoint archive exceeds output byte limit")

type archiveContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r archiveContextReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

func hostCheckpointArchitecture() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return ""
	}
}

func digestBytes(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

func validSHA256(value string) bool {
	b, e := hex.DecodeString(value)
	return e == nil && len(b) == 32 && strings.ToLower(value) == value
}

// existingPrivateDir proves path is a 0700 directory owned by this process.
func existingPrivateDir(path string) error {
	var s unix.Stat_t
	if unix.Lstat(path, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR || s.Mode&0777 != 0700 || s.Uid != uint32(os.Geteuid()) {
		return errors.New("private directory must be owned and mode 0700")
	}
	return nil
}

package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

var executionEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// ExecutionRouteTag is a locator, never an authorization decision. Directories
// must reject collisions between distinct full owners.
func ExecutionRouteTag(nodeID, incarnation, clusterID string) string {
	h := sha256.Sum256([]byte(nodeID + "\x00" + incarnation + "\x00" + clusterID))
	return executionEncoding.EncodeToString(h[:])[:7]
}
func NewExecutionID(tag string, snapshot bool) (string, error) {
	if !validExecutionTag(tag) {
		return "", errExecutionTag{}
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return formatExecutionID(tag, snapshot, b[:]), nil
}

// ExecutionIDForOperation keeps an accepted logical operation on one subject,
// including when its admission commit returned an ambiguous result.
func ExecutionIDForOperation(tag string, snapshot bool, operation string) (string, error) {
	if !validExecutionTag(tag) {
		return "", errExecutionTag{}
	}
	if operation == "" {
		return "", errExecutionOperation{}
	}
	identity := sha256.Sum256([]byte(operation))
	return formatExecutionID(tag, snapshot, identity[:16]), nil
}

func validExecutionTag(tag string) bool {
	return len(tag) == 7 && strings.IndexFunc(tag, func(r rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz234567", r) }) < 0
}

func formatExecutionID(tag string, snapshot bool, identity []byte) string {
	prefix := "s"
	if snapshot {
		prefix = "p"
	}
	return prefix + tag + "-" + executionEncoding.EncodeToString(identity)
}
func ExecutionIDTag(id string) (string, bool) {
	if len(id) != 35 || (id[0] != 's' && id[0] != 'p') || id[8] != '-' {
		return "", false
	}
	if strings.IndexFunc(id[1:8]+id[9:], func(r rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz234567", r) }) >= 0 {
		return "", false
	}
	b, err := executionEncoding.DecodeString(id[9:])
	if err != nil || len(b) != 16 || executionEncoding.EncodeToString(b) != id[9:] {
		return "", false
	}
	return id[1:8], true
}

// IsSnapshotID reports whether id is a valid CellGlen snapshot execution ID.
func IsSnapshotID(id string) bool {
	_, ok := ExecutionIDTag(id)
	return ok && id[0] == 'p'
}

type errExecutionTag struct{}

func (errExecutionTag) Error() string { return "invalid execution route tag" }

type errExecutionOperation struct{}

func (errExecutionOperation) Error() string { return "execution operation identity required" }

package cli

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type operation struct {
	Version             int    `json:"version"`
	CLIOperationID      string `json:"cliOperationId"`
	Command             string `json:"command"`
	ClusterID           string `json:"clusterId"`
	ManagementOrigin    string `json:"managementOrigin"`
	DataOrigin          string `json:"dataOrigin"`
	Method              string `json:"method"`
	Path                string `json:"path"`
	Body                []byte `json:"body,omitempty"`
	BodySHA256          string `json:"bodySHA256"`
	ProtocolOperationID string `json:"protocolOperationId,omitempty"`
	SandboxID           string `json:"sandboxID,omitempty"`
	Username            string `json:"username,omitempty"`
	Input               []byte `json:"input,omitempty"`
	ProcessPID          uint32 `json:"processPID,omitempty"`
	State               string `json:"state"`
	HTTPStatus          int    `json:"httpStatus,omitempty"`
	Result              any    `json:"result,omitempty"`
}
type handle struct {
	Version          int    `json:"version"`
	ClusterID        string `json:"clusterId"`
	ManagementOrigin string `json:"managementOrigin"`
	DataOrigin       string `json:"dataOrigin"`
	SandboxID        string `json:"sandboxID"`
	Token            string `json:"envdAccessToken"`
}

func randomID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(b[:]), nil
}
func statePath(kind, name string) (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		h, e := os.UserHomeDir()
		if e != nil {
			return "", e
		}
		base = filepath.Join(h, ".local", "state")
	}
	dir := filepath.Join(base, "cellglen", kind)
	if !filepath.IsAbs(dir) {
		return "", errInput
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	return filepath.Join(dir, name), nil
}
func validatePrivateNewPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errInput
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errInput
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (s.Uid != 0 && s.Uid != uint32(os.Geteuid())) || (st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0) {
			return errInput
		}
		if dir == filepath.Dir(path) && (s.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != 0700) {
			return errInput
		}
		if dir == "/" {
			break
		}
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return errInput
	}
	return nil
}
func newPrivate(path string) (*os.File, error) {
	if e := validatePrivateNewPath(path); e != nil {
		return nil, e
	}
	fd, e := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, errInput
	}
	f := os.NewFile(uintptr(fd), "private output")
	parent, e := os.Open(filepath.Dir(path))
	if e != nil {
		f.Close()
		return nil, e
	}
	e = parent.Sync()
	parent.Close()
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func savePrivate(path string, value any) error {
	f, e := newPrivate(path)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = json.NewEncoder(f).Encode(value); e != nil {
		return e
	}
	return f.Sync()
}
func newReceipt(op operation, path string) (*os.File, string, error) {
	if path == "" {
		var e error
		path, e = statePath("operations", op.CLIOperationID+".jsonl")
		if e != nil {
			return nil, "", e
		}
	}
	f, e := newPrivate(path)
	if e != nil {
		return nil, "", e
	}
	if e = record(f, op); e != nil {
		f.Close()
		return nil, "", e
	}
	return f, path, nil
}
func record(f *os.File, value any) error {
	if e := json.NewEncoder(f).Encode(value); e != nil {
		return e
	}
	return f.Sync()
}
func loadOperation(path string) (operation, error) {
	var op operation
	b, e := checkedReadLimit(path, true, 8<<20)
	if e != nil {
		return op, e
	}
	scan := bufio.NewScanner(bytes.NewReader(b))
	scan.Buffer(make([]byte, 4096), 8<<20)
	if !scan.Scan() || strictJSON(scan.Bytes(), &op) != nil || op.Version != 1 {
		return op, errInput
	}
	sum := sha256.Sum256(op.Body)
	if op.BodySHA256 != hex.EncodeToString(sum[:]) {
		return op, errInput
	}
	return op, nil
}
func receiptObservations(path string) ([]map[string]any, error) {
	b, e := checkedReadLimit(path, true, 8<<20)
	if e != nil {
		return nil, e
	}
	scan := bufio.NewScanner(bytes.NewReader(b))
	scan.Buffer(make([]byte, 4096), 8<<20)
	var observations []map[string]any
	for scan.Scan() {
		var value map[string]any
		if json.Unmarshal(scan.Bytes(), &value) != nil {
			return nil, errInput
		}
		safe := map[string]any{}
		for _, key := range []string{"state", "status", "httpStatus", "pid", "remoteExitCode", "command", "cliOperationId", "protocolOperationId", "bodySHA256", "sandboxID", "processPID"} {
			if v, ok := value[key]; ok {
				safe[key] = v
			}
		}
		if raw, ok := value["result"].(map[string]any); ok {
			if correlation, valid := descriptorCorrelation(raw); valid {
				for key, value := range correlation {
					safe[key] = value
				}
			}
			for _, key := range []string{"sandboxID", "id", "descriptor", "operationId", "acceptance", "state"} {
				if v, ok := raw[key]; ok {
					safe[key] = v
				}
			}
		}
		observations = append(observations, safe)
	}
	return observations, scan.Err()
}
func saveHandle(p profile, data map[string]any) (string, error) {
	sid, _ := data["sandboxID"].(string)
	token, _ := data["envdAccessToken"].(string)
	if !identifier(sid) || token == "" {
		return "", errInput
	}
	id, e := randomID()
	if e != nil {
		return "", e
	}
	path, e := statePath("handles", sid+"-"+id+".json")
	if e != nil {
		return "", fmt.Errorf("handle persistence: %w", e)
	}
	e = savePrivate(path, handle{1, p.ClusterID, p.ManagementOrigin, p.DataOrigin, sid, token})
	if e != nil {
		return path, fmt.Errorf("handle persistence: %w", e)
	}
	if _, ce := saveCachedHandle(p, sid, token); ce != nil {
		return path, fmt.Errorf("handle cache persistence: %w", ce)
	}
	return path, nil
}
func validHandleToken(token string) bool {
	return token != "" && len(token) <= 4096 && !strings.ContainsAny(token, "\r\n\x00")
}

func loadHandle(path string, p profile, sid string) (handle, error) {
	var h handle
	b, e := privateRead(path)
	if e != nil {
		return h, e
	}
	if strictJSON(b, &h) != nil || h.Version != 1 || h.ClusterID != p.ClusterID || h.ManagementOrigin != p.ManagementOrigin || h.DataOrigin != p.DataOrigin || h.SandboxID != sid || !validHandleToken(h.Token) {
		return h, errInput
	}
	return h, nil
}

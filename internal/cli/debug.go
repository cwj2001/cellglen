package cli

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/buildinfo"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"golang.org/x/sys/unix"
)

const (
	debugRequestTimeout = 2 * time.Second
	debugResponseLimit  = 256 << 10
)

func runDebugBundle(ctx context.Context, args []string, gf globalFlags, out, diag io.Writer) int {
	fs := flags("debug bundle")
	path := fs.String("out", "cellglen-debug-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".tar.gz", "")
	var origin *url.URL
	fs.Func("url", "", func(raw string) error {
		origin = debugOrigin(raw)
		if origin == nil {
			return errInput
		}
		return nil
	})
	if fs.Parse(args) != nil || fs.NArg() != 0 || *path == "" {
		_ = writeDiagError(diag, "invalid_arguments", "usage: cellglen debug bundle [--out PATH] [--url ORIGIN]")
		return 2
	}
	if err := createDebugBundle(*path, func(dst io.Writer) error {
		info, _ := debug.ReadBuildInfo()
		entries := []debugEntry{
			{"version.json", buildinfo.From(info, "cellglen")},
			{"hardware.json", nodeagent.CaptureHardwareFingerprint("")},
			{"cgroup.json", captureDebugCgroup()},
		}
		entries = appendDebugController(ctx, entries, gf, origin)
		return writeDebugArchive(dst, entries)
	}); err != nil {
		_ = writeDiagError(diag, "bundle_failed", "could not create private bundle; choose an unused path without symlinks")
		return 1
	}
	if _, err := fmt.Fprintln(out, *path); err != nil {
		return 1
	}
	return 0
}

// Open each component without following symlinks and keep the parent descriptor
// for both exclusive creation and cleanup, even if its path changes meanwhile.
func createDebugBundle(path string, write func(io.Writer) error) (err error) {
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	dir, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	for part := range strings.SplitSeq(filepath.Dir(path), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(dir, part, dirFlags, 0)
		if err != nil {
			return err
		}
		_ = unix.Close(dir)
		dir = next
	}
	name := filepath.Base(path)
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			err = errors.Join(err, unix.Unlinkat(dir, name, 0))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	return write(file)
}

type debugEntry struct {
	name string
	data any
}

func writeDebugArchive(dst io.Writer, entries []debugEntry) error {
	gz := gzip.NewWriter(dst)
	tw := tar.NewWriter(gz)
	write := func() error {
		for _, entry := range entries {
			b, err := json.Marshal(entry.data)
			if err != nil {
				return err
			}
			if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(b))}); err != nil {
				return err
			}
			if _, err := tw.Write(b); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.Join(write(), tw.Close(), gz.Close())
}

type debugCgroup struct {
	V2          bool     `json:"v2"`
	Controllers []string `json:"controllers,omitempty"`
}

func captureDebugCgroup() debugCgroup {
	f, err := os.Open("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		return debugCgroup{}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return debugCgroup{}
	}
	summary := debugCgroup{V2: true}
	for controller := range strings.FieldsSeq(string(b)) {
		switch controller {
		case "cpu", "cpuset", "memory", "io", "pids", "hugetlb", "rdma", "misc", "dmem":
			summary.Controllers = append(summary.Controllers, controller)
		}
	}
	return summary
}

func debugOrigin(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return nil
	}
	u.Path = ""
	return u
}

type debugNodeSummary struct {
	NodeRef string `json:"nodeRef"`
	nodeRuntimeSummary
}

type debugConfigSummary struct {
	SchemaVersion    int                `json:"schemaVersion"`
	ConfigSource     string             `json:"configSource"`
	ProfileSource    string             `json:"profileSource"`
	ProfileStatus    string             `json:"profileStatus"`
	NodeObservations string             `json:"nodeObservations"`
	Nodes            []debugNodeSummary `json:"nodes,omitempty"`
}

func debugConfigSource(flag, envName, fallback string) string {
	if flag != "" {
		return "flag"
	}
	if os.Getenv(envName) != "" {
		return "env"
	}
	return fallback
}

func appendDebugController(ctx context.Context, entries []debugEntry, gf globalFlags, origin *url.URL) []debugEntry {
	p, profileErr := loadProfile(gf.config, gf.profile)
	summary := debugConfigSummary{
		SchemaVersion:    1,
		ConfigSource:     debugConfigSource(gf.config, "CELLGLEN_CONFIG", "default"),
		ProfileSource:    debugConfigSource(gf.profile, "CELLGLEN_PROFILE", "json"),
		ProfileStatus:    "loaded",
		NodeObservations: notReported,
	}
	if profileErr != nil {
		summary.ProfileStatus = "unavailable"
	}
	entries = append(entries, debugEntry{"effective-config-summary.json", &summary})

	configured := debugOrigin(p.ManagementOrigin)
	if origin == nil {
		origin = configured
		if origin == nil {
			return entries
		}
	}
	var client *http.Client
	var key string
	if profileErr == nil && origin.Scheme == "https" {
		// An explicit origin can reuse trust material, but only the
		// configured management origin can receive its key.
		if configured != nil && *origin == *configured && p.ManagementKeyFile != "" {
			client, key, _ = newClient(p, "management")
		}
		if client == nil {
			client, _, _ = newClient(p, "data")
		}
	} else {
		client = &http.Client{
			Transport: &http.Transport{MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true},
			Timeout:   debugRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if client == nil {
		return entries
	}
	defer closeClient(client)
	client.Timeout = debugRequestTimeout
	base := origin.String()
	// Only the configured HTTPS management origin may receive the operator
	// credential, and only this internal observation request needs it.
	if profileErr == nil && origin.Scheme == "https" && configured != nil && *origin == *configured && p.OperatorTLS.CertFile != "" {
		appendDebugNodeObservations(ctx, p, base, &summary)
	}
	var ready debugReadiness
	if getDebugSnapshot(ctx, client, base+"/readyz?verbose", "", &ready) && ready.Ready != nil {
		entries = append(entries, debugEntry{"readyz.json", ready})
	}
	var events debugEvents
	if getDebugSnapshot(ctx, client, base+"/v2/cluster/events?limit=50", key, &events) && events.NextSinceID != nil {
		for i := range events.Events {
			if !knownDebugEventKind(events.Events[i].Kind) {
				events.Events[i].Kind = "other"
			}
		}
		entries = append(entries, debugEntry{"events.json", events})
	}
	return entries
}

func appendDebugNodeObservations(ctx context.Context, p profile, base string, summary *debugConfigSummary) {
	client, _, err := newClient(p, "role")
	if err != nil {
		return
	}
	defer closeClient(client)
	client.Timeout = debugRequestTimeout
	var nodes []nodeRuntimeView
	status, err := readNodeSummary(ctx, client, base+"/internal/nodes", debugResponseLimit, &nodes)
	if err != nil || status != http.StatusOK || nodes == nil {
		return
	}
	slices.SortFunc(nodes, func(a, b nodeRuntimeView) int { return strings.Compare(a.ID, b.ID) })
	summary.NodeObservations = "reported"
	if len(nodes) == 0 {
		return
	}
	// The reference is stable within a bundle without letting someone
	// recover predictable node IDs by trial hashing.
	var key [32]byte
	rand.Read(key[:])
	mac := hmac.New(sha256.New, key[:])
	var tag [sha256.Size]byte
	summary.Nodes = make([]debugNodeSummary, 0, len(nodes))
	for _, n := range nodes {
		mac.Reset()
		_, _ = mac.Write([]byte(n.ID))
		summary.Nodes = append(summary.Nodes, debugNodeSummary{
			NodeRef: hex.EncodeToString(mac.Sum(tag[:0])[:12]), nodeRuntimeSummary: explainNodeRuntime(n),
		})
	}
}

func getDebugSnapshot(ctx context.Context, client *http.Client, target, key string, dst any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	if key != "" {
		req.Header.Set("X-API-KEY", key)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, debugResponseLimit+1))
	return err == nil && len(b) <= debugResponseLimit && json.Unmarshal(b, dst) == nil
}

// Decode directly into the safe subset: check names and event text can be
// arbitrary, and neither HTTP metadata nor unknown JSON fields is archived.
type debugReadiness struct {
	Ready  *bool `json:"ready"`
	Checks struct {
		Nodes *bool `json:"nodes,omitempty"`
		PG    *bool `json:"pg,omitempty"`
	} `json:"checks"`
}

type debugEvents struct {
	Events []struct {
		ID   uint64    `json:"id"`
		Time time.Time `json:"time"`
		Kind string    `json:"kind"`
	} `json:"events"`
	NextSinceID *uint64 `json:"nextSinceId"`
	HasMore     bool    `json:"hasMore"`
	Truncated   bool    `json:"truncated,omitempty"`
}

func knownDebugEventKind(kind string) bool {
	switch kind {
	case observability.EventNodeRegistered, observability.EventNodeCordoned, observability.EventNodeUncordoned,
		observability.EventNodeDrainStarted, observability.EventNodeDrainCompleted, observability.EventNodeFenced,
		observability.EventSandboxRemoteHibernated, string(observability.EventSandboxTerminated), observability.EventSandboxFailover,
		observability.EventCertReloaded, "sandbox.drain.failed", "sandbox.drain.skipped":
		return true
	}
	return false
}

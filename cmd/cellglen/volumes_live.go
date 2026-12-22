package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/volumes"
	"golang.org/x/sys/unix"
)

const sandboxVolumeHelp = `Usage: cellglen [--config FILE] [--profile NAME] sandbox volumes COMMAND

  attach SANDBOX_ID VOLUME_ID [--mount-path PATH] [--read-only]
  detach SANDBOX_ID VOLUME_ID
  list SANDBOX_ID
`

const (
	sandboxVolumeInputLimit    = 1 << 20
	sandboxVolumeResponseLimit = 4 << 20
)

// isSandboxVolumeCommand lets main route this command without taking over other
// sandbox commands. Both it and the runner accept the original CLI arguments.
func isSandboxVolumeCommand(args []string) bool {
	for _, word := range [...]string{"sandbox", "volumes"} {
		for len(args) > 0 {
			name, _, inline := sandboxVolumeGlobalFlag(args[0])
			if name == "" {
				break
			}
			args = args[1:]
			if !inline && len(args) > 0 {
				args = args[1:]
			}
		}
		if len(args) == 0 || args[0] != word {
			return false
		}
		args = args[1:]
	}
	return true
}

func sandboxVolumeGlobalFlag(arg string) (name, value string, inline bool) {
	if strings.HasPrefix(arg, "-") {
		name, value, inline = strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
		if name == "config" || name == "profile" {
			return name, value, inline
		}
	}
	return "", "", false
}

func runSandboxVolumeCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	fail := func(exit int, message string) int {
		if _, err := fmt.Fprintln(diag, message); err != nil {
			return 1
		}
		return exit
	}
	if len(args) > 64 {
		return fail(2, "invalid_arguments: too many arguments")
	}
	command := make([]string, 0, len(args))
	var configPath, profileName string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			command = append(command, args[i:]...)
			break
		}
		name, value, inline := sandboxVolumeGlobalFlag(args[i])
		if name == "" {
			command = append(command, args[i])
			continue
		}
		if !inline {
			i++
			if i == len(args) {
				return fail(2, "invalid_arguments: --"+name+" requires a value")
			}
			value = args[i]
		}
		if len(value) > sandboxVolumeInputLimit || strings.TrimSpace(value) == "" {
			return fail(2, "invalid_arguments: invalid --"+name+" value")
		}
		if name == "config" {
			configPath = value
		} else {
			profileName = value
		}
	}
	if len(command) >= 2 && command[0] == "sandbox" && command[1] == "volumes" {
		command = command[2:]
	}
	if len(command) == 0 || len(command) == 1 && (command[0] == "help" || command[0] == "--help" || command[0] == "-h") {
		if _, err := io.WriteString(out, sandboxVolumeHelp); err != nil {
			return 1
		}
		return 0
	}
	request, err := parseSandboxVolumeRequest(command)
	if err != nil {
		return fail(2, "invalid_arguments: "+err.Error())
	}
	profile, err := loadSandboxVolumeProfile(configPath, profileName)
	if err != nil {
		return fail(2, "invalid_config: "+err.Error())
	}
	ca, err := readSandboxVolumeFile(profile.CAFile, false)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return fail(2, "invalid_credentials_or_trust: cannot read a valid CA file")
	}
	keyFile, err := readSandboxVolumeFile(profile.ManagementKeyFile, true)
	defer clear(keyFile)
	key := bytes.TrimSpace(keyFile)
	if err != nil || len(key) == 0 || bytes.IndexFunc(key, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return fail(2, "invalid_credentials_or_trust: cannot read a valid private management API key")
	}

	u, _ := url.Parse(profile.ManagementOrigin) // validated by loadSandboxVolumeProfile
	u.Path = request.path
	var body io.Reader
	if request.method == http.MethodPost {
		data, _ := json.Marshal(request.body) // strings and bool only
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, request.method, u.String(), body)
	if err != nil {
		return fail(2, "invalid_arguments: cannot create volume request")
	}
	req.Header.Set("X-API-KEY", string(key))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	timeout := time.Duration(profile.Timeout) * time.Second
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 64 << 10,
			DisableKeepAlives:      true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return fail(8, "request_failed: management HTTPS request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != request.status {
		exit := 5
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			exit = 3
		case resp.StatusCode == http.StatusNotFound:
			exit = 4
		case resp.StatusCode >= 500:
			exit = 8
		}
		return fail(exit, fmt.Sprintf("remote_refusal: HTTP %d", resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, sandboxVolumeResponseLimit+1))
	if err != nil || len(data) > sandboxVolumeResponseLimit {
		return fail(8, "invalid_response: cannot read management response within size limit")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return fail(8, "invalid_response: expected a JSON object from management API")
	}
	if _, err := out.Write(data); err != nil {
		return 1
	}
	if _, err := io.WriteString(out, "\n"); err != nil {
		return 1
	}
	return 0
}

type sandboxVolumeRequest struct {
	method, path string
	status       int
	body         struct {
		VolumeID  string `json:"volumeID"`
		MountPath string `json:"mountPath,omitempty"`
		ReadOnly  bool   `json:"readOnly,omitempty"`
	}
}

func parseSandboxVolumeRequest(args []string) (sandboxVolumeRequest, error) {
	var r sandboxVolumeRequest
	switch args[0] {
	case "attach":
		if len(args) < 3 {
			return r, errors.New("usage: attach SANDBOX_ID VOLUME_ID [--mount-path PATH] [--read-only]")
		}
		fs := flag.NewFlagSet("attach", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Func("mount-path", "", func(path string) error {
			if err := volumes.ValidateMountPath(path); err != nil {
				return err
			}
			r.body.MountPath = path
			return nil
		})
		fs.BoolVar(&r.body.ReadOnly, "read-only", false, "")
		if fs.Parse(args[3:]) != nil || fs.NArg() != 0 {
			return r, errors.New("invalid attach flags; expected --mount-path PATH or --read-only")
		}
		r.method, r.status = http.MethodPost, http.StatusCreated
	case "detach":
		if len(args) != 3 {
			return r, errors.New("usage: detach SANDBOX_ID VOLUME_ID")
		}
		r.method, r.status = http.MethodPost, http.StatusOK
	case "list":
		if len(args) != 2 {
			return r, errors.New("usage: list SANDBOX_ID")
		}
		r.method, r.status = http.MethodGet, http.StatusOK
	default:
		return r, errors.New("expected attach, detach or list; run 'cellglen sandbox volumes --help'")
	}
	if err := volumes.ValidateSandboxID(args[1]); err != nil {
		return r, errors.New("invalid sandbox ID")
	}
	r.path = "/v2/sandboxes/" + args[1] + "/volumes"
	if r.method == http.MethodPost {
		if err := volumes.ValidateVolumeID(args[2]); err != nil {
			return r, errors.New("invalid volume ID")
		}
		r.path += "/" + args[0]
		r.body.VolumeID = args[2]
	}
	return r, nil
}

// The v1 CLI profile helpers in internal/cli are not exported. Keep this
// reader compatible with their wire format and use only management authority.
type sandboxVolumeProfile struct {
	ClusterID         string `json:"clusterId"`
	ManagementOrigin  string `json:"managementOrigin"`
	DataOrigin        string `json:"dataOrigin"`
	CAFile            string `json:"caFile"`
	ManagementKeyFile string `json:"managementKeyFile"`
	OperatorTLS       struct {
		CertFile string `json:"certFile"`
		KeyFile  string `json:"keyFile"`
	} `json:"operatorTLS"`
	Timeout  int `json:"requestTimeoutSeconds"`
	Defaults struct {
		TemplateID string `json:"templateID"`
		Timeout    int    `json:"timeoutSeconds"`
	} `json:"defaults"`
}

func loadSandboxVolumeProfile(configPath, name string) (sandboxVolumeProfile, error) {
	var p sandboxVolumeProfile
	if configPath == "" {
		configPath = os.Getenv("CELLGLEN_CONFIG")
	}
	if configPath == "" {
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return p, errors.New("cannot determine the default config directory")
			}
			base = filepath.Join(home, ".config")
		}
		configPath = filepath.Join(base, "cellglen", "config.json")
	}
	data, err := readSandboxVolumeFile(configPath, false)
	if err != nil {
		return p, errors.New("cannot read client config")
	}
	var f struct {
		Version  int                             `json:"version"`
		Current  string                          `json:"currentProfile"`
		Profiles map[string]sandboxVolumeProfile `json:"profiles"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil || d.Decode(new(any)) != io.EOF || f.Version != 1 || len(f.Profiles) == 0 {
		return p, errors.New("invalid v1 client config")
	}
	for n, q := range f.Profiles {
		if strings.TrimSpace(n) == "" || q.ClusterID == "" ||
			!sandboxVolumeHTTPSOrigin(q.ManagementOrigin) || q.DataOrigin != "" && !sandboxVolumeHTTPSOrigin(q.DataOrigin) ||
			q.Timeout < 0 || q.Timeout > 300 {
			return p, errors.New("invalid management profile fields")
		}
		pair := q.OperatorTLS
		if !filepath.IsAbs(q.CAFile) || q.ManagementKeyFile != "" && !filepath.IsAbs(q.ManagementKeyFile) ||
			(pair.CertFile == "") != (pair.KeyFile == "") || pair.CertFile != "" && (!filepath.IsAbs(pair.CertFile) || !filepath.IsAbs(pair.KeyFile)) {
			return p, errors.New("profile certificate/key paths must be absolute and operator TLS needs both files")
		}
	}
	if name == "" {
		name = os.Getenv("CELLGLEN_PROFILE")
	}
	if name == "" {
		name = f.Current
	}
	p, ok := f.Profiles[name]
	if !ok {
		return p, errors.New("selected profile not found")
	}
	if p.Timeout == 0 {
		p.Timeout = 30
	}
	return p, nil
}

func sandboxVolumeHTTPSOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(origin, "?#") && u.RawPath == "" && (u.Path == "" || u.Path == "/") && u.Opaque == ""
}

var errSandboxVolumeUnsafeFile = errors.New("unsafe profile file")

func readSandboxVolumeFile(path string, private bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errSandboxVolumeUnsafeFile
	}
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parent, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parent) }()
	uid := uint32(os.Geteuid())
	// Walk with held descriptors so a directory replacement cannot redirect the
	// final open to a different ancestor after it was checked.
	for remaining := path[1:]; ; {
		part, rest, more := strings.Cut(remaining, "/")
		var st unix.Stat_t
		if err := unix.Fstat(parent, &st); err != nil {
			return nil, err
		}
		if (st.Uid != uid && st.Uid != 0) || (st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) || (!more && private && (st.Uid != uid || st.Mode&0777 != 0700)) {
			return nil, errSandboxVolumeUnsafeFile
		}
		if more {
			next, err := unix.Openat(parent, part, dirFlags, 0)
			if err != nil {
				return nil, err
			}
			_ = unix.Close(parent)
			parent, remaining = next, rest
			continue
		}
		fd, err := unix.Openat(parent, part, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), part)
		defer f.Close()
		if err := unix.Fstat(fd, &st); err != nil {
			return nil, err
		}
		mode := st.Mode & 0777
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || (st.Uid != uid && (private || st.Uid != 0)) || mode&0022 != 0 || private && mode != 0400 && mode != 0600 || st.Size > sandboxVolumeInputLimit {
			return nil, errSandboxVolumeUnsafeFile
		}
		data, err := io.ReadAll(io.LimitReader(f, sandboxVolumeInputLimit+1))
		if err != nil || len(data) > sandboxVolumeInputLimit {
			clear(data)
			return nil, errSandboxVolumeUnsafeFile
		}
		return data, nil
	}
}

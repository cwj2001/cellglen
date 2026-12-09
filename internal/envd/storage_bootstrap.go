// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	storageBootstrapMaxBody   = 2 << 20
	storageBootstrapMaxOutput = 4096
	defaultStorageDir         = "/run/platform-storage"
	defaultHostsPath          = "/etc/hosts"
)

type storageBootstrapPayload struct {
	Endpoint    string   `json:"endpoint"`
	Bucket      string   `json:"bucket"`
	Region      string   `json:"region"`
	Addresses   []string `json:"addresses"`
	Credentials []byte   `json:"credentials"`
	CA          []byte   `json:"ca"`
}

var (
	s3BucketPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3HostnamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}[A-Za-z0-9]$`)
	s3RegionPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
)

func validateStorageBootstrapPayload(p storageBootstrapPayload) bool {
	if len(p.CA) >= 1<<20 || len(p.Credentials) < 4 || len(p.Credentials) > 8194 || p.Credentials[len(p.Credentials)-1] != '\n' {
		return false
	}
	credParts := bytes.Split(p.Credentials[:len(p.Credentials)-1], []byte{':'})
	if len(credParts) != 2 {
		return false
	}
	for _, part := range credParts {
		if len(part) == 0 || len(part) > 4096 || bytes.ContainsAny(part, ":\r\n\x00") {
			return false
		}
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" ||
		strings.ContainsAny(p.Endpoint, ",\r\n\x00 ") {
		return false
	}
	host := u.Hostname()
	ip, ipErr := netip.ParseAddr(host)
	if host == "" || (!s3HostnamePattern.MatchString(host) && ipErr != nil) || (ipErr == nil && !ip.Is4()) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	if !s3BucketPattern.MatchString(p.Bucket) || strings.Contains(p.Bucket, "..") ||
		strings.Contains(p.Bucket, ".-") || strings.Contains(p.Bucket, "-.") {
		return false
	}
	if _, err := netip.ParseAddr(p.Bucket); err == nil {
		return false
	}
	if !s3RegionPattern.MatchString(p.Region) || len(p.Addresses) == 0 || len(p.Addresses) > 16 {
		return false
	}
	pinned := false
	for _, addr := range p.Addresses {
		if addr == "host" {
			if host != "host.cellglen.internal" || len(p.Addresses) != 1 {
				return false
			}
			continue
		}
		parsed, err := netip.ParseAddr(addr)
		if err != nil || !parsed.Is4() || parsed.IsUnspecified() || parsed.IsMulticast() ||
			parsed == netip.MustParseAddr("255.255.255.255") {
			return false
		}
		if ipErr == nil && parsed == ip {
			pinned = true
		}
	}
	return ipErr != nil || pinned
}

func buildBootstrapHosts(p storageBootstrapPayload, hostsPath string) ([]byte, error) {
	var b strings.Builder
	b.WriteString("127.0.0.1 localhost\n::1 localhost\n")
	if p.Addresses[0] != "host" {
		u, _ := url.Parse(p.Endpoint)
		host := u.Hostname()
		for _, ip := range p.Addresses {
			b.WriteString(ip)
			b.WriteByte(' ')
			b.WriteString(host)
			b.WriteByte('\n')
		}
		return []byte(b.String()), nil
	}
	f, err := os.Open(hostsPath)
	if err != nil {
		return nil, errors.New("guest hosts file unavailable")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(raw) > 64<<10 {
		return nil, errors.New("guest hosts file exceeds size limit")
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, name := range fields[1:] {
			if name == "host.cellglen.internal" {
				ip, err := netip.ParseAddr(fields[0])
				if err != nil {
					return nil, errors.New("invalid host alias address")
				}
				if ip.Is4() {
					b.WriteString(ip.String())
					b.WriteString(" host.cellglen.internal\n")
					found = true
				}
			}
		}
	}
	if !found {
		return nil, errors.New("host.cellglen.internal alias missing from /etc/hosts")
	}
	return []byte(b.String()), nil
}

const storageMountScriptBody = `umask 077
: > /run/platform-storage/s3fs.log
chmod 600 /run/platform-storage/s3fs.log
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
bucket=; IFS= read -r bucket < /run/platform-storage/bucket || test -n "$bucket"
endpoint=; IFS= read -r endpoint < /run/platform-storage/endpoint || test -n "$endpoint"
region=; IFS= read -r region < /run/platform-storage/region || test -n "$region"
/usr/bin/s3fs "$bucket" /dataset -o "url=$endpoint" -o "endpoint=$region" -o use_path_request_style -o passwd_file=/run/platform-storage/passwd -o ro,nodev,nosuid,noexec,allow_other,default_permissions,uid=1000,gid=1000,umask=022 -o ssl_verify_hostname=1 -o connect_timeout=3 -o readwrite_timeout=5 -o retries=1 -o stat_cache_expire=0 -o logfile=/run/platform-storage/s3fs.log >>/run/platform-storage/s3fs.log 2>&1
`

const storageTransactionScript = `echo 0 > /proc/$$/oom_score_adj 2>/dev/null || true
if command -v ionice >/dev/null 2>&1; then ionice -c 0 -n 0 -p $$ 2>/dev/null || true; fi
umask 077
cp /run/platform-storage/hosts /etc/hosts
chmod 644 /etc/hosts
mv /run/platform-storage/passwd.next /run/platform-storage/passwd
/bin/sh -eu /run/platform-storage/mount.sh
trap 'exit 75' EXIT
awk '$2=="/dataset" && $3=="fuse.s3fs" {n++; opts="," $4 ","; if (opts !~ /,ro,/ || opts !~ /,nodev,/ || opts !~ /,nosuid,/ || opts !~ /,noexec,/ || opts !~ /,default_permissions,/) exit 1} END {if(n!=1)exit 1}' /proc/mounts
timeout 12 stat /dataset >/dev/null 2>&1
trap - EXIT
`

func stageStorageBootstrapFiles(storageDir, hostsPath string, p storageBootstrapPayload, expectedUID, expectedGID uint32) error {
	dirFD, err := unix.Open(storageDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("staging directory unavailable")
	}
	dirFile := os.NewFile(uintptr(dirFD), storageDir)
	defer dirFile.Close()

	var dirStat unix.Stat_t
	if err := unix.Fstat(dirFD, &dirStat); err != nil ||
		dirStat.Mode != unix.S_IFDIR|0o700 ||
		dirStat.Uid != expectedUID || dirStat.Gid != expectedGID {
		return errors.New("staging directory ownership or permissions invalid")
	}
	entries, err := dirFile.ReadDir(1)
	if !errors.Is(err, io.EOF) || len(entries) != 0 {
		return errors.New("staging directory is not empty")
	}

	hostsBytes, err := buildBootstrapHosts(p, hostsPath)
	if err != nil {
		return err
	}

	caHeader := "unset CURL_CA_BUNDLE\n"
	if len(p.CA) > 0 {
		caHeader = "export CURL_CA_BUNDLE=/run/platform-storage/ca.pem\n"
	}

	type stagedFile struct {
		name string
		mode uint32
		data []byte
	}
	files := []stagedFile{
		{name: "passwd.next", mode: 0o600, data: p.Credentials},
		{name: "endpoint", mode: 0o600, data: []byte(p.Endpoint)},
		{name: "bucket", mode: 0o600, data: []byte(p.Bucket)},
		{name: "region", mode: 0o600, data: []byte(p.Region)},
		{name: "hosts", mode: 0o600, data: hostsBytes},
		{name: "mount.sh", mode: 0o700, data: []byte(caHeader + storageMountScriptBody)},
	}
	if len(p.CA) > 0 {
		files = append(files, stagedFile{name: "ca.pem", mode: 0o600, data: p.CA})
	}

	var created []string
	cleanupStaged := func() {
		for _, name := range created {
			_ = unix.Unlinkat(dirFD, name, 0)
		}
	}

	for _, sf := range files {
		childFD, err := unix.Openat(dirFD, sf.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, sf.mode)
		if err != nil {
			cleanupStaged()
			return errors.New("cannot create staged storage file")
		}
		created = append(created, sf.name)
		f := os.NewFile(uintptr(childFD), sf.name)
		var st unix.Stat_t
		if err := unix.Fstat(childFD, &st); err != nil ||
			st.Mode != unix.S_IFREG|sf.mode ||
			st.Uid != expectedUID || st.Gid != expectedGID || st.Nlink != 1 {
			_ = f.Close()
			cleanupStaged()
			return errors.New("staged storage file permissions invalid")
		}
		n, wErr := f.Write(sf.data)
		cErr := f.Close()
		if wErr != nil || cErr != nil || n != len(sf.data) {
			cleanupStaged()
			return errors.New("failed writing staged storage file")
		}
	}
	return nil
}

func (s *Server) runStorageBootstrap(ctx context.Context, limit time.Duration) error {
	if s.storageRunner != nil {
		return s.storageRunner(ctx, limit)
	}
	if limit <= 0 || limit > 30*time.Second {
		return errors.New("invalid bootstrap timeout")
	}
	rootUser, err := s.users.lookupUser("root")
	if err != nil {
		return errors.New("root user unavailable")
	}
	procCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	cwd := "/"
	tag := "_system"
	stdinDisabled := false
	req := &StartRequest{
		Process: &ProcessConfig{
			Cmd:      "/bin/sh",
			Args:     []string{"-eu", "-c", storageTransactionScript},
			Cwd:      &cwd,
			ClearEnv: true,
			Envs: map[string]string{
				"PATH":    "/usr/sbin:/usr/bin:/sbin:/bin",
				"HOME":    "/root",
				"USER":    "root",
				"LOGNAME": "root",
			},
		},
		Tag:   &tag,
		Stdin: &stdinDisabled,
	}

	proc, sub, err := s.procs.startProcess(startProcessOpts{
		user:          rootUser,
		defaultDirs:   "/",
		req:           req,
		procCtx:       procCtx,
		procCancel:    cancel,
		ownPgrpCancel: true,
	})
	if err != nil {
		return errors.New("storage bootstrap start failed")
	}
	defer proc.unsubscribe(sub)

	outputBytes := 0
	for {
		ev, ok, err := sub.Next(ctx)
		if err != nil {
			cancel()
			<-proc.doneCh
			return errors.New("storage bootstrap canceled")
		}
		if !ok {
			<-proc.doneCh
			return errors.New("storage bootstrap stream ended unexpectedly")
		}
		if ev.Data != nil {
			outputBytes += len(ev.Data.Stdout) + len(ev.Data.Stderr) + len(ev.Data.PTY)
			if outputBytes > storageBootstrapMaxOutput {
				cancel()
				<-proc.doneCh
				return errors.New("storage bootstrap output exceeded limit")
			}
		}
		if ev.End != nil {
			<-proc.doneCh
			if !ev.End.Exited || ev.End.ExitCode != 0 || ev.End.Error != nil {
				return errors.New("storage bootstrap mount failed")
			}
			return nil
		}
	}
}

func (s *Server) handleStorageBootstrap(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int) {
		writeJSONError(w, status, "storage bootstrap refused")
	}

	token := r.Header.Get(accessTokenHeader)
	basicUser, _, hasBasic := r.BasicAuth()
	if token == "" || !s.tokens.IsSet() || !s.tokens.Equals(token) || !hasBasic || basicUser != "root" {
		fail(http.StatusUnauthorized)
		return
	}

	if err := s.initLock.Acquire(r.Context()); err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	if !s.tokens.IsSet() || !s.tokens.Equals(token) {
		s.initLock.Release()
		fail(http.StatusUnauthorized)
		return
	}
	if !s.cfg.IsNotFC || !s.initialized.Load() || !s.storageClaimed.CompareAndSwap(false, true) {
		s.initLock.Release()
		fail(http.StatusConflict)
		return
	}
	s.initLock.Release()

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, storageBootstrapMaxBody))
	defer wipeBytes(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(http.StatusRequestEntityTooLarge)
		} else {
			fail(http.StatusBadRequest)
		}
		return
	}

	var payload storageBootstrapPayload
	defer func() {
		wipeBytes(payload.Credentials)
		wipeBytes(payload.CA)
	}()

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		fail(http.StatusBadRequest)
		return
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF || !validateStorageBootstrapPayload(payload) {
		fail(http.StatusBadRequest)
		return
	}

	limit := 30 * time.Second
	if rawTimeout := r.Header.Get("Connect-Timeout-Ms"); rawTimeout != "" {
		ms, parseErr := strconv.ParseInt(rawTimeout, 10, 64)
		if parseErr != nil || ms <= 0 || ms > 30000 {
			fail(http.StatusBadRequest)
			return
		}
		limit = time.Duration(ms) * time.Millisecond
	}

	if err := s.initLock.Acquire(r.Context()); err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	if !s.tokens.IsSet() || !s.tokens.Equals(token) {
		s.initLock.Release()
		fail(http.StatusUnauthorized)
		return
	}
	expectedUID := uint32(0)
	expectedGID := uint32(0)
	if s.storageExpectedOwner != nil {
		expectedUID, expectedGID = s.storageExpectedOwner()
	}
	stageErr := stageStorageBootstrapFiles(s.storageDir, s.hostsPath, payload, expectedUID, expectedGID)
	s.initLock.Release()
	if stageErr != nil {
		fail(http.StatusConflict)
		return
	}

	if err := s.runStorageBootstrap(r.Context(), limit); err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}

	if err := s.initLock.Acquire(r.Context()); err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	defer s.initLock.Release()
	if r.Context().Err() != nil || !s.tokens.IsSet() || !s.tokens.Equals(token) {
		fail(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

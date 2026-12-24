// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	maxGuestNetworkBodyBytes = 16 << 10
	maxGuestResolvers        = 16
	guestResolverOptions     = "options timeout:1 attempts:1 ndots:1\n"
	guestResolverPrefix      = "nameserver "
	// A canonical resolver is at most 45 bytes (IPv6 with an embedded IPv4 address).
	maxGuestResolverBytes = len(guestResolverOptions) + maxGuestResolvers*(len(guestResolverPrefix)+45+1)
)

type guestNetworkConfig struct {
	ResolvMode   string           `json:"resolvMode"`
	Resolvers    []string         `json:"resolvers,omitempty"`
	StaleSlotDNS string           `json:"staleSlotDns,omitempty"`
	Restored     bool             `json:"restored,omitempty"`
	IPv6         *guestIPv6Config `json:"ipv6,omitempty"`
}

type guestIPv6Config struct {
	Address string `json:"address"`
	Gateway string `json:"gateway"`
}

func validateGuestNetworkConfig(cfg *guestNetworkConfig) error {
	canonicalIP := func(raw string) bool {
		addr, err := netip.ParseAddr(raw)
		return err == nil && addr.Zone() == "" && addr.String() == raw
	}
	switch cfg.ResolvMode {
	case "replace", "keep":
		if cfg.StaleSlotDNS != "" {
			return errors.New("unexpected staleSlotDns")
		}
	case "replace-if-stale-slot-dns":
		if !canonicalIP(cfg.StaleSlotDNS) {
			return errors.New("invalid staleSlotDns")
		}
	default:
		return errors.New("invalid resolvMode")
	}
	if len(cfg.Resolvers) > maxGuestResolvers {
		return errors.New("too many resolvers")
	}
	for _, raw := range cfg.Resolvers {
		if !canonicalIP(raw) {
			return errors.New("invalid resolver")
		}
	}
	if v6 := cfg.IPv6; v6 != nil {
		pfx, err := netip.ParsePrefix(v6.Address)
		if err != nil || !isGuestIPv6Prefix(pfx) || pfx.String() != v6.Address {
			return errors.New("invalid IPv6 address")
		}
		gw, err := netip.ParseAddr(v6.Gateway)
		if err != nil || !gw.Is6() || gw.Is4In6() || gw.Zone() != "" || gw.String() != v6.Gateway {
			return errors.New("invalid IPv6 gateway")
		}
	}
	return nil
}

func isGuestIPv6Prefix(pfx netip.Prefix) bool {
	addr := pfx.Addr()
	return pfx.Bits() == 64 && addr.Is6() && !addr.Is4In6() && addr.Zone() == ""
}

func checkNetworkPath(name string, mode os.FileMode, uid, gid uint32) (os.FileInfo, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	// Match the complete stat mode, including type and special permission bits.
	if !ok || st.Uid != uid || st.Gid != gid || info.Mode() != mode {
		return nil, fmt.Errorf("unsafe network path %s", name)
	}
	return info, nil
}

func writeNetworkFile(dir, name, prefix string, data string, mode os.FileMode) error {
	tmp, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return err
	}
	if _, err = tmp.WriteString(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// A no-op is safe only for the current managed file. Check its metadata before
// opening (do not open arbitrary special files), on the opened descriptor, and
// again at the path after the bounded comparison. Uncertain matches must take
// the normal atomic replacement path.
func guestResolverMatches(path, want string, uid, gid uint32) bool {
	var before, stat unix.Stat_t
	if unix.Lstat(path, &before) != nil || before.Mode != unix.S_IFREG|0o644 ||
		before.Uid != uid || before.Gid != gid || before.Nlink != 1 || before.Size != int64(len(want)) {
		return false
	}
	matches := func() bool {
		return stat.Dev == before.Dev && stat.Ino == before.Ino && stat.Mode == before.Mode &&
			stat.Uid == before.Uid && stat.Gid == before.Gid && stat.Nlink == before.Nlink &&
			stat.Size == before.Size && stat.Mtim == before.Mtim && stat.Ctim == before.Ctim
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if unix.Fstat(int(f.Fd()), &stat) != nil || !matches() {
		return false
	}
	var data [maxGuestResolverBytes + 1]byte
	n, err := f.Read(data[:len(want)+1])
	return err == nil && n == len(want) && bytes.Equal(data[:n], []byte(want)) &&
		unix.Lstat(path, &stat) == nil && matches()
}

func staleGuestResolver(path, stale string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return false, err
	}
	data, exists, err := readRegularBounded(path, 1<<20)
	if err != nil || !exists {
		return false, err
	}
	prefix := []byte(guestResolverPrefix + stale)
	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte("\n"))
		if suffix, ok := bytes.CutPrefix(line, prefix); ok && (len(suffix) == 0 || suffix[0] == ' ') {
			return true, nil
		}
		data = rest
	}
	return false, nil
}

func applyGuestResolver(etc string, cfg *guestNetworkConfig, uid, gid uint32) error {
	if cfg.ResolvMode == "keep" {
		return nil
	}
	const name = "resolv.conf"
	path := filepath.Join(etc, name)
	if cfg.ResolvMode == "replace-if-stale-slot-dns" {
		stale, err := staleGuestResolver(path, cfg.StaleSlotDNS)
		if err != nil || !stale {
			return err
		}
	}

	const fallback = guestResolverOptions + guestResolverPrefix + "127.0.0.1\n"
	content := fallback
	if len(cfg.Resolvers) != 0 {
		size := len(guestResolverOptions)
		for _, resolver := range cfg.Resolvers {
			size += len(guestResolverPrefix) + len(resolver) + 1
		}
		var buf strings.Builder
		buf.Grow(size)
		buf.WriteString(guestResolverOptions)
		for _, resolver := range cfg.Resolvers {
			buf.WriteString(guestResolverPrefix)
			buf.WriteString(resolver)
			buf.WriteByte('\n')
		}
		content = buf.String()
	}
	if guestResolverMatches(path, content, uid, gid) {
		return nil
	}
	return writeNetworkFile(etc, name, ".cellglen-resolv.", content, 0o644)
}

func writeNetworkSysctl(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func disableGuestIPv6(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		var value [3]byte
		n, readErr := io.ReadFull(f, value[:])
		_ = f.Close()
		if readErr == io.ErrUnexpectedEOF && value[0] == '1' && (n == 1 || n == 2 && value[1] == '\n') {
			return nil
		}
	}
	return writeNetworkSysctl(path, "1\n")
}

const guestIPPath = "/usr/sbin:/usr/bin:/sbin:/bin"

func (s *Server) runGuestIP(ctx context.Context, args ...string) error {
	// ip isn't registered in byPID. Keep the PID-1 reaper out from Start
	// through Wait, including when the request is canceled.
	if pm := s.procs; pm != nil {
		pm.spawnMu.RLock()
		defer pm.spawnMu.RUnlock()
	}
	if s.networkIPRunner != nil {
		return s.networkIPRunner(ctx, args...)
	}
	for dir := range strings.SplitSeq(guestIPPath, ":") {
		path := filepath.Join(dir, "ip")
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || unix.Access(path, unix.X_OK) != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=" + guestIPPath}
		return cmd.Run()
	}
	return errors.New("ip not found on guest PATH")
}

func readIPv6Witness(path string, uid, gid uint32) (string, error) {
	info, err := checkNetworkPath(path, 0o600, uid, gid)
	if err != nil {
		return "", err
	}
	if info.Size() > 64 {
		return "", errors.New("IPv6 witness too large")
	}
	data, exists, err := readRegularBounded(path, 64)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", errors.New("IPv6 witness missing")
	}
	previous := strings.TrimSuffix(string(data), "\n")
	for _, c := range previous {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || c == ':' || c == '/') {
			return "", errors.New("invalid IPv6 witness")
		}
	}
	pfx, err := netip.ParsePrefix(previous)
	if err != nil || !strings.HasSuffix(previous, "/64") || !isGuestIPv6Prefix(pfx) {
		return "", errors.New("invalid IPv6 witness")
	}
	return previous, nil
}

// applyGuestNetwork expects a validated config and callers holding initLock.
func (s *Server) applyGuestNetwork(ctx context.Context, cfg *guestNetworkConfig) error {
	root := s.networkRootDir
	if root == "" {
		root = "/"
	}
	var uid, gid uint32
	if s.networkExpectedOwner != nil {
		uid, gid = s.networkExpectedOwner()
	}
	etc, run := filepath.Join(root, "etc"), filepath.Join(root, "run")
	for _, dir := range []string{etc, run} {
		if _, err := checkNetworkPath(dir, os.ModeDir|0o755, uid, gid); err != nil {
			return err
		}
	}

	if err := applyGuestResolver(etc, cfg, uid, gid); err != nil {
		return err
	}

	eth0 := filepath.Join(root, "proc/sys/net/ipv6/conf/eth0")
	if cfg.IPv6 == nil {
		return disableGuestIPv6(filepath.Join(eth0, "disable_ipv6"))
	}
	info, err := os.Stat(eth0)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("eth0 sysctl path is not a directory")
	}
	for _, name := range []string{"accept_ra", "autoconf", "accept_dad", "disable_ipv6"} {
		if err := writeNetworkSysctl(filepath.Join(eth0, name), "0\n"); err != nil {
			return err
		}
	}

	netDir := filepath.Join(run, "platform-network")
	if !cfg.Restored {
		if _, err := os.Lstat(netDir); errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(netDir, 0o700); err != nil {
				return err
			}
		}
	}
	if _, err := checkNetworkPath(netDir, os.ModeDir|0o700, uid, gid); err != nil {
		return err
	}
	if cfg.Restored {
		previous, err := readIPv6Witness(filepath.Join(netDir, "ipv6"), uid, gid)
		if err != nil {
			return err
		}
		if previous != cfg.IPv6.Address {
			if err := s.runGuestIP(ctx, "-6", "addr", "del", previous, "dev", "eth0"); err != nil {
				return err
			}
		}
	}
	if err := s.runGuestIP(ctx, "-6", "addr", "replace", cfg.IPv6.Address, "dev", "eth0", "nodad"); err != nil {
		return err
	}
	if err := s.runGuestIP(ctx, "-6", "route", "replace", "default", "via", cfg.IPv6.Gateway, "dev", "eth0"); err != nil {
		return err
	}
	return writeNetworkFile(netDir, "ipv6", ".ipv6.", cfg.IPv6.Address+"\n", 0o600)
}

func (s *Server) handleNetworkBootstrap(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")

	token := r.Header.Get(accessTokenHeader)
	basicUser, basicPass, hasBasic := r.BasicAuth()
	authorized := func() bool {
		return s.initialized.Load() && s.tokens.IsSet() && s.tokens.Equals(token)
	}
	const unauthorized = "unauthorized guest network operation"
	if token == "" || !hasBasic || basicUser != "root" || basicPass != "" || !authorized() {
		writeJSONError(w, http.StatusUnauthorized, unauthorized)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGuestNetworkBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "guest network request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid guest network request")
		}
		return
	}
	var req guestNetworkConfig
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed guest network JSON")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "trailing guest network JSON")
		return
	}
	if err := validateGuestNetworkConfig(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.initLock.Acquire(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.initLock.Release()
	if !authorized() {
		writeJSONError(w, http.StatusUnauthorized, unauthorized)
		return
	}
	if err := s.applyGuestNetwork(r.Context(), &req); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed applying guest network")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

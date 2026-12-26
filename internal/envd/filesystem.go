// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func (s *Server) statEntry(absPath string) (*EntryInfo, error) {
	clean := filepath.Clean(absPath)
	linfo, err := os.Lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newConnectError(connectNotFound, "path does not exist")
		}
		if errors.Is(err, os.ErrPermission) {
			return nil, newConnectError(connectPermissionDenied, "permission denied")
		}
		return nil, newConnectError(connectInternal, "failed to stat path")
	}

	isSymlink := linfo.Mode()&os.ModeSymlink != 0
	var symlinkTarget *string
	effectiveInfo := linfo
	fileType := FileTypeUnspecified

	if isSymlink {
		if target, err := os.Readlink(clean); err == nil {
			symlinkTarget = &target
		}
		if targetInfo, err := os.Stat(clean); err == nil {
			effectiveInfo = targetInfo
		} else {
			fileType = FileTypeSymlink
		}
	}
	if effectiveInfo.IsDir() {
		fileType = FileTypeDirectory
	} else if effectiveInfo.Mode().IsRegular() {
		fileType = FileTypeFile
	}

	var rawMode uint32
	var uid, gid uint32
	if st, ok := effectiveInfo.Sys().(*syscall.Stat_t); ok {
		rawMode = st.Mode
		uid = st.Uid
		gid = st.Gid
	} else {
		rawMode = uint32(effectiveInfo.Mode().Perm())
		if effectiveInfo.IsDir() {
			rawMode |= unix.S_IFDIR
		} else {
			rawMode |= unix.S_IFREG
		}
	}
	if isSymlink {
		if lst, ok := linfo.Sys().(*syscall.Stat_t); ok {
			rawMode = lst.Mode
			uid = lst.Uid
			gid = lst.Gid
		}
	}

	modTime := effectiveInfo.ModTime().UTC()
	var meta map[string]string
	if !isSymlink {
		meta = readE2BMetadata(clean)
	}

	return &EntryInfo{
		Name:          filepath.Base(clean),
		Type:          fileType,
		Path:          clean,
		Size:          ProtoInt64(effectiveInfo.Size()),
		Mode:          rawMode & 0o7777,
		Permissions:   formatPOSIXPermissions(rawMode),
		Owner:         s.users.lookupUIDName(uid),
		Group:         s.users.lookupGIDName(gid),
		ModifiedTime:  &modTime,
		SymlinkTarget: symlinkTarget,
		Metadata:      meta,
		IsSymlink:     isSymlink,
	}, nil
}

// ---- ConnectRPC filesystem.Filesystem HTTP handlers ----

func (s *Server) handleFilesystemRPC(w http.ResponseWriter, r *http.Request, method string) {
	if r.Method != http.MethodPost {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "POST required"))
		return
	}
	if !s.authorizeHTTP(r, "") {
		writeConnectUnaryError(w, newConnectError(connectUnauthenticated, "invalid access token"))
		return
	}
	u, err := s.resolveRPCUser(r)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectUnauthenticated, "unknown user"))
		return
	}

	switch method {
	case "Stat":
		s.rpcFSStat(w, r, u)
	case "MakeDir":
		s.rpcFSMakeDir(w, r, u)
	case "Move":
		s.rpcFSMove(w, r, u)
	case "ListDir":
		s.rpcFSListDir(w, r, u)
	case "Remove":
		s.rpcFSRemove(w, r, u)
	case "WatchDir":
		s.rpcFSWatchDir(w, r, u)
	case "CreateWatcher":
		s.rpcFSCreateWatcher(w, r, u)
	case "GetWatcherEvents":
		s.rpcFSGetWatcherEvents(w, r)
	case "RemoveWatcher":
		s.rpcFSRemoveWatcher(w, r)
	default:
		writeConnectUnaryError(w, newConnectError(connectUnimplemented, "unknown filesystem RPC"))
	}
}

func (s *Server) rpcFSStat(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req PathRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Path == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing path"))
		return
	}
	resolved, err := resolvePath(req.Path, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid path"))
		return
	}
	entry, err := s.statEntry(resolved)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EntryResponse{Entry: entry})
}

func (s *Server) rpcFSMakeDir(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req PathRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Path == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing path"))
		return
	}
	resolved, err := resolvePath(req.Path, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid path"))
		return
	}
	if info, stErr := os.Stat(resolved); stErr == nil {
		if info.IsDir() {
			writeConnectUnaryError(w, newConnectError(connectAlreadyExists, "directory already exists"))
			return
		}
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "path already exists and is not a directory"))
		return
	}
	if err := mkdirAllChown(resolved, 0o755, u.UID, u.GID); err != nil {
		if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EEXIST) {
			writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "cannot create directory"))
			return
		}
		writeConnectUnaryError(w, newConnectError(connectInternal, "failed to create directory"))
		return
	}
	entry, err := s.statEntry(resolved)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EntryResponse{Entry: entry})
}

func (s *Server) rpcFSMove(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req MoveRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Source == "" || req.Destination == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "source and destination required"))
		return
	}
	base := s.resolveBaseDir(u)
	src, err := resolvePath(req.Source, base, u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid source path"))
		return
	}
	dst, err := resolvePath(req.Destination, base, u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid destination path"))
		return
	}
	if _, err := os.Lstat(src); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeConnectUnaryError(w, newConnectError(connectNotFound, "source path does not exist"))
			return
		}
		writeConnectUnaryError(w, newConnectError(connectInternal, "cannot access source path"))
		return
	}
	if err := mkdirAllChown(filepath.Dir(dst), 0o755, u.UID, u.GID); err != nil {
		writeConnectUnaryError(w, newConnectError(connectInternal, "failed to create destination parent"))
		return
	}
	if err := os.Rename(src, dst); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			if cpErr := moveAcrossDevices(src, dst, u.UID, u.GID); cpErr != nil {
				writeConnectUnaryError(w, newConnectError(connectInternal, "failed to move across devices"))
				return
			}
		} else if errors.Is(err, os.ErrNotExist) {
			writeConnectUnaryError(w, newConnectError(connectNotFound, "source path does not exist"))
			return
		} else {
			writeConnectUnaryError(w, newConnectError(connectInternal, "failed to move path"))
			return
		}
	}
	entry, err := s.statEntry(dst)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EntryResponse{Entry: entry})
}

func moveAcrossDevices(src, dst string, uid, gid uint32) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		return os.Remove(src)
	}
	if info.IsDir() {
		if err := mkdirAllChown(dst, info.Mode().Perm(), uid, gid); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := moveAcrossDevices(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), uid, gid); err != nil {
				return err
			}
		}
		return os.Remove(src)
	}
	if !info.Mode().IsRegular() {
		return errors.New("source is not a regular file")
	}
	in, err := openRegularFile(src, true)
	if err != nil {
		return err
	}
	defer in.Close()
	if actual, err := in.Stat(); err != nil || !os.SameFile(info, actual) {
		return errors.New("source file changed")
	}
	out, err := newAtomicFile(dst, false, info.Mode().Perm(), uid, gid)
	if err != nil {
		return err
	}
	defer out.cleanup()
	if _, err := io.Copy(out.file, in); err != nil {
		return err
	}
	if err := out.publish(nil); err != nil {
		return err
	}
	if actual, err := os.Lstat(src); err != nil || !os.SameFile(info, actual) {
		return errors.New("source file changed")
	}
	return os.Remove(src)
}

func (s *Server) rpcFSListDir(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req ListDirRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Path == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing path"))
		return
	}
	resolved, err := resolvePath(req.Path, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid path"))
		return
	}
	info, err := os.Stat(resolved)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeConnectUnaryError(w, newConnectError(connectNotFound, "path does not exist"))
			return
		}
		writeConnectUnaryError(w, newConnectError(connectInternal, "cannot stat directory"))
		return
	}
	if !info.IsDir() {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "path is not a directory"))
		return
	}

	maxDepth := int(req.Depth)
	if maxDepth <= 0 {
		maxDepth = 1
	}

	var entries []*EntryInfo
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		items, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, item := range items {
			childPath := filepath.Join(dir, item.Name())
			entry, err := s.statEntry(childPath)
			if err != nil {
				continue
			}
			entries = append(entries, entry)
			if depth < maxDepth && entry.Type == FileTypeDirectory && !entry.IsSymlink {
				_ = walk(childPath, depth+1)
			}
		}
		return nil
	}
	if err := walk(resolved, 1); err != nil {
		writeConnectUnaryError(w, newConnectError(connectInternal, "failed to read directory"))
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	writeConnectUnaryResponse(w, codec, &ListDirResponse{Entries: entries})
}

func (s *Server) rpcFSRemove(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req PathRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Path == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing path"))
		return
	}
	resolved, err := resolvePath(req.Path, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid path"))
		return
	}
	if err := os.RemoveAll(resolved); err != nil && !errors.Is(err, os.ErrNotExist) {
		writeConnectUnaryError(w, newConnectError(connectInternal, "failed to remove path"))
		return
	}
	writeConnectUnaryResponse(w, codec, &EmptyMessage{})
}

func (s *Server) rpcFSWatchDir(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseStreamCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	ctx, cancel, err := withConnectTimeout(r.Context(), r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	defer cancel()
	defer r.Body.Close()

	flags, payload, err := readConnectFrame(r.Body, r.Header.Get("Connect-Content-Encoding"))
	if err != nil || flags&connectFlagEndStream != 0 {
		sw := newConnectStreamWriter(w, codec)
		_ = sw.End(newConnectError(connectInvalidArgument, "invalid WatchDirRequest frame"))
		return
	}
	var req WatchRequest
	if err := decodeMessage(codec, payload, &req); err != nil {
		sw := newConnectStreamWriter(w, codec)
		_ = sw.End(err)
		return
	}
	sw := newConnectStreamWriter(w, codec)
	if req.Path == "" {
		_ = sw.End(newConnectError(connectInvalidArgument, "missing watch path"))
		return
	}
	resolved, err := resolvePath(req.Path, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		_ = sw.End(newConnectError(connectInvalidArgument, "invalid watch path"))
		return
	}
	dw, err := newDirWatcher(resolved, req.Recursive, req.IncludeEntry, req.AllowNetworkMounts, s.statEntry)
	if err != nil {
		_ = sw.End(err)
		return
	}
	s.streamWatchDir(ctx, sw, dw)
}

func (s *Server) rpcFSCreateWatcher(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req WatchRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Path == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing watch path"))
		return
	}
	resolved, err := resolvePath(req.Path, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "invalid watch path"))
		return
	}
	id, err := s.watchers.create(resolved, req.Recursive, req.IncludeEntry, req.AllowNetworkMounts, s.statEntry)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &WatcherIDMessage{WatcherID: id})
}

func (s *Server) rpcFSGetWatcherEvents(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req WatcherIDMessage
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.WatcherID == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing watcherId"))
		return
	}
	events, err := s.watchers.getEvents(req.WatcherID)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &GetWatcherEventsResponse{Events: events})
}

func (s *Server) rpcFSRemoveWatcher(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req WatcherIDMessage
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.WatcherID == "" {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing watcherId"))
		return
	}
	if err := s.watchers.remove(req.WatcherID); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EmptyMessage{})
}

// ---- HTTP REST /files and /files/compose handlers ----

type restFileEntry struct {
	Path     string            `json:"path"`
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

func parseUploadMetadataHeaders(h http.Header) (map[string]string, error) {
	meta := make(map[string]string)
	totalBytes := 0
	for k, vals := range h {
		if len(k) < len("X-Metadata-") || !strings.EqualFold(k[:len("X-Metadata-")], "X-Metadata-") {
			continue
		}
		metaKey := strings.ToLower(k[len("X-Metadata-"):])
		if !isPrintableASCIIKey(metaKey) {
			return nil, fmt.Errorf("invalid metadata key %q", metaKey)
		}
		val := ""
		if len(vals) > 0 {
			val = vals[0]
		}
		if !isPrintableASCIIValue(val) {
			return nil, fmt.Errorf("invalid metadata value for key %q", metaKey)
		}
		if _, dup := meta[metaKey]; dup {
			continue
		}
		totalBytes += len(xattrNamespacePrefix) + len(metaKey) + len(val)
		if totalBytes > maxMetadataTotalLen {
			return nil, errors.New("metadata exceeds 4096 byte budget")
		}
		meta[metaKey] = val
	}
	return meta, nil
}

func negotiateDownloadEncoding(acceptHeader string) (useGzip bool, ok bool) {
	if strings.TrimSpace(acceptHeader) == "" {
		return false, true
	}
	identityQ := -1.0
	gzipQ := -1.0
	gzipExplicit := false
	wildcardQ := -1.0
	for _, item := range strings.Split(acceptHeader, ",") {
		parts := strings.Split(strings.TrimSpace(item), ";")
		coding := strings.ToLower(strings.TrimSpace(parts[0]))
		if coding == "" {
			continue
		}
		q := 1.0
		invalidQ := false
		for _, param := range parts[1:] {
			param = strings.TrimSpace(param)
			if v, has := strings.CutPrefix(strings.ToLower(param), "q="); has {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					invalidQ = true
					break
				}
				q = parsed
			}
		}
		if invalidQ {
			continue
		}
		switch coding {
		case "identity":
			identityQ = q
		case "gzip":
			gzipQ = q
			gzipExplicit = true
		case "*":
			wildcardQ = q
		}
	}
	if identityQ < 0 {
		if wildcardQ >= 0 {
			identityQ = wildcardQ
		} else {
			identityQ = 1.0
		}
	}
	if gzipQ < 0 && wildcardQ > 0 {
		gzipQ = wildcardQ
	}
	if gzipQ > 0 && (gzipQ > identityQ || (gzipExplicit && gzipQ >= identityQ)) {
		return true, true
	}
	if identityQ > 0 {
		return false, true
	}
	if gzipQ > 0 {
		return true, true
	}
	return false, false
}

func isDiskFullErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

func (s *Server) handleGetFiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	format, archiving := query["format"]
	allowSignature := "read"
	if archiving {
		allowSignature = ""
	}
	if !s.authorizeHTTP(r, allowSignature) {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	if archiving && (queryErr != nil || len(format) != 1 || format[0] != "tar" ||
		len(query["path"]) != 1 || len(query["username"]) > 1) {
		writeJSONError(w, http.StatusBadRequest, "invalid tar download options")
		return
	}
	u, err := s.resolveHTTPUser(r, "")
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "unknown user")
		return
	}
	useGzip, acceptable := negotiateDownloadEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","))
	if !acceptable {
		writeJSONError(w, http.StatusNotAcceptable, "no acceptable encoding found, supported: [identity, gzip]")
		return
	}
	rawPath := query.Get("path")
	if rawPath == "" {
		writeJSONError(w, http.StatusBadRequest, "missing path parameter")
		return
	}
	resolved, err := resolvePath(rawPath, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid path")
		return
	}
	if archiving {
		s.handleTarDownload(w, r, resolved, useGzip)
		return
	}
	f, err := os.OpenFile(resolved, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			writeJSONError(w, http.StatusNotFound, "file does not exist")
		case errors.Is(err, os.ErrPermission):
			writeJSONError(w, http.StatusForbidden, "permission denied")
		case errors.Is(err, syscall.ENXIO):
			writeJSONError(w, http.StatusBadRequest, "path is not a regular file")
		default:
			writeJSONError(w, http.StatusInternalServerError, "cannot open file")
		}
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot stat file")
		return
	}
	if !info.Mode().IsRegular() {
		writeJSONError(w, http.StatusBadRequest, "path is not a regular file")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	if useGzip {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = io.Copy(gz, f)
		_ = gz.Close()
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(f, info.Size()))
}

func resolveFilePath(raw, base, home string) (string, error) {
	// resolvePath cleans away trailing slashes, which are meaningful here.
	if strings.HasSuffix(raw, "/") {
		return "", errInvalidFileTarget
	}
	resolved, err := resolvePath(raw, base, home)
	if resolved == "/" {
		return "", errInvalidFileTarget
	}
	return resolved, err
}

func (s *Server) writeUploadedStream(resolved string, u UserInfo, src io.Reader, meta map[string]string, gzipped bool) (restFileEntry, int, error) {
	if strings.HasSuffix(resolved, "/") {
		return restFileEntry{}, http.StatusBadRequest, errInvalidFileTarget
	}
	if info, err := os.Stat(resolved); err == nil && info.IsDir() {
		return restFileEntry{}, http.StatusBadRequest, errors.New("path is a directory")
	}
	if err := mkdirAllChown(filepath.Dir(resolved), 0o755, u.UID, u.GID); err != nil {
		if isDiskFullErr(err) {
			return restFileEntry{}, http.StatusInsufficientStorage, errors.New("not enough disk space available")
		}
		return restFileEntry{}, http.StatusBadRequest, errors.New("failed to create parent directory")
	}
	f, err := prepareAtomicFile(resolved, true, 0o644, u.UID, u.GID)
	if err != nil {
		return uploadTargetError(err)
	}
	defer f.cleanup()
	if gzipped {
		gz, err := gzip.NewReader(src)
		if err != nil {
			return restFileEntry{}, http.StatusBadRequest, errors.New("invalid gzip upload body")
		}
		defer gz.Close()
		src = gz
	}
	if err := f.stage(); err != nil {
		return uploadTargetError(err)
	}
	if _, err := io.Copy(f.file, src); err != nil {
		if isDiskFullErr(err) {
			return restFileEntry{}, http.StatusInsufficientStorage, errors.New("not enough disk space available")
		}
		return restFileEntry{}, http.StatusBadRequest, err
	}
	if err := f.publish(meta); err != nil {
		if isDiskFullErr(err) {
			return restFileEntry{}, http.StatusInsufficientStorage, errors.New("not enough disk space available")
		}
		return restFileEntry{}, http.StatusInternalServerError, errors.New("failed to publish file")
	}
	entry := restFileEntry{
		Path: resolved,
		Name: filepath.Base(resolved),
		Type: "file",
	}
	if len(meta) > 0 {
		entry.Metadata = meta
	}
	return entry, http.StatusOK, nil
}

func uploadTargetError(err error) (restFileEntry, int, error) {
	if isDiskFullErr(err) {
		return restFileEntry{}, http.StatusInsufficientStorage, errors.New("not enough disk space available")
	}
	if errors.Is(err, errInvalidFileTarget) || errors.Is(err, syscall.ENOTDIR) {
		return restFileEntry{}, http.StatusBadRequest, errors.New("invalid file target")
	}
	return restFileEntry{}, http.StatusInternalServerError, errors.New("failed to open target file")
}

func extractRawMultipartFilename(part *multipart.Part) string {
	cd := part.Header.Get("Content-Disposition")
	if cd == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(cd)
	if err != nil {
		return ""
	}
	return params["filename"]
}

func (s *Server) handlePostFiles(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	extract, extracting := query["extract"]
	allowSignature := "write"
	if extracting || queryErr != nil {
		allowSignature = ""
	}
	if !s.authorizeHTTP(r, allowSignature) {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	if queryErr != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid upload query")
		return
	}
	queryPath := query.Get("path")
	if extracting && (len(extract) != 1 || extract[0] != "tar" ||
		len(query["path"]) > 1 || (query.Has("path") && queryPath == "") || len(query["username"]) > 1) {
		writeJSONError(w, http.StatusBadRequest, "invalid tar upload options")
		return
	}
	u, err := s.resolveHTTPUser(r, "")
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "unknown user")
		return
	}
	if extracting {
		s.handleTarUpload(w, r, u, queryPath)
		return
	}
	meta, err := parseUploadMetadataHeaders(r.Header)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ct := r.Header.Get("Content-Type")
	mediaType, params, _ := mime.ParseMediaType(ct)

	if strings.EqualFold(mediaType, "multipart/form-data") {
		boundary := params["boundary"]
		if boundary == "" {
			writeJSONError(w, http.StatusBadRequest, "missing multipart boundary")
			return
		}
		mr := multipart.NewReader(r.Body, boundary)
		var uploaded []restFileEntry
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid multipart upload")
				return
			}
			targetRaw := queryPath
			if targetRaw == "" {
				targetRaw = extractRawMultipartFilename(part)
			}
			if targetRaw == "" {
				_ = part.Close()
				writeJSONError(w, http.StatusBadRequest, "missing file path")
				return
			}
			resolved, err := resolvePath(targetRaw, s.resolveBaseDir(u), u.HomeDir)
			if err != nil {
				_ = part.Close()
				writeJSONError(w, http.StatusBadRequest, "invalid file path")
				return
			}
			entry, status, wErr := s.writeUploadedStream(resolved, u, part, meta, false)
			_ = part.Close()
			if wErr != nil {
				writeJSONError(w, status, wErr.Error())
				return
			}
			uploaded = append(uploaded, entry)
		}
		if len(uploaded) == 0 {
			writeJSONError(w, http.StatusBadRequest, "multipart upload contained no files")
			return
		}
		writeJSON(w, http.StatusOK, uploaded)
		return
	}

	// Raw / application/octet-stream upload.
	if queryPath == "" {
		writeJSONError(w, http.StatusBadRequest, "missing path parameter")
		return
	}
	resolved, err := resolveFilePath(queryPath, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid path")
		return
	}
	gzipped := strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip")
	entry, status, wErr := s.writeUploadedStream(resolved, u, r.Body, meta, gzipped)
	if wErr != nil {
		writeJSONError(w, status, wErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, []restFileEntry{entry})
}

func (s *Server) handleTarUpload(w http.ResponseWriter, r *http.Request, u UserInfo, queryPath string) {
	if types := r.Header.Values("Content-Type"); len(types) != 0 {
		mediaType, _, err := mime.ParseMediaType(types[0])
		if len(types) != 1 || err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid tar upload content type")
			return
		}
		if strings.HasPrefix(mediaType, "multipart/") {
			writeJSONError(w, http.StatusUnsupportedMediaType, "tar uploads require a raw request body")
			return
		}
	}
	for name := range r.Header {
		if len(name) >= len("X-Metadata-") && strings.EqualFold(name[:len("X-Metadata-")], "X-Metadata-") {
			writeJSONError(w, http.StatusBadRequest, "file metadata is not supported for tar uploads")
			return
		}
	}
	gzipped := false
	if encodings := r.Header.Values("Content-Encoding"); len(encodings) != 0 {
		encoding := strings.TrimSpace(encodings[0])
		switch {
		case len(encodings) == 1 && strings.EqualFold(encoding, "gzip"):
			gzipped = true
		case len(encodings) == 1 && strings.EqualFold(encoding, "identity"):
		default:
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported tar upload content encoding")
			return
		}
	}
	dest, err := resolvePath(queryPath, s.resolveBaseDir(u), u.HomeDir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid path")
		return
	}
	limits, err := s.cfg.TarExtractLimits.withDefaults()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "invalid tar extraction limits")
		return
	}
	bodyLimit := limits.streamByteLimit()
	if gzipped {
		// Incompressible data can grow slightly under gzip framing.
		bodyLimit += min(math.MaxInt64-bodyLimit, bodyLimit/100+(64<<10))
	}
	if r.ContentLength > bodyLimit {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "tar upload exceeds byte limit")
		return
	}
	var src io.Reader = http.MaxBytesReader(w, r.Body, bodyLimit)
	if gzipped {
		gz, err := gzip.NewReader(src)
		if err != nil {
			writeTarUploadError(w, err)
			return
		}
		defer gz.Close()
		src = gz
	}
	if err := extractTarArchive(src, dest, limits, &u); err != nil {
		writeTarUploadError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, []restFileEntry{{Path: dest, Name: filepath.Base(dest), Type: "directory"}})
}

func writeTarUploadError(w http.ResponseWriter, err error) {
	var bodyTooLarge *http.MaxBytesError
	switch {
	case isDiskFullErr(err):
		writeJSONError(w, http.StatusInsufficientStorage, "not enough disk space available")
	case errors.Is(err, errTarLimit), errors.As(err, &bodyTooLarge):
		writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
	default:
		writeJSONError(w, http.StatusBadRequest, err.Error())
	}
}

type composeRequest struct {
	SourcePaths []string `json:"source_paths"`
	Destination string   `json:"destination"`
	Username    string   `json:"username"`
}

func (s *Server) handlePostFilesCompose(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	var req composeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid compose request")
		return
	}
	u, err := s.resolveHTTPUser(r, req.Username)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "unknown user")
		return
	}
	if len(req.SourcePaths) == 0 || req.Destination == "" {
		writeJSONError(w, http.StatusBadRequest, "source_paths and destination required")
		return
	}
	base := s.resolveBaseDir(u)
	dst, err := resolveFilePath(req.Destination, base, u.HomeDir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid destination path")
		return
	}
	if info, err := os.Stat(dst); err == nil && info.IsDir() {
		writeJSONError(w, http.StatusBadRequest, "destination is a directory")
		return
	}

	type composeSource struct {
		path  string
		entry os.FileInfo
	}
	sources := make([]composeSource, 0, len(req.SourcePaths))
	for _, rawSrc := range req.SourcePaths {
		if rawSrc == "" {
			writeJSONError(w, http.StatusBadRequest, "empty source path")
			return
		}
		resolvedSrc, err := resolvePath(rawSrc, base, u.HomeDir)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid source path")
			return
		}
		if resolvedSrc == dst {
			writeJSONError(w, http.StatusBadRequest, "source path cannot equal destination")
			return
		}
		entry, err := os.Lstat(resolvedSrc)
		info := entry
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			info, err = os.Stat(resolvedSrc)
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeJSONError(w, http.StatusNotFound, "source file does not exist")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "cannot stat source file")
			return
		}
		if !info.Mode().IsRegular() {
			writeJSONError(w, http.StatusBadRequest, "source path is not a regular file")
			return
		}
		sources = append(sources, composeSource{resolvedSrc, entry})
	}

	if err := mkdirAllChown(filepath.Dir(dst), 0o755, u.UID, u.GID); err != nil {
		if isDiskFullErr(err) {
			writeJSONError(w, http.StatusInsufficientStorage, "not enough disk space available")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to create destination parent")
		return
	}

	out, err := newAtomicFile(dst, true, 0o644, u.UID, u.GID)
	if err != nil {
		if isDiskFullErr(err) {
			writeJSONError(w, http.StatusInsufficientStorage, "not enough disk space available")
			return
		}
		if errors.Is(err, errInvalidFileTarget) {
			writeJSONError(w, http.StatusBadRequest, "invalid destination file")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to create destination file")
		return
	}
	defer out.cleanup()

	for _, src := range sources {
		in, err := openRegularFile(src.path, false)
		if err != nil {
			if errors.Is(err, errInvalidFileTarget) {
				writeJSONError(w, http.StatusBadRequest, "source path is not a regular file")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "failed to open source file")
			return
		}
		info, err := in.Stat()
		if err != nil {
			_ = in.Close()
			writeJSONError(w, http.StatusInternalServerError, "failed to stat source file")
			return
		}
		st := info.Sys().(*syscall.Stat_t)
		if out.exists && st.Dev == out.old.Dev && st.Ino == out.old.Ino {
			_ = in.Close()
			writeJSONError(w, http.StatusBadRequest, "source path cannot equal destination")
			return
		}
		_, cpErr := io.Copy(out.file, in)
		_ = in.Close()
		if cpErr != nil {
			if isDiskFullErr(cpErr) {
				writeJSONError(w, http.StatusInsufficientStorage, "not enough disk space available")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "failed to compose files")
			return
		}
	}
	meta, err := out.composeMetadata()
	if err == nil {
		err = out.publish(meta)
	}
	if err != nil {
		if isDiskFullErr(err) {
			writeJSONError(w, http.StatusInsufficientStorage, "not enough disk space available")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to finalize composed file")
		return
	}

	// Remove source files after successful composition.
	for _, src := range sources {
		if current, err := os.Lstat(src.path); err == nil && os.SameFile(current, src.entry) {
			_ = os.Remove(src.path)
		}
	}

	writeJSON(w, http.StatusOK, restFileEntry{
		Path: dst,
		Name: filepath.Base(dst),
		Type: "file",
	})
}

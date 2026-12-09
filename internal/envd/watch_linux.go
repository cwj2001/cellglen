// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	inotifyWatchMask uint32 = unix.IN_CREATE |
		unix.IN_MODIFY |
		unix.IN_DELETE |
		unix.IN_DELETE_SELF |
		unix.IN_MOVED_FROM |
		unix.IN_MOVED_TO |
		unix.IN_ATTRIB |
		unix.IN_MOVE_SELF

	watchKeepAliveInterval = 5 * time.Second
	maxPollingQueueSize    = 4096
	pollingWatcherTTL      = 10 * time.Minute
)

// Network/FUSE filesystem magic numbers rejected unless allowNetworkMounts is true.
const (
	fsMagicNFS  = 0x6969
	fsMagicSMB  = 0x517B
	fsMagicSMB2 = 0xFE534D42
	fsMagicCIFS = 0xFF534D42
	fsMagicFUSE = 0x65735546
)

func isNetworkOrFUSEMount(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	switch uint64(st.Type) {
	case fsMagicNFS, fsMagicSMB, fsMagicSMB2, fsMagicCIFS, fsMagicFUSE:
		return true
	default:
		return false
	}
}

type dirWatcher struct {
	rootDir      string
	recursive    bool
	includeEntry bool
	statFn       func(string) (*EntryInfo, error)

	inotifyFD int
	wakeR     int
	wakeW     int

	mu       sync.Mutex
	wdToPath map[int]string
	pathToWD map[string]int

	events    chan *FilesystemEvent
	closeOnce sync.Once
	done      chan struct{}
}

func newDirWatcher(rootDir string, recursive, includeEntry, allowNetworkMounts bool, statFn func(string) (*EntryInfo, error)) (*dirWatcher, error) {
	info, err := os.Stat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newConnectError(connectNotFound, "watch path does not exist")
		}
		return nil, newConnectError(connectInternal, "cannot stat watch path")
	}
	if !info.IsDir() {
		return nil, newConnectError(connectInvalidArgument, "watch path is not a directory")
	}
	if !allowNetworkMounts && isNetworkOrFUSEMount(rootDir) {
		return nil, newConnectError(connectInvalidArgument, "watching network or FUSE mount requires allowNetworkMounts")
	}

	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, newConnectError(connectInternal, "failed to initialize inotify")
	}
	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		_ = unix.Close(ifd)
		return nil, newConnectError(connectInternal, "failed to create watcher wake pipe")
	}

	w := &dirWatcher{
		rootDir:      filepath.Clean(rootDir),
		recursive:    recursive,
		includeEntry: includeEntry,
		statFn:       statFn,
		inotifyFD:    ifd,
		wakeR:        pipeFDs[0],
		wakeW:        pipeFDs[1],
		wdToPath:     make(map[int]string),
		pathToWD:     make(map[string]int),
		events:       make(chan *FilesystemEvent, 512),
		done:         make(chan struct{}),
	}

	if err := w.addWatchTree(w.rootDir); err != nil {
		_ = unix.Close(ifd)
		_ = unix.Close(pipeFDs[0])
		_ = unix.Close(pipeFDs[1])
		return nil, newConnectError(connectInternal, "failed to register inotify watch")
	}

	go w.loop()
	return w, nil
}

func (w *dirWatcher) addWatch(dir string) error {
	clean := filepath.Clean(dir)
	w.mu.Lock()
	defer w.mu.Unlock()
	wd, err := unix.InotifyAddWatch(w.inotifyFD, clean, inotifyWatchMask)
	if err != nil {
		return err
	}
	if old, ok := w.wdToPath[wd]; ok && old != clean {
		if cur, ok := w.pathToWD[old]; ok && cur == wd {
			delete(w.pathToWD, old)
		}
	}
	if prevWD, ok := w.pathToWD[clean]; ok && prevWD != wd {
		_, _ = unix.InotifyRmWatch(w.inotifyFD, uint32(prevWD))
		delete(w.wdToPath, prevWD)
	}
	w.wdToPath[wd] = clean
	w.pathToWD[clean] = wd
	return nil
}

func (w *dirWatcher) addWatchTree(root string) error {
	if !w.recursive {
		return w.addWatch(root)
	}
	var firstErr error
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if addErr := w.addWatch(p); addErr != nil && firstErr == nil && filepath.Clean(p) == filepath.Clean(root) {
				firstErr = addErr
			}
		}
		return nil
	})
	return firstErr
}

func (w *dirWatcher) removeWD(wd int) {
	w.mu.Lock()
	if p, ok := w.wdToPath[wd]; ok {
		delete(w.wdToPath, wd)
		if cur, ok := w.pathToWD[p]; ok && cur == wd {
			delete(w.pathToWD, p)
		}
	}
	w.mu.Unlock()
}

func (w *dirWatcher) pathForWD(wd int) (string, bool) {
	w.mu.Lock()
	p, ok := w.wdToPath[wd]
	w.mu.Unlock()
	return p, ok
}

func (w *dirWatcher) emit(ev *FilesystemEvent) {
	select {
	case w.events <- ev:
	default:
		// Drop oldest to avoid blocking kernel inotify drain when consumer lags.
		select {
		case <-w.events:
		default:
		}
		select {
		case w.events <- ev:
		default:
		}
	}
}

func (w *dirWatcher) loop() {
	defer func() {
		_ = unix.Close(w.inotifyFD)
		_ = unix.Close(w.wakeR)
		_ = unix.Close(w.wakeW)
		close(w.events)
		close(w.done)
	}()

	buf := make([]byte, 32*1024)
	eventSize := int(unsafe.Sizeof(unix.InotifyEvent{}))

	for {
		fds := []unix.PollFd{
			{Fd: int32(w.inotifyFD), Events: unix.POLLIN},
			{Fd: int32(w.wakeR), Events: unix.POLLIN},
		}
		_, err := unix.Poll(fds, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if fds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
			return
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}

		for {
			n, err := unix.Read(w.inotifyFD, buf)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
					break
				}
				return
			}
			if n < eventSize {
				break
			}
			offset := 0
			for offset+eventSize <= n {
				rawEv := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
				nameLen := int(rawEv.Len)
				nextOffset := offset + eventSize + nameLen
				if nextOffset > n {
					break
				}
				var name string
				if nameLen > 0 {
					rawName := buf[offset+eventSize : nextOffset]
					if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
						rawName = rawName[:nul]
					}
					name = string(rawName)
				}
				w.handleRawEvent(int(rawEv.Wd), rawEv.Mask, name)
				offset = nextOffset
			}
		}
	}
}

func (w *dirWatcher) handleRawEvent(wd int, mask uint32, name string) {
	if mask&unix.IN_IGNORED != 0 {
		w.removeWD(wd)
		return
	}
	if name == "" {
		return
	}
	dirPath, ok := w.pathForWD(wd)
	if !ok {
		return
	}
	fullPath := filepath.Join(dirPath, name)
	rel, err := filepath.Rel(w.rootDir, fullPath)
	if err != nil {
		return
	}
	rel = filepath.ToSlash(rel)
	if rel == "" || rel == "." || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "..") {
		return
	}

	// Register watches on newly created/moved subdirectories BEFORE emitting the
	// directory-creation event so immediate nested writes are never missed.
	if w.recursive && mask&unix.IN_ISDIR != 0 && mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 {
		_ = w.addWatchTree(fullPath)
	}

	var types []EventType
	if mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 {
		types = append(types, EventTypeCreate)
	}
	if mask&unix.IN_MODIFY != 0 {
		types = append(types, EventTypeWrite)
	}
	if mask&unix.IN_DELETE != 0 {
		types = append(types, EventTypeRemove)
	}
	if mask&unix.IN_MOVED_FROM != 0 {
		types = append(types, EventTypeRename)
	}
	if mask&unix.IN_ATTRIB != 0 {
		types = append(types, EventTypeChmod)
	}
	if len(types) == 0 {
		return
	}

	var entry *EntryInfo
	if w.includeEntry && w.statFn != nil {
		if info, statErr := w.statFn(fullPath); statErr == nil {
			entry = info
		}
	}
	for _, typ := range types {
		ev := &FilesystemEvent{
			Name: rel,
			Type: typ,
		}
		if entry != nil && typ != EventTypeRemove && typ != EventTypeRename {
			ev.Entry = entry
		}
		w.emit(ev)
	}
}

// Close synchronously stops the watcher goroutine and closes the kernel inotify fd.
func (w *dirWatcher) Close() {
	w.closeOnce.Do(func() {
		_, _ = unix.Write(w.wakeW, []byte{1})
	})
	<-w.done
}

// ---- Polling watcher registry (CreateWatcher / GetWatcherEvents / RemoveWatcher) ----

type pollingWatcher struct {
	id         string
	dw         *dirWatcher
	mu         sync.Mutex
	queue      []*FilesystemEvent
	lastAccess time.Time
	drainDone  chan struct{}
}

func (pw *pollingWatcher) drainLoop() {
	defer close(pw.drainDone)
	for ev := range pw.dw.events {
		pw.mu.Lock()
		if len(pw.queue) >= maxPollingQueueSize {
			copy(pw.queue, pw.queue[1:])
			pw.queue[len(pw.queue)-1] = ev
		} else {
			pw.queue = append(pw.queue, ev)
		}
		pw.mu.Unlock()
	}
}

func (pw *pollingWatcher) takeEvents() []*FilesystemEvent {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	pw.lastAccess = time.Now()
	if len(pw.queue) == 0 {
		return nil
	}
	out := pw.queue
	pw.queue = nil
	return out
}

func (pw *pollingWatcher) close() {
	pw.dw.Close()
	<-pw.drainDone
}

type watcherRegistry struct {
	mu       sync.Mutex
	watchers map[string]*pollingWatcher
	stopCh   chan struct{}
	stopOnce sync.Once
}

func newWatcherRegistry() *watcherRegistry {
	reg := &watcherRegistry{
		watchers: make(map[string]*pollingWatcher),
		stopCh:   make(chan struct{}),
	}
	go reg.reapLoop()
	return reg
}

func (r *watcherRegistry) reapLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-pollingWatcherTTL)
			var expired []*pollingWatcher
			r.mu.Lock()
			for id, pw := range r.watchers {
				pw.mu.Lock()
				stale := pw.lastAccess.Before(cutoff)
				pw.mu.Unlock()
				if stale {
					delete(r.watchers, id)
					expired = append(expired, pw)
				}
			}
			r.mu.Unlock()
			for _, pw := range expired {
				pw.close()
			}
		}
	}
}

func (r *watcherRegistry) create(rootDir string, recursive, includeEntry, allowNetworkMounts bool, statFn func(string) (*EntryInfo, error)) (string, error) {
	dw, err := newDirWatcher(rootDir, recursive, includeEntry, allowNetworkMounts, statFn)
	if err != nil {
		return "", err
	}
	var rawID [16]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		dw.Close()
		return "", newConnectError(connectInternal, "failed to generate watcher id")
	}
	id := hex.EncodeToString(rawID[:])
	pw := &pollingWatcher{
		id:         id,
		dw:         dw,
		lastAccess: time.Now(),
		drainDone:  make(chan struct{}),
	}
	go pw.drainLoop()

	r.mu.Lock()
	r.watchers[id] = pw
	r.mu.Unlock()
	return id, nil
}

func (r *watcherRegistry) getEvents(id string) ([]*FilesystemEvent, error) {
	r.mu.Lock()
	pw, ok := r.watchers[id]
	r.mu.Unlock()
	if !ok {
		return nil, newConnectError(connectNotFound, "watcher not found")
	}
	return pw.takeEvents(), nil
}

func (r *watcherRegistry) remove(id string) error {
	r.mu.Lock()
	pw, ok := r.watchers[id]
	if ok {
		delete(r.watchers, id)
	}
	r.mu.Unlock()
	if !ok {
		return newConnectError(connectNotFound, "watcher not found")
	}
	pw.close()
	return nil
}

func (r *watcherRegistry) closeAll() {
	r.stopOnce.Do(func() { close(r.stopCh) })
	r.mu.Lock()
	all := make([]*pollingWatcher, 0, len(r.watchers))
	for id, pw := range r.watchers {
		delete(r.watchers, id)
		all = append(all, pw)
	}
	r.mu.Unlock()
	for _, pw := range all {
		pw.close()
	}
}

func (s *Server) streamWatchDir(ctx context.Context, sw *connectStreamWriter, dw *dirWatcher) {
	defer dw.Close()
	if err := sw.Send(&WatchDirResponse{Start: &WatchStartEvent{}}); err != nil {
		return
	}
	ticker := time.NewTicker(watchKeepAliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				_ = sw.End(newConnectError(connectDeadlineExceeded, "watch deadline exceeded"))
			}
			return
		case <-ticker.C:
			if err := sw.Send(&WatchDirResponse{KeepAlive: &KeepAliveEvent{}}); err != nil {
				return
			}
		case ev, ok := <-dw.events:
			if !ok {
				_ = sw.End(nil)
				return
			}
			if err := sw.Send(&WatchDirResponse{Filesystem: ev}); err != nil {
				return
			}
		}
	}
}

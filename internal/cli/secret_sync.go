package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	secretSyncDirFlags   = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	secretSyncFileLimit  = 1 << 20 // Match the daemon's strict private readers.
	secretSyncTotalLimit = 32 << 20
	secretSyncEntryLimit = 4096
	secretSyncDepthLimit = 32

	secretSyncController     = "config/controller.json"
	secretSyncNode           = "config/node.json"
	secretSyncGateway        = "config/gateway.json"
	secretSyncHelper         = "vmm-helper.json"
	secretSyncCurrentDigest  = "api-key-sha256"
	secretSyncPreviousDigest = "previous-api-key-sha256"
)

// Node identities are stricter than CLI handles: in particular, a Kubernetes
// FQDN is not a valid nodeagent.Config.ID.
var syncNodeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,100}$`)

type secretSyncOptions struct {
	source, destination, nodeID, dataDir, socketDir string
	once                                            bool
}

func runSecretSync(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 1 && isHelpToken(args[0]) {
		return writeHelp(out, secretSyncHelp)
	}
	var opts secretSyncOptions
	f := flags("secret-sync")
	f.StringVar(&opts.source, "source", "", "")
	f.StringVar(&opts.destination, "destination", "", "")
	f.StringVar(&opts.nodeID, "node-id", "", "")
	f.StringVar(&opts.dataDir, "data-dir", "", "")
	f.StringVar(&opts.socketDir, "socket-dir", "", "")
	f.BoolVar(&opts.once, "once", false, "")
	parseErr := f.Parse(args)
	if errors.Is(parseErr, flag.ErrHelp) {
		return writeHelp(out, secretSyncHelp)
	}
	valid := parseErr == nil && f.NArg() == 0 && secretSyncAbsoluteDir(opts.source) && secretSyncAbsoluteDir(opts.destination)
	f.Visit(func(arg *flag.Flag) {
		switch arg.Name {
		case "node-id":
			valid = valid && syncNodeID.MatchString(opts.nodeID)
		case "data-dir":
			valid = valid && opts.once && secretSyncAbsoluteDir(opts.dataDir)
		case "socket-dir":
			valid = valid && opts.once && secretSyncAbsoluteDir(opts.socketDir) && opts.socketDir != opts.destination
		}
	})
	if !valid {
		_ = writeDiagError(diag, "invalid_arguments", "run 'cellglen secret-sync --help'")
		return 2
	}
	if ctx.Err() != nil {
		return 0
	}
	fail := func(err error) {
		// Errors in this command never include source paths or input bytes.
		_ = writeDiagError(diag, "secret_sync_failed", err.Error())
	}
	source, err := openSecretSyncRoot(opts.source)
	if err != nil {
		fail(fmt.Errorf("cannot open projected volume: %w", err))
		return 1
	}
	defer source.Close()
	destination, err := openSecretSyncRoot(opts.destination)
	if err != nil {
		fail(fmt.Errorf("cannot open destination volume: %w", err))
		return 1
	}
	defer destination.Close()

	var revision string
	var files []string
	sync := func() bool {
		next, published, err := syncSecretProjection(ctx, source, destination, opts, revision, files)
		if ctx.Err() != nil {
			return true
		}
		if err != nil {
			fail(err)
			return false
		}
		revision, files = next, published
		return true
	}
	ok := sync()
	if opts.once && !ok {
		return 1
	}
	if opts.once || ctx.Err() != nil {
		return 0
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			sync()
		}
	}
}

func secretSyncAbsoluteDir(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsRune(path, 0)
}

func openSecretSyncRoot(path string) (*os.File, error) {
	fd, err := unix.Open(path, secretSyncDirFlags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "volume directory"), nil
}

func openSecretSyncDir(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, secretSyncDirFlags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "volume subdirectory"), nil
}

func secretSyncComponent(name string) bool {
	return name != "." && filepath.IsLocal(name) && !strings.ContainsAny(name, "/\\")
}

func secretProjectionRevision(source *os.File) (string, error) {
	var target [256]byte
	n, err := unix.Readlinkat(int(source.Fd()), "..data", target[:])
	if err != nil {
		return "", fmt.Errorf("cannot read projected ..data: %w", err)
	}
	if n == len(target) || !secretSyncComponent(string(target[:n])) {
		return "", errors.New("projected ..data must name a local revision directory")
	}
	return string(target[:n]), nil
}

func syncSecretProjection(ctx context.Context, source, destination *os.File, opts secretSyncOptions, previous string, files []string) (string, []string, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	name, err := secretProjectionRevision(source)
	if err != nil {
		return "", nil, err
	}
	if name == previous {
		return previous, files, nil
	}
	revision, err := openSecretSyncDir(source, name)
	if err != nil {
		return "", nil, fmt.Errorf("cannot open projected revision: %w", err)
	}
	defer revision.Close()
	p := secretProjection{files: make(map[string][]byte)}
	defer func() {
		for _, data := range p.files {
			clear(data)
		}
	}()
	if err := p.read(ctx, revision, "", 0); err != nil {
		return "", nil, err
	}
	config, err := p.configure(opts)
	if err != nil {
		return "", nil, err
	}
	for _, path := range files {
		if _, ok := p.files[path]; !ok {
			return "", nil, errors.New("projected revision is missing a previously published file")
		}
	}
	if opts.dataDir != "" {
		if err := initializeSecretSyncData(opts.dataDir); err != nil {
			return "", nil, fmt.Errorf("cannot initialize private data directory: %w", err)
		}
	}
	if config == secretSyncHelper {
		if err := chmodOwnedSecretSyncDir(destination, uint32(os.Geteuid()), 0700); err != nil {
			return "", nil, fmt.Errorf("cannot protect helper policy directory: %w", err)
		}
		if opts.socketDir != "" {
			socketDir, err := openSecretSyncRoot(opts.socketDir)
			if err != nil {
				return "", nil, fmt.Errorf("cannot open helper socket directory: %w", err)
			}
			defer socketDir.Close()
			if err := chmodOwnedSecretSyncDir(socketDir, 0, 0755); err != nil {
				return "", nil, fmt.Errorf("cannot protect helper socket directory: %w", err)
			}
		}
	}
	paths := make([]string, 0, len(p.files))
	for path := range p.files {
		if path != config {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	// Make the config visible only after every referenced file is published.
	paths = append(paths, config)
	stillCurrent := func() error {
		current, err := secretProjectionRevision(source)
		if err != nil {
			return err
		}
		if current != name {
			return errors.New("projected revision changed during synchronization")
		}
		return nil
	}
	if err := publishSecretSyncFiles(ctx, destination, paths, p.files, stillCurrent); err != nil {
		return "", nil, err
	}
	return name, paths, nil
}

type secretProjection struct {
	files         map[string][]byte
	entries, size int
}

func (p *secretProjection) read(ctx context.Context, dir *os.File, prefix string, depth int) error {
	if depth > secretSyncDepthLimit {
		return errors.New("projected directory nesting exceeds the limit")
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := dir.ReadDir(32)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("cannot list projected revision")
		}
		for _, entry := range entries {
			p.entries++
			if p.entries > secretSyncEntryLimit {
				return errors.New("projected revision has too many entries")
			}
			name := entry.Name()
			if !secretSyncComponent(name) {
				return errors.New("projected revision contains an invalid path component")
			}
			path := prefix + name
			var st unix.Stat_t
			if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("cannot inspect projected entry: %w", err)
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				if path != "config" && path != "private" && !strings.HasPrefix(prefix, "private/") {
					return errors.New("unexpected directory in projected revision")
				}
				sub, err := openSecretSyncDir(dir, name)
				if err != nil {
					return fmt.Errorf("cannot open projected subdirectory: %w", err)
				}
				err = p.read(ctx, sub, path+"/", depth+1)
				sub.Close()
				if err != nil {
					return err
				}
			case unix.S_IFREG:
				switch path {
				case secretSyncController, secretSyncNode, secretSyncGateway, secretSyncHelper, secretSyncCurrentDigest, secretSyncPreviousDigest:
				default:
					if !strings.HasPrefix(prefix, "private/") {
						return errors.New("unexpected file in projected revision")
					}
				}
				data, err := readSecretSyncFile(dir, name, st, secretSyncTotalLimit-p.size)
				if err != nil {
					return err
				}
				p.files[path] = data
				p.size += len(data)
			default:
				return errors.New("projected revision contains a symlink or special file")
			}
		}
	}
}

func readSecretSyncFile(dir *os.File, name string, entry unix.Stat_t, remaining int) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open projected file: %w", err)
	}
	file := os.NewFile(uintptr(fd), "projected file")
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("cannot inspect opened projected file: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Ino != entry.Ino || st.Dev != entry.Dev {
		return nil, errors.New("projected file must be an unchanged single-link regular file")
	}
	if st.Size < 0 || st.Size > secretSyncFileLimit || st.Size > int64(remaining) {
		return nil, errors.New("projected file or revision exceeds the size limit")
	}
	data := make([]byte, int(st.Size))
	if _, err := io.ReadFull(file, data); err != nil {
		clear(data)
		return nil, errors.New("cannot read complete projected file")
	}
	var extra [1]byte
	if _, err := file.Read(extra[:]); err != io.EOF {
		clear(data)
		return nil, errors.New("projected file changed size or could not be read")
	}
	return data, nil
}

func (p *secretProjection) configure(opts secretSyncOptions) (string, error) {
	config := ""
	for _, candidate := range [...]string{secretSyncController, secretSyncNode, secretSyncGateway, secretSyncHelper} {
		if _, ok := p.files[candidate]; !ok {
			continue
		}
		if config != "" {
			return "", errors.New("projected revision contains more than one role configuration")
		}
		config = candidate
	}
	if config == "" {
		return "", errors.New("projected revision is missing a role configuration")
	}
	if config == secretSyncHelper && (!opts.once || p.entries != 1) {
		return "", errors.New("helper initialization needs a standalone vmm-helper.json and --once")
	}
	if opts.socketDir != "" && config != secretSyncHelper {
		return "", errors.New("--socket-dir requires helper initialization")
	}
	if opts.nodeID != "" && config != secretSyncNode {
		return "", errors.New("--node-id requires a projected node configuration")
	}

	data := p.files[config]
	trimmed := bytes.TrimSpace(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if len(trimmed) == 0 || trimmed[0] != '{' || uniqueJSON(decoder) != nil {
		return "", errors.New("projected configuration must contain a single JSON object with unique fields")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", errors.New("projected configuration must contain a single JSON object")
	}

	current, hasCurrent := p.files[secretSyncCurrentDigest]
	previous, hasPrevious := p.files[secretSyncPreviousDigest]
	if !hasCurrent && !hasPrevious && opts.nodeID == "" {
		return config, nil
	}
	if (hasCurrent || hasPrevious) && config != secretSyncController {
		return "", errors.New("projected API key digests require a controller configuration")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return "", errors.New("cannot decode projected configuration")
	}
	defer func() {
		for _, field := range fields {
			clear(field)
		}
	}()
	patch := func(key, value string) {
		clear(fields[key])
		fields[key], _ = json.Marshal(value)
	}
	if opts.nodeID != "" {
		patch("id", opts.nodeID)
	}
	if hasCurrent {
		current = bytes.TrimSpace(current)
		if !validSecretSyncDigest(current) {
			return "", errors.New("projected current API key digest must be 64 hexadecimal digits")
		}
		patch("apiKeySha256", string(current))
	}
	// A projected current digest owns the rotation pair. A missing optional
	// predecessor must revoke it, not fall back to a digest in the ConfigMap.
	if hasCurrent || hasPrevious {
		previous = bytes.TrimSpace(previous)
		if len(previous) != 0 && !validSecretSyncDigest(previous) {
			return "", errors.New("projected previous API key digest must be empty or 64 hexadecimal digits")
		}
		patch("previousApiKeySha256", string(previous))
	}
	patched, err := json.Marshal(fields)
	if err != nil || len(patched) > secretSyncFileLimit {
		clear(patched)
		return "", errors.New("cannot encode projected configuration within the size limit")
	}
	for _, key := range [...]string{config, secretSyncCurrentDigest, secretSyncPreviousDigest} {
		clear(p.files[key])
		delete(p.files, key)
	}
	p.files[config] = patched
	return config, nil
}

func validSecretSyncDigest(value []byte) bool {
	var digest [32]byte
	if len(value) != hex.EncodedLen(len(digest)) {
		return false
	}
	_, err := hex.Decode(digest[:], value)
	return err == nil
}

func chmodOwnedSecretSyncDir(dir *os.File, uid, mode uint32) error {
	fd := int(dir.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != uid {
		return errors.New("directory is not owned by the required user")
	}
	return unix.Fchmod(fd, mode)
}

func initializeSecretSyncData(path string) error {
	parent, err := openSecretSyncRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	dir, err := ensureSecretSyncPrivateDir(parent, filepath.Base(path))
	if err != nil {
		return err
	}
	return dir.Close()
}

func ensureSecretSyncPrivateDir(parent *os.File, name string) (*os.File, error) {
	err := unix.Mkdirat(int(parent.Fd()), name, 0700)
	if err != nil && err != unix.EEXIST {
		return nil, err
	}
	created := err == nil
	dir, err := openSecretSyncDir(parent, name)
	if err != nil {
		return nil, err
	}
	fd := int(dir.Fd())
	var st unix.Stat_t
	switch {
	case unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()):
		err = errors.New("private subdirectory must be owned by the running user")
	case created:
		// Kubernetes volume roots can pass their setgid bit to a new subdirectory.
		err = unix.Fchmod(fd, 0700)
	case st.Mode&07777 != 0700:
		err = errors.New("existing private subdirectory must have mode 0700")
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

type stagedSecretSyncFile struct {
	dir         *os.File
	final, temp string
}

func publishSecretSyncFiles(ctx context.Context, destination *os.File, paths []string, files map[string][]byte, stillCurrent func() error) error {
	dirs := map[string]*os.File{".": destination}
	defer func() {
		for name, dir := range dirs {
			if name != "." {
				dir.Close()
			}
		}
	}()
	var openDir func(string) (*os.File, error)
	openDir = func(path string) (*os.File, error) {
		if dir := dirs[path]; dir != nil {
			return dir, nil
		}
		parent, err := openDir(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		dir, err := ensureSecretSyncPrivateDir(parent, filepath.Base(path))
		if err == nil {
			dirs[path] = dir
		}
		return dir, err
	}
	staged := make([]stagedSecretSyncFile, 0, len(paths))
	defer func() {
		for _, file := range staged {
			if file.temp != "" {
				_ = unix.Unlinkat(int(file.dir.Fd()), file.temp, 0)
			}
		}
	}()
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir, err := openDir(filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("cannot prepare private destination subdirectory: %w", err)
		}
		file := stagedSecretSyncFile{dir: dir, final: filepath.Base(path)}
		if err := file.stage(files[path]); err != nil {
			return fmt.Errorf("cannot stage private destination file: %w", err)
		}
		staged = append(staged, file)
	}
	if err := stillCurrent(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range staged {
		file := &staged[i]
		fd := int(file.dir.Fd())
		if err := unix.Renameat(fd, file.temp, fd, file.final); err != nil {
			return fmt.Errorf("cannot publish private destination file: %w", err)
		}
		file.temp = ""
	}
	return nil
}

func (file *stagedSecretSyncFile) stage(data []byte) error {
	dir := int(file.dir.Fd())
	var st unix.Stat_t
	switch err := unix.Fstatat(dir, file.final, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case err == nil && !secretSyncPrivateStat(st):
		return errors.New("existing destination file is not an owned single-link regular file with mode 0600")
	case err != nil && err != unix.ENOENT:
		return err
	}
	temp := ".secret-sync-" + rand.Text()
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(fd), "staged private file")
	defer func() {
		if file.temp == "" {
			_ = unix.Unlinkat(dir, temp, 0)
		}
	}()
	err = unix.Fchmod(fd, 0600)
	if err == nil {
		err = unix.Fstat(fd, &st)
	}
	if err == nil && !secretSyncPrivateStat(st) {
		err = errors.New("staged file is not an owned single-link regular file with mode 0600")
	}
	if err == nil {
		_, err = out.Write(data)
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		file.temp = temp
	}
	return err
}

func secretSyncPrivateStat(st unix.Stat_t) bool {
	return st.Mode&(unix.S_IFMT|07777) == unix.S_IFREG|0600 && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

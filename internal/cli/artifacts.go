package cli

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed artifacts_pinned.json
var embeddedArtifactsJSON []byte

const (
	maxArtifactArchiveBytes = 256 << 20
	maxArtifactBinaryBytes  = 128 << 20
	maxArtifactKernelBytes  = 256 << 20
	maxArtifactRedirects    = 5
)

type pinnedArtifacts struct {
	FirecrackerVersion   string `json:"firecrackerVersion"`
	ArchiveURL           string `json:"archiveURL"`
	ArchiveSHA256        string `json:"archiveSHA256"`
	FirecrackerSHA256    string `json:"firecrackerSHA256"`
	KernelURL            string `json:"kernelURL"`
	KernelEmbeddedConfig string `json:"kernelEmbeddedConfig"`
	KernelSHA256         string `json:"kernelSHA256"`
}

type artifactsFetchOptions struct {
	out           string
	artifactsFile string
	dryRun        bool
}

type artifactItemResult struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	URL           string `json:"url"`
	SHA256        string `json:"sha256"`
	ArchiveSHA256 string `json:"archiveSha256,omitempty"`
	Action        string `json:"action"` // "downloaded", "skipped", "planned_download", "planned_skip"
	Bytes         int64  `json:"bytes,omitempty"`
}

type artifactsFetchResult struct {
	FirecrackerVersion string               `json:"firecrackerVersion"`
	OutDir             string               `json:"outDir"`
	DryRun             bool                 `json:"dryRun"`
	Items              []artifactItemResult `json:"items"`
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validArtifactURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Opaque == "" && !strings.ContainsAny(raw, "\x00\r\n")
}

func decodePinnedArtifacts(data []byte) (pinnedArtifacts, error) {
	var a pinnedArtifacts
	if strictJSON(data, &a) != nil {
		return a, errInput
	}
	if strings.TrimSpace(a.FirecrackerVersion) == "" ||
		!validArtifactURL(a.ArchiveURL) ||
		!validArtifactURL(a.KernelURL) ||
		!validSHA256Hex(a.ArchiveSHA256) ||
		!validSHA256Hex(a.FirecrackerSHA256) ||
		!validSHA256Hex(a.KernelSHA256) {
		return a, errInput
	}
	return a, nil
}

func loadPinnedArtifacts(filePath string) (pinnedArtifacts, error) {
	if filePath == "" {
		return decodePinnedArtifacts(embeddedArtifactsJSON)
	}
	b, err := readRegularFileBounded(filePath, 64<<10)
	if err != nil {
		return pinnedArtifacts{}, err
	}
	return decodePinnedArtifacts(b)
}

func readRegularFileBounded(path string, limit int64) ([]byte, error) {
	if !isCanonicalAbs(path) {
		return nil, errInput
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errInput
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errInput
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errInput
	}
	return b, nil
}

func newDefaultArtifactsClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxArtifactRedirects {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("redirect to non-HTTPS URL refused")
			}
			return nil
		},
	}
}

// artifactsHTTPClientFactory is overridden only in unit tests for loopback TLS servers.
var artifactsHTTPClientFactory = newDefaultArtifactsClient

func parseArtifactsFetchArgs(args []string) (artifactsFetchOptions, bool, error) {
	var o artifactsFetchOptions
	if checkSubHelp(args) != helpNone {
		return o, true, nil
	}
	f := flags("artifacts fetch")
	f.StringVar(&o.out, "out", "/opt/cellglen", "")
	f.StringVar(&o.artifactsFile, "artifacts-file", "", "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	if err := f.Parse(args); err != nil {
		return o, false, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, false, hintErr("unexpected positional argument")
	}
	if !isCanonicalAbs(o.out) {
		return o, false, hintErr("--out must be an absolute canonical path (default: /opt/cellglen)")
	}
	if o.artifactsFile != "" && !isCanonicalAbs(o.artifactsFile) {
		return o, false, hintErr("--artifacts-file must be an absolute canonical path")
	}
	return o, false, nil
}

func runArtifacts(ctx context.Context, args []string, mode string, out, diag io.Writer) int {
	emitArt := func(cmd string, data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{Code: code}
		}
		var e error
		switch mode {
		case "json":
			e = json.NewEncoder(out).Encode(r)
		case "table":
			if code != "" {
				e = writeDiagError(diag, code, hint)
			} else if res, ok := data.(artifactsFetchResult); ok {
				e = writeArtifactsFetchTable(out, res)
			}
		default:
			_, _ = fmt.Fprintln(diag, "unsupported_output")
			return 2
		}
		if e != nil {
			return 1
		}
		return exit
	}
	if len(args) == 0 || (len(args) == 1 && isHelpToken(args[0])) {
		return writeHelp(out, artifactsPrimaryHelp)
	}
	if args[0] != "fetch" {
		return emitArt("artifacts", nil, "unsupported_command", "", 7)
	}
	opts, showHelp, err := parseArtifactsFetchArgs(args[1:])
	if showHelp {
		return writeHelp(out, artifactsPrimaryHelp)
	}
	if mode != "table" && mode != "json" {
		return emitArt("artifacts fetch", nil, "unsupported_output", "", 2)
	}
	if err != nil {
		return emitArt("artifacts fetch", nil, "invalid_arguments", errorHint(err), 2)
	}
	res, code, exit := executeArtifactsFetch(ctx, opts, artifactsHTTPClientFactory())
	if code != "" {
		return emitArt("artifacts fetch", nil, code, "", exit)
	}
	return emitArt("artifacts fetch", res, "", "", 0)
}

func writeArtifactsFetchTable(out io.Writer, res artifactsFetchResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run artifact fetch plan (Firecracker %s) -> %s\n", res.FirecrackerVersion, res.OutDir)
	} else {
		fmt.Fprintf(&b, "Verified and installed Firecracker %s artifacts -> %s\n", res.FirecrackerVersion, res.OutDir)
	}
	for _, item := range res.Items {
		fmt.Fprintf(&b, "  %-11s [%-16s] %s\n", item.Name, item.Action, item.Path)
		fmt.Fprintf(&b, "              url:    %s\n", item.URL)
		fmt.Fprintf(&b, "              sha256: %s\n", item.SHA256)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func fileSHA256(path string) (string, int64, bool, error) {
	sum, n, _, ok, err := fileSHA256AndPerm(path)
	return sum, n, ok, err
}

func fileSHA256AndPerm(path string) (string, int64, os.FileMode, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "", 0, 0, false, nil
	}
	if err != nil {
		return "", 0, 0, true, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", 0, 0, true, errors.New("target is not a regular file")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, 0, true, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, st.Mode().Perm(), true, nil
}

func downloadToTempWithSHA(ctx context.Context, client *http.Client, rawURL, dir, pattern string, limit int64) (tmpPath, digest string, size int64, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", "", 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", 0, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", "", 0, err
	}
	localPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(localPath)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", "", 0, err
	}
	if n > limit {
		return "", "", 0, errors.New("download exceeds maximum size limit")
	}
	if err := f.Sync(); err != nil {
		return "", "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", "", 0, err
	}
	cleanup = false
	return localPath, hex.EncodeToString(h.Sum(nil)), n, nil
}

func isFirecrackerTarEntry(name, version string) bool {
	if strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
		return false
	}
	base := path.Base(name)
	if base == "firecracker" {
		return true
	}
	if base == "firecracker-"+version+"-x86_64" {
		return true
	}
	return strings.HasPrefix(base, "firecracker-") && !strings.HasSuffix(base, ".debug") && !strings.HasSuffix(base, ".yaml") && !strings.HasSuffix(base, ".json")
}

func extractFirecrackerFromArchive(archivePath, outDir, version, wantSHA string) (tmpPath string, size int64, err error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", 0, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", 0, err
		}
		if hdr.Typeflag != tar.TypeReg || !isFirecrackerTarEntry(hdr.Name, version) {
			continue
		}
		if hdr.Size < 0 || hdr.Size > maxArtifactBinaryBytes {
			continue
		}
		tmp, err := os.CreateTemp(outDir, ".firecracker-extract-*")
		if err != nil {
			return "", 0, err
		}
		candidate := tmp.Name()
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(tr, maxArtifactBinaryBytes+1))
		syncErr := tmp.Sync()
		closeErr := tmp.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil || n > maxArtifactBinaryBytes {
			_ = os.Remove(candidate)
			return "", 0, errors.New("extract firecracker failed")
		}
		if hex.EncodeToString(h.Sum(nil)) == wantSHA {
			return candidate, n, nil
		}
		_ = os.Remove(candidate)
	}
	return "", 0, errors.New("firecracker binary matching pinned SHA-256 not found in archive")
}

func atomicInstallFile(tmpPath, targetPath string, mode os.FileMode) error {
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(targetPath)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func executeArtifactsFetch(ctx context.Context, opts artifactsFetchOptions, client *http.Client) (artifactsFetchResult, string, int) {
	var res artifactsFetchResult
	manifest, err := loadPinnedArtifacts(opts.artifactsFile)
	if err != nil {
		return res, "invalid_artifacts_manifest", 2
	}
	if st, statErr := os.Lstat(opts.out); statErr == nil {
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return res, "unsafe_target_path", 2
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return res, "unsafe_target_path", 2
	}

	fcTarget := filepath.Join(opts.out, "firecracker")
	kernelTarget := filepath.Join(opts.out, "vmlinux")

	fcSHA, fcSize, fcPerm, fcExists, fcErr := fileSHA256AndPerm(fcTarget)
	if fcErr != nil {
		return res, "unsafe_target_path", 2
	}
	kernelSHA, kernelSize, _, kernelExists, kernelErr := fileSHA256AndPerm(kernelTarget)
	if kernelErr != nil {
		return res, "unsafe_target_path", 2
	}

	fcReady := fcExists && fcSHA == manifest.FirecrackerSHA256 && fcPerm&0111 != 0
	kernelReady := kernelExists && kernelSHA == manifest.KernelSHA256

	res = artifactsFetchResult{
		FirecrackerVersion: manifest.FirecrackerVersion,
		OutDir:             opts.out,
		DryRun:             opts.dryRun,
	}

	if opts.dryRun {
		fcAction := "planned_download"
		if fcReady {
			fcAction = "planned_skip"
		}
		kAction := "planned_download"
		if kernelReady {
			kAction = "planned_skip"
		}
		res.Items = []artifactItemResult{
			{
				Name:          "firecracker",
				Path:          fcTarget,
				URL:           manifest.ArchiveURL,
				SHA256:        manifest.FirecrackerSHA256,
				ArchiveSHA256: manifest.ArchiveSHA256,
				Action:        fcAction,
				Bytes:         fcSize,
			},
			{
				Name:   "vmlinux",
				Path:   kernelTarget,
				URL:    manifest.KernelURL,
				SHA256: manifest.KernelSHA256,
				Action: kAction,
				Bytes:  kernelSize,
			},
		}
		return res, "", 0
	}

	if err := os.MkdirAll(opts.out, 0755); err != nil {
		return artifactsFetchResult{}, "out_dir_create_failed", 1
	}

	fcItem := artifactItemResult{
		Name:          "firecracker",
		Path:          fcTarget,
		URL:           manifest.ArchiveURL,
		SHA256:        manifest.FirecrackerSHA256,
		ArchiveSHA256: manifest.ArchiveSHA256,
	}
	if fcReady {
		fcItem.Action = "skipped"
		fcItem.Bytes = fcSize
	} else {
		archiveTmp, gotArchiveSHA, _, dlErr := downloadToTempWithSHA(ctx, client, manifest.ArchiveURL, opts.out, ".firecracker-archive-*", maxArtifactArchiveBytes)
		if dlErr != nil {
			return artifactsFetchResult{}, "artifact_download_failed", 1
		}
		defer os.Remove(archiveTmp)
		if gotArchiveSHA != manifest.ArchiveSHA256 {
			return artifactsFetchResult{}, "archive_sha256_mismatch", 1
		}
		binTmp, binSize, extErr := extractFirecrackerFromArchive(archiveTmp, opts.out, manifest.FirecrackerVersion, manifest.FirecrackerSHA256)
		if extErr != nil {
			return artifactsFetchResult{}, "firecracker_sha256_mismatch", 1
		}
		if err := atomicInstallFile(binTmp, fcTarget, 0755); err != nil {
			_ = os.Remove(binTmp)
			return artifactsFetchResult{}, "artifact_install_failed", 1
		}
		fcItem.Action = "downloaded"
		fcItem.Bytes = binSize
	}

	kernelItem := artifactItemResult{
		Name:   "vmlinux",
		Path:   kernelTarget,
		URL:    manifest.KernelURL,
		SHA256: manifest.KernelSHA256,
	}
	if kernelReady {
		kernelItem.Action = "skipped"
		kernelItem.Bytes = kernelSize
	} else {
		kernelTmp, gotKernelSHA, kSize, dlErr := downloadToTempWithSHA(ctx, client, manifest.KernelURL, opts.out, ".vmlinux-download-*", maxArtifactKernelBytes)
		if dlErr != nil {
			return artifactsFetchResult{}, "artifact_download_failed", 1
		}
		if gotKernelSHA != manifest.KernelSHA256 {
			_ = os.Remove(kernelTmp)
			return artifactsFetchResult{}, "kernel_sha256_mismatch", 1
		}
		if err := atomicInstallFile(kernelTmp, kernelTarget, 0644); err != nil {
			_ = os.Remove(kernelTmp)
			return artifactsFetchResult{}, "artifact_install_failed", 1
		}
		kernelItem.Action = "downloaded"
		kernelItem.Bytes = kSize
	}

	res.Items = []artifactItemResult{fcItem, kernelItem}
	return res, "", 0
}

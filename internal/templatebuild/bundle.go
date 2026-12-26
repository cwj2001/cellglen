package templatebuild

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

const BundleSchema = "cellglen.template.bundle/1"

const (
	maxBundleBytes  = 5 << 40 // S3's maximum object size, also the expanded size ceiling.
	maxAppJSONBytes = 1 << 16
	tarBlockBytes   = 512
)

// The order is part of the manifest encoding and the order used by PackBundle.
var bundleNames = [...]string{"manifest.json", "rootfs.ext4", "snapshot.mem", "snapshot.state", "template.json"}

type BundleFile struct {
	Name       string `json:"name"`
	RawBytes   int64  `json:"rawBytes"`
	RawSHA256  string `json:"rawSHA256,omitempty"`  // JSON files and v2 restore artifacts
	RootSHA256 string `json:"rootSHA256,omitempty"` // v3 restore artifacts only
	Mode       uint32 `json:"mode"`
}

type BundleManifest struct {
	Schema           string              `json:"schema"`
	TemplateID       string              `json:"templateID"`
	BuildID          string              `json:"buildID"`
	ManifestSHA256   string              `json:"manifestSHA256"`
	CreatedAt        time.Time           `json:"createdAt"`
	Profile          imagespec.Profile   `json:"profile"`
	TemplateManifest fctemplate.Manifest `json:"templateManifest"`
	Files            []BundleFile        `json:"files"`
	BundleBytes      int64               `json:"bundleBytes"`
	BundleSHA256     string              `json:"bundleSHA256"`
}

func (m BundleManifest) Validate() error {
	if m.Schema != BundleSchema || !ValidTemplateID(m.TemplateID) || !ValidBuildID(m.BuildID) || m.CreatedAt.IsZero() ||
		!bundleDigestOK(m.ManifestSHA256) || !bundleDigestOK(m.BundleSHA256) || m.BundleBytes < 1 || m.BundleBytes > maxBundleBytes {
		return errors.New("invalid template bundle manifest")
	}
	identity, err := m.TemplateManifest.Identity()
	if err != nil || m.ManifestSHA256 != identity || m.Profile != bundleProfile(m.TemplateManifest) {
		return errors.New("template bundle identity or profile mismatch")
	}
	names := bundleNames[:]
	if len(m.Files) == len(names)-1 {
		names = names[1:]
	}
	if len(m.Files) != len(names) {
		return errors.New("invalid template bundle file list")
	}
	var expanded int64 = 2 * tarBlockBytes
	for i, f := range m.Files {
		if f.Name != names[i] || f.RawBytes < 1 || f.RawBytes > maxBundleBytes || f.Mode > 0777 {
			return fmt.Errorf("invalid template bundle file metadata for %q", names[i])
		}
		expanded += tarBlockBytes + paddedTarSize(f.RawBytes)
		if expanded > maxBundleBytes {
			return errors.New("expanded template bundle exceeds size limit")
		}
		size, digest := templateArtifact(m.TemplateManifest, f.Name)
		if size == 0 {
			if f.RawBytes > metadataLimit(m.TemplateManifest, f.Name) || !bundleDigestOK(f.RawSHA256) || f.RootSHA256 != "" {
				return fmt.Errorf("invalid template bundle metadata for %q", f.Name)
			}
			continue
		}
		raw, root := digest, ""
		if m.TemplateManifest.Schema == fctemplate.SchemaV3 {
			raw, root = "", digest
		}
		if f.RawBytes != size || f.RawSHA256 != raw || f.RootSHA256 != root {
			return fmt.Errorf("template bundle file %q disagrees with Firecracker manifest", f.Name)
		}
	}
	return nil
}

func bundleDigestOK(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func metadataLimit(m fctemplate.Manifest, name string) int64 {
	if name == "template.json" {
		return m.ManifestLimit()
	}
	return maxAppJSONBytes
}

func templateArtifact(m fctemplate.Manifest, name string) (int64, string) {
	switch name {
	case "rootfs.ext4":
		return m.RootfsBytes, m.RootfsSHA256
	case "snapshot.mem":
		return m.SnapshotMemBytes, m.SnapshotMemSHA256
	case "snapshot.state":
		return m.SnapshotStateBytes, m.SnapshotStateSHA256
	default:
		return 0, ""
	}
}

func bundleProfile(m fctemplate.Manifest) imagespec.Profile {
	return imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}
}

func paddedTarSize(n int64) int64 { return (n + tarBlockBytes - 1) &^ (tarBlockBytes - 1) }

type bundleByteCount int64

func (c *bundleByteCount) Write(p []byte) (int, error) {
	*c += bundleByteCount(len(p))
	return len(p), nil
}

type bundleContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r bundleContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// PackBundle writes the compressed tar and computes both levels of digests as
// the bytes pass through. Callers must discard dst if any step fails.
func PackBundle(ctx context.Context, templateID, buildID, srcDir string, dst io.Writer) (BundleManifest, error) {
	if !ValidTemplateID(templateID) || !ValidBuildID(buildID) {
		return BundleManifest{}, ErrInvalidSpec
	}
	if err := ctx.Err(); err != nil {
		return BundleManifest{}, err
	}
	dir, err := openBundleDirectory(srcDir, false, nil)
	if err != nil {
		return BundleManifest{}, err
	}
	defer dir.Close()
	path := bundleFDPath(dir.Fd()) + "/."
	m, err := fctemplate.Read(path)
	if err != nil {
		return BundleManifest{}, err
	}
	identity, err := m.Identity()
	if err != nil {
		return BundleManifest{}, err
	}
	manifest := BundleManifest{
		Schema: BundleSchema, TemplateID: templateID, BuildID: buildID, ManifestSHA256: identity,
		CreatedAt: time.Now().UTC(), Profile: bundleProfile(m), TemplateManifest: m,
		Files: make([]BundleFile, 0, len(bundleNames)),
	}
	var size bundleByteCount
	sha := sha256.New()
	encoder, err := zstd.NewWriter(io.MultiWriter(dst, sha, &size), zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return BundleManifest{}, err
	}
	archive := tar.NewWriter(encoder)
	for _, name := range bundleNames {
		f, err := packBundleFile(ctx, dir, archive, name, m)
		if errors.Is(err, os.ErrNotExist) && name == "manifest.json" {
			continue
		}
		if err != nil {
			_ = encoder.Close()
			return BundleManifest{}, fmt.Errorf("pack %q: %w", name, err)
		}
		manifest.Files = append(manifest.Files, f)
	}
	if err := errors.Join(archive.Close(), encoder.Close(), ctx.Err()); err != nil {
		return BundleManifest{}, err
	}
	manifest.BundleBytes, manifest.BundleSHA256 = int64(size), hex.EncodeToString(sha.Sum(nil))
	if err := manifest.Validate(); err != nil {
		return BundleManifest{}, err
	}
	return manifest, nil
}

func packBundleFile(ctx context.Context, dir *os.File, archive *tar.Writer, name string, m fctemplate.Manifest) (BundleFile, error) {
	file, err := openBundleRegularAt(int(dir.Fd()), name)
	if err != nil {
		return BundleFile{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return BundleFile{}, err
	}
	size := info.Size()
	expectedSize, expectedDigest := templateArtifact(m, name)
	if size < 1 || size > maxBundleBytes || (expectedSize == 0 && size > metadataLimit(m, name)) {
		return BundleFile{}, errors.New("invalid template file size")
	}
	if expectedSize != 0 && size != expectedSize {
		return BundleFile{}, errors.New("template file size changed during packing")
	}
	mode := info.Mode().Perm()
	// GNU permits large raw disks without hidden PAX extension records.
	if err := archive.WriteHeader(&tar.Header{Name: name, Size: size, Mode: int64(mode), Typeflag: tar.TypeReg, Format: tar.FormatGNU}); err != nil {
		return BundleFile{}, err
	}
	if expectedSize != 0 && m.Schema == fctemplate.SchemaV3 {
		// Authenticate the bytes being packed. The archive has its own
		// independent compressed SHA-256.
		if err := fctemplate.VerifyStreamV3(ctx, io.TeeReader(file, archive), nil, size, expectedDigest); err != nil {
			return BundleFile{}, err
		}
		if n, err := file.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			return BundleFile{}, errors.New("template file changed during packing")
		}
		return BundleFile{Name: name, RawBytes: size, RootSHA256: expectedDigest, Mode: uint32(mode)}, nil
	}
	sha := sha256.New()
	var manifestJSON bytes.Buffer
	var dst io.Writer = io.MultiWriter(archive, sha)
	if name == "template.json" {
		dst = io.MultiWriter(archive, sha, &manifestJSON)
	}
	n, err := io.Copy(dst, io.LimitReader(bundleContextReader{ctx, file}, size+1))
	if err != nil {
		return BundleFile{}, err
	}
	if n != size {
		return BundleFile{}, errors.New("template file changed during packing")
	}
	if name == "template.json" {
		var actual fctemplate.Manifest
		if json.Unmarshal(manifestJSON.Bytes(), &actual) != nil || actual != m {
			return BundleFile{}, errors.New("Firecracker manifest changed during packing")
		}
	}
	digest := hex.EncodeToString(sha.Sum(nil))
	if expectedDigest != "" && digest != expectedDigest {
		return BundleFile{}, errors.New("template file SHA256 changed during packing")
	}
	return BundleFile{Name: name, RawBytes: size, RawSHA256: digest, Mode: uint32(mode)}, nil
}

// UnpackBundle authenticates the transfer and each extracted file in one pass.
// Extracted files are read-only (0400), and existing entries are never overwritten.
func UnpackBundle(ctx context.Context, src io.Reader, expected BundleManifest, destDir string) (fctemplate.Manifest, error) {
	if err := expected.Validate(); err != nil {
		return fctemplate.Manifest{}, err
	}
	if err := ctx.Err(); err != nil {
		return fctemplate.Manifest{}, err
	}
	dir, err := openBundleDirectory(destDir, true, nil)
	if err != nil {
		return fctemplate.Manifest{}, err
	}
	defer dir.Close()
	var created [len(bundleNames)]bool
	committed := false
	defer func() {
		if !committed {
			for i, yes := range created[:len(expected.Files)] {
				if yes {
					_ = unix.Unlinkat(int(dir.Fd()), expected.Files[i].Name, 0)
				}
			}
		}
	}()

	var compressedSize, decodedSize bundleByteCount
	sha := sha256.New()
	compressed := io.TeeReader(io.LimitReader(bundleContextReader{ctx, src}, expected.BundleBytes+1), io.MultiWriter(sha, &compressedSize))
	decoder, err := zstd.NewReader(compressed, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20), zstd.WithDecoderMaxMemory(8<<20))
	if err != nil {
		return fctemplate.Manifest{}, err
	}
	defer decoder.Close()
	var expanded int64 = 2 * tarBlockBytes
	for _, f := range expected.Files {
		expanded += tarBlockBytes + paddedTarSize(f.RawBytes)
	}
	decoded := io.TeeReader(io.LimitReader(bundleContextReader{ctx, decoder}, expanded+1), &decodedSize)
	archive := tar.NewReader(decoded)
	var offset int64
	var manifestJSON bytes.Buffer
	for range expected.Files {
		header, err := archive.Next()
		if err != nil {
			return fctemplate.Manifest{}, fmt.Errorf("read template bundle tar header: %w", err)
		}
		i := sort.Search(len(expected.Files), func(i int) bool { return expected.Files[i].Name >= header.Name })
		if i == len(expected.Files) || expected.Files[i].Name != header.Name || created[i] {
			return fctemplate.Manifest{}, fmt.Errorf("unexpected template bundle file %q", header.Name)
		}
		f := expected.Files[i]
		offset += tarBlockBytes
		// A larger offset indicates a hidden PAX/GNU extension consumed by tar.Reader.
		if int64(decodedSize) != offset || header.Typeflag != tar.TypeReg || header.Linkname != "" || header.Size != f.RawBytes || header.Mode != int64(f.Mode) {
			return fctemplate.Manifest{}, fmt.Errorf("invalid template bundle tar header for %q", f.Name)
		}
		file, err := createBundleFileAt(int(dir.Fd()), f.Name)
		if err != nil {
			return fctemplate.Manifest{}, err
		}
		created[i] = true
		var evidence io.Writer
		if f.Name == "template.json" {
			manifestJSON.Grow(int(f.RawBytes))
			evidence = &manifestJSON
		}
		if err := unpackBundleFile(ctx, file, archive, f, evidence); err != nil {
			return fctemplate.Manifest{}, fmt.Errorf("unpack %q: %w", f.Name, err)
		}
		offset += paddedTarSize(f.RawBytes)
	}
	if _, err := archive.Next(); !errors.Is(err, io.EOF) || int64(decodedSize) != expanded {
		if err != nil && !errors.Is(err, io.EOF) {
			return fctemplate.Manifest{}, err
		}
		return fctemplate.Manifest{}, errors.New("invalid template bundle tar terminator")
	}
	// Drive zstd to EOF (including checksum/trailer validation), then check
	// that the compressed source itself ended exactly at the declared length.
	if n, err := io.Copy(io.Discard, decoded); err != nil || n != 0 {
		if err != nil {
			return fctemplate.Manifest{}, err
		}
		return fctemplate.Manifest{}, errors.New("unexpected data after template bundle tar")
	}
	if _, err := io.Copy(io.Discard, compressed); err != nil {
		return fctemplate.Manifest{}, err
	}
	if int64(compressedSize) != expected.BundleBytes || hex.EncodeToString(sha.Sum(nil)) != expected.BundleSHA256 {
		return fctemplate.Manifest{}, errors.New("template bundle size or SHA256 mismatch")
	}
	var m fctemplate.Manifest
	if err := json.Unmarshal(manifestJSON.Bytes(), &m); err != nil {
		return fctemplate.Manifest{}, fmt.Errorf("decode streamed Firecracker manifest: %w", err)
	}
	// Validate already bound the full manifest and every restore digest to its
	// identity. The extracted bytes were checked against those digests above.
	if m != expected.TemplateManifest {
		return fctemplate.Manifest{}, errors.New("unpacked Firecracker manifest identity mismatch")
	}
	if err := ctx.Err(); err != nil {
		return fctemplate.Manifest{}, err
	}
	if err := dir.Sync(); err != nil {
		return fctemplate.Manifest{}, err
	}
	committed = true
	return m, nil
}

func unpackBundleFile(ctx context.Context, file *os.File, archive io.Reader, expected BundleFile, evidence io.Writer) (err error) {
	defer func() { err = errors.Join(err, file.Close()) }()
	// Cap the write itself as well as checking tar headers and decoded size.
	if expected.RootSHA256 != "" {
		if err := fctemplate.VerifyStreamV3(ctx, archive, file, expected.RawBytes, expected.RootSHA256); err != nil {
			return err
		}
	} else {
		sha := sha256.New()
		dst := io.MultiWriter(file, sha)
		if evidence != nil {
			dst = io.MultiWriter(dst, evidence)
		}
		n, err := io.CopyN(dst, archive, expected.RawBytes)
		if err != nil {
			return err
		}
		if n != expected.RawBytes || hex.EncodeToString(sha.Sum(nil)) != expected.RawSHA256 {
			return errors.New("template file size or SHA256 mismatch")
		}
	}
	if err := file.Chmod(0400); err != nil {
		return err
	}
	return file.Sync()
}

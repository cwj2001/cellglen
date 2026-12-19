package templatebuild

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"golang.org/x/sys/unix"
)

type S3ArtifactStore struct {
	client *minio.Client
	bucket string
	prefix string
	limit  int64
}

// OpenStore has already applied checkpointstore.ValidateConfigFields.
func openS3ArtifactStore(cfg checkpointstore.Config, prefix string) (*S3ArtifactStore, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, checkpointstore.ErrInvalid
	}
	secret, err := readS3TrustFile(cfg.CredentialsFile, false, 16<<10)
	if err != nil {
		return nil, err
	}
	var credential struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	decoder := json.NewDecoder(bytes.NewReader(secret))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&credential) != nil || decoder.Decode(new(any)) != io.EOF || credential.AccessKey == "" || credential.SecretKey == "" {
		return nil, checkpointstore.ErrInvalid
	}

	// Match the checkpoint store's host-only trust model. Never use the
	// environment proxy or ambient S3 credentials, and preserve the endpoint's
	// TLS name even when dialing operator-pinned IPs.
	secure := u.Scheme == "https"
	var tlsConfig *tls.Config
	if secure {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, checkpointstore.ErrInvalid
		}
		if cfg.CAFile != "" {
			pem, err := readS3TrustFile(cfg.CAFile, true, 1<<20)
			if err != nil {
				return nil, err
			}
			if !roots.AppendCertsFromPEM(pem) {
				return nil, checkpointstore.ErrInvalid
			}
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}
	} else {
		slog.Warn("opening template artifact store over insecure HTTP; not recommended for production", "endpointHost", u.Host, "bucket", cfg.Bucket)
	}
	addresses := append([]string(nil), cfg.Addresses...)
	port := u.Port()
	if port == "" {
		port = "80"
		if secure {
			port = "443"
		}
	}
	hostAddress := net.JoinHostPort(u.Hostname(), port)
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		DisableCompression:    true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != hostAddress {
				return nil, checkpointstore.ErrUnavailable
			}
			if len(addresses) == 0 {
				return dialer.DialContext(ctx, network, address)
			}
			for _, ip := range addresses {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return conn, nil
				}
				if ctx.Err() != nil {
					break
				}
			}
			return nil, checkpointstore.ErrUnavailable
		},
	}
	client, err := minio.New(u.Host, &minio.Options{
		Creds: credentials.NewStaticV4(credential.AccessKey, credential.SecretKey, ""), Secure: secure,
		Region: cfg.Region, BucketLookup: minio.BucketLookupPath, MaxRetries: 1,
		Transport: s3EndpointTransport{base: transport, scheme: u.Scheme, host: u.Host},
	})
	if err != nil {
		return nil, checkpointstore.ErrInvalid
	}
	return &S3ArtifactStore{client: client, bucket: cfg.Bucket, prefix: prefix, limit: cfg.MaxArchiveBytes}, nil
}

type s3EndpointTransport struct {
	base         http.RoundTripper
	scheme, host string
}

func (t s3EndpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.scheme || req.URL.Host != t.host || req.URL.User != nil || (req.Host != "" && req.Host != t.host) {
		return nil, checkpointstore.ErrUnavailable
	}
	return t.base.RoundTrip(req)
}

func trustedS3CertDir(fd int) bool {
	var stat unix.Stat_t
	return unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR &&
		(stat.Uid == 0 || int(stat.Uid) == os.Geteuid()) && (stat.Mode&0022 == 0 || stat.Mode&unix.S_ISVTX != 0)
}

func validS3TrustFile(file *os.File, cert bool) bool {
	var stat unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 {
		return false
	}
	if cert {
		return stat.Mode&0022 == 0 && (stat.Uid == 0 || int(stat.Uid) == os.Geteuid())
	}
	return int(stat.Uid) == os.Geteuid() && stat.Mode&0777 == 0600
}

func readS3TrustFile(path string, cert bool, limit int64) ([]byte, error) {
	var check func(int) bool
	if cert {
		check = trustedS3CertDir
	}
	dir, err := openBundleDirectory(filepath.Dir(path), false, check)
	if err != nil {
		return nil, checkpointstore.ErrPrivatePath
	}
	defer dir.Close()
	file, err := openBundleRegularAt(int(dir.Fd()), filepath.Base(path))
	if err != nil {
		return nil, checkpointstore.ErrPrivatePath
	}
	defer file.Close()
	if !validS3TrustFile(file, cert) {
		return nil, checkpointstore.ErrPrivatePath
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit || !validS3TrustFile(file, cert) {
		return nil, checkpointstore.ErrPrivatePath
	}
	return data, nil
}

func (s *S3ArtifactStore) key(templateID, buildID, name string) string {
	return s.prefix + "/" + templateID + "/" + buildID + "/" + name
}

func (s *S3ArtifactStore) Publish(ctx context.Context, templateID, buildID string, m BundleManifest, bundlePath string) error {
	if err := checkPublishedManifest(m, templateID, buildID, s.limit); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := openBundleRegularPath(bundlePath)
	if err != nil {
		return err
	}
	defer file.Close()
	var before unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return err
	}
	if before.Size != m.BundleBytes {
		return errors.New("template bundle upload size mismatch")
	}
	if err := copyVerifiedBundle(ctx, io.Discard, file, m); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}

	// A conditional create on both keys protects immutable build IDs; the
	// manifest is the commit marker and is only written after the archive.
	bundleOpts := minio.PutObjectOptions{ContentType: "application/zstd"}
	bundleOpts.SetMatchETagExcept("*")
	if _, err := s.client.PutObject(ctx, s.bucket, s.key(templateID, buildID, bundleObjectName), file, m.BundleBytes, bundleOpts); err != nil {
		return artifactS3Error(ctx, err)
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return err
	}
	if after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim || after.Nlink != 1 {
		return errors.New("template bundle changed during upload")
	}
	manifestOpts := minio.PutObjectOptions{ContentType: "application/json", DisableMultipart: true}
	manifestOpts.SetMatchETagExcept("*")
	_, err = s.client.PutObject(ctx, s.bucket, s.key(templateID, buildID, bundleManifestName), bytes.NewReader(data), int64(len(data)), manifestOpts)
	return artifactS3Error(ctx, err)
}

func (s *S3ArtifactStore) GetManifest(ctx context.Context, templateID, buildID string) (BundleManifest, error) {
	if err := checkBundleAddress(templateID, buildID); err != nil {
		return BundleManifest{}, err
	}
	r, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, s.key(templateID, buildID, bundleManifestName), minio.GetObjectOptions{})
	if err != nil {
		return BundleManifest{}, artifactS3Error(ctx, err)
	}
	defer r.Close()
	if info.Size < 1 || info.Size > maxBundleManifestBytes {
		return BundleManifest{}, errors.New("invalid stored template bundle manifest size")
	}
	return readPublishedManifest(ctx, r, templateID, buildID, s.limit)
}

func (s *S3ArtifactStore) OpenBundle(ctx context.Context, templateID, buildID string) (io.ReadCloser, BundleManifest, error) {
	m, err := s.GetManifest(ctx, templateID, buildID)
	if err != nil {
		return nil, BundleManifest{}, err
	}
	r, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, s.key(templateID, buildID, bundleObjectName), minio.GetObjectOptions{})
	if err != nil {
		return nil, BundleManifest{}, artifactS3Error(ctx, err)
	}
	if info.Size != m.BundleBytes {
		r.Close()
		return nil, BundleManifest{}, errors.New("invalid stored template bundle size")
	}
	return r, m, nil
}

func (s *S3ArtifactStore) Delete(ctx context.Context, templateID string) error {
	if !ValidTemplateID(templateID) {
		return ErrInvalidSpec
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	prefix := s.prefix + "/" + templateID + "/"
	for obj := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if obj.Err != nil {
			return artifactS3Error(ctx, obj.Err)
		}
		relative, ok := strings.CutPrefix(obj.Key, prefix)
		if !ok {
			return errors.New("S3 listed an object outside the requested template prefix")
		}
		buildID, name, ok := strings.Cut(relative, "/")
		if !ok || !ValidBuildID(buildID) || (name != bundleObjectName && name != bundleManifestName) {
			continue
		}
		if err := s.client.RemoveObject(ctx, s.bucket, s.key(templateID, buildID, name), minio.RemoveObjectOptions{}); err != nil {
			return artifactS3Error(ctx, err)
		}
	}
	return ctx.Err()
}

func artifactS3Error(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	response := minio.ToErrorResponse(err)
	switch response.StatusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		return ErrConflict
	}
	return checkpointstore.ErrUnavailable
}

package checkpointstore

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

var checkpointID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func endpointURL(value string, allowInsecureHTTP bool) (*url.URL, bool) {
	u, err := url.Parse(value)
	if err != nil {
		return nil, false
	}
	schemeOK := u.Scheme == "https" || (allowInsecureHTTP && u.Scheme == "http")
	return u, schemeOK && u.Host != "" && u.Hostname() != "" && u.User == nil && (u.Path == "" || u.Path == "/") && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == ""
}

// Open validates host-only configuration and constructs a strict S3 client.
// It does not probe/create buckets or change ACLs. Provision a private bucket
// and an operator credential outside this module; guest IAM is never loaded.
func Open(config Config) (*Store, error) {
	u, err := configFieldsEndpoint(config)
	if err != nil {
		return nil, err
	}
	secret, err := readPrivate(config.CredentialsFile, 16*1024)
	if err != nil {
		return nil, err
	}
	var credential struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	if decodeStrict(secret, &credential) != nil || credential.AccessKey == "" || credential.SecretKey == "" {
		return nil, ErrInvalid
	}
	secure := u.Scheme == "https"
	var tlsConfig *tls.Config
	if secure {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, ErrInvalid
		}
		if config.CAFile != "" {
			pem, readErr := readPublicCert(config.CAFile, 1024*1024)
			if readErr != nil {
				return nil, readErr
			}
			if !roots.AppendCertsFromPEM(pem) {
				return nil, ErrInvalid
			}
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}
	} else {
		slog.Warn("opening checkpoint store over insecure HTTP; not recommended for production", "endpointHost", u.Host, "bucket", config.Bucket)
	}
	addresses := append([]string(nil), config.Addresses...)
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	port := u.Port()
	if port == "" {
		if secure {
			port = "443"
		} else {
			port = "80"
		}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		DisableCompression:    true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != net.JoinHostPort(u.Hostname(), port) {
				return nil, ErrUnavailable
			}
			if len(addresses) == 0 {
				return dialer.DialContext(ctx, network, address)
			}
			for _, ip := range addresses {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if dialErr == nil {
					return conn, nil
				}
				if ctx.Err() != nil {
					break
				}
			}
			return nil, ErrUnavailable
		},
	}
	client, err := minio.New(u.Host, &minio.Options{Creds: credentials.NewStaticV4(credential.AccessKey, credential.SecretKey, ""), Secure: secure, Region: config.Region, BucketLookup: minio.BucketLookupPath, Transport: endpointTransport{base: transport, scheme: u.Scheme, host: u.Host}, MaxRetries: 1})
	if err != nil {
		return nil, ErrInvalid
	}
	config.Addresses = addresses
	return &Store{client: client, config: config}, nil
}

// MinIO redirects/region responses cannot redirect operator credentials to an
// arbitrary host or downgrade schemes. No URL or address from an artifact is
// ever used for network IO.
type endpointTransport struct {
	base   http.RoundTripper
	scheme string
	host   string
}

func (t endpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.scheme || req.URL.Host != t.host || req.URL.User != nil || (req.Host != "" && req.Host != t.host) {
		return nil, ErrUnavailable
	}
	return t.base.RoundTrip(req)
}

func decodeStrict(data []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return ErrCorrupt
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return ErrCorrupt
	}
	return nil
}

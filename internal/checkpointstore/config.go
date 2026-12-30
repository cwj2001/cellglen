package checkpointstore

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/minio/minio-go/v7"
)

var checkpointID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// UnmarshalJSON accepts the original field names and their documented
// camelCase aliases without letting one spelling override another.
func (c *Config) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return errors.New("checkpoint store configuration must be a JSON object")
	}

	next := *c
	seen := make(map[any]struct{})
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errors.New("invalid checkpoint store configuration key")
		}
		field := checkpointConfigField(&next, key)
		if field == nil {
			return fmt.Errorf("checkpoint store configuration: unknown field %q", key)
		}
		// Aliases of the same logical field share the same destination.
		if _, duplicate := seen[field]; duplicate {
			return fmt.Errorf("duplicate checkpoint store configuration field %q", key)
		}
		seen[field] = struct{}{}

		if addresses, ok := field.(*[]string); ok {
			err = decodeConfigAddresses(d, addresses)
		} else {
			err = d.Decode(&nonNullConfigField{field})
		}
		if err != nil {
			return fmt.Errorf("checkpoint store configuration field %q: %w", key, err)
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return errors.New("invalid checkpoint store configuration object")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected content after checkpoint store configuration")
	}
	*c = next
	return nil
}

type nonNullConfigField struct {
	target any
}

func (v *nonNullConfigField) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		return errors.New("null is not allowed")
	}
	return json.Unmarshal(data, v.target)
}

func decodeConfigAddresses(d *json.Decoder, target *[]string) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	if token == nil {
		*target = nil
		return nil
	}
	if token != json.Delim('[') {
		return errors.New("expected an array of strings")
	}
	addresses := []string{}
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		address, ok := token.(string)
		if !ok {
			return errors.New("expected a string address")
		}
		addresses = append(addresses, address)
	}
	if token, err := d.Token(); err != nil || token != json.Delim(']') {
		return errors.New("invalid address array")
	}
	*target = addresses
	return nil
}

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
	client, err := OpenS3Client(config)
	if err != nil {
		return nil, err
	}
	return &Store{client: client, config: config}, nil
}

// OpenS3Client builds the host-only client shared by checkpoint, volume and
// template artifacts. Credential discovery happens on demand, not at startup.
func OpenS3Client(config Config) (*minio.Client, error) {
	u, err := configFieldsEndpoint(config)
	if err != nil {
		return nil, err
	}
	creds, err := s3Credentials(config)
	if err != nil {
		return nil, err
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
		slog.Warn("opening S3 store over insecure HTTP; not recommended for production", "endpointHost", u.Host, "bucket", config.Bucket)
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
	client, err := minio.New(u.Host, &minio.Options{Creds: creds, Secure: secure, Region: config.Region, BucketLookup: minio.BucketLookupPath, Transport: endpointTransport{base: transport, scheme: u.Scheme, host: u.Host}, MaxRetries: 1})
	if err != nil {
		return nil, ErrInvalid
	}
	return client, nil
}

// MinIO redirects/region responses cannot redirect operator credentials to an
// arbitrary host or downgrade schemes. No URL or address from an artifact is
// ever used for network IO.
type endpointTransport struct {
	base   http.RoundTripper
	scheme string
	host   string
}

// minio-go v7.0.90 has no If-Match field on RemoveObjectOptions. Carry the
// observed version only to the conditional DELETE on the pinned transport.
type gcDeleteETag struct{}

func (t endpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.scheme || req.URL.Host != t.host || req.URL.User != nil || (req.Host != "" && req.Host != t.host) {
		return nil, ErrUnavailable
	}
	if req.Method == http.MethodDelete {
		if etag, ok := req.Context().Value(gcDeleteETag{}).(string); ok {
			req = req.Clone(req.Context())
			req.Header.Set("If-Match", `"`+etag+`"`)
		}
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

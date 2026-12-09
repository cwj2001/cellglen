package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// ErrStorageBusy means normal unmount refused. No forced or lazy unmount is used;
// retained dataset handles and all workloads remain intact.
var ErrStorageBusy = errors.New("storage refresh cannot unmount dataset while handles are retained")

// ErrStorageNotApplicable rejects credential work for explicit private-disk-only
// instances before any freeze, guest request or credential access.
var ErrStorageNotApplicable = errors.New("storage credential refresh is not applicable to storageMode none")

func validateInstanceStorage(i core.Instance, storage core.Storage) error {
	if err := core.ValidateStorageMode(i.StorageMode, i.StorageBindingID); err != nil {
		return err
	}
	if i.StorageMode == "none" {
		if !storage.Empty() {
			return errors.New("storageMode none conflicts with business storage configuration")
		}
		return nil
	}
	return ValidateStorage(storage)
}

// ErrStorageThawUncertain preserves refresh failure identity without claiming
// that the workload resumed when the deferred thaw itself failed.
var ErrStorageThawUncertain = errors.New("storage refresh workload thaw unconfirmed")
var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
var hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}[A-Za-z0-9]$`)
var regionName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

func ValidateStorage(s core.Storage) error {
	if len(s.ReadinessSHA256) != sha256.Size*2 {
		return errors.New("storage readiness SHA256 requires exactly 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(s.ReadinessSHA256); err != nil {
		return errors.New("storage readiness SHA256 requires exactly 64 hexadecimal characters")
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || strings.ContainsAny(s.Endpoint, ",\r\n\x00 ") {
		return errors.New("storage requires a plain HTTPS origin without userinfo, query or path")
	}
	host := u.Hostname()
	ip, ipErr := netip.ParseAddr(host)
	if host == "" || (!hostname.MatchString(host) && ipErr != nil) || (ipErr == nil && !ip.Is4()) {
		return errors.New("storage endpoint requires a hostname or specific IPv4")
	}
	if u.Port() != "" {
		p, e := strconv.Atoi(u.Port())
		if e != nil || p < 1 || p > 65535 {
			return errors.New("invalid storage port")
		}
	}
	if !bucketName.MatchString(s.Bucket) || strings.Contains(s.Bucket, "..") || strings.Contains(s.Bucket, ".-") || strings.Contains(s.Bucket, "-.") {
		return errors.New("invalid S3 bucket")
	}
	if _, err = netip.ParseAddr(s.Bucket); err == nil {
		return errors.New("bucket must not be an IP address")
	}
	if !regionName.MatchString(s.Region) || len(s.Addresses) == 0 || len(s.Addresses) > 16 {
		return errors.New("storage requires fixed region and pinned addresses")
	}
	ipPinned := false
	for _, a := range s.Addresses {
		if a == "host" {
			if host != core.HostAlias || len(s.Addresses) != 1 {
				return errors.New("host route is only valid for " + core.HostAlias)
			}
			continue
		}
		p, e := netip.ParseAddr(a)
		if e != nil || !p.Is4() || p.IsUnspecified() || p.IsMulticast() || p == netip.MustParseAddr("255.255.255.255") {
			return errors.New("storage address must be a specific IPv4")
		}
		if ipErr == nil && p == ip {
			ipPinned = true
		}
	}
	if ipErr == nil && !ipPinned {
		return errors.New("endpoint IPv4 must be in the pinned address set")
	}
	if !filepath.IsAbs(s.CredentialsFile) || (s.CAFile != "" && !filepath.IsAbs(s.CAFile)) {
		return errors.New("storage trusted files must be absolute")
	}
	return nil
}
func readCredentials(s core.Storage) ([]byte, error) {
	f, err := privateFile(s.CredentialsFile, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 65537))
	d.DisallowUnknownFields()
	var c core.Credentials
	if d.Decode(&c) != nil {
		return nil, errors.New("invalid private credential file")
	}
	var rest any
	if d.Decode(&rest) != io.EOF {
		return nil, errors.New("credential file contains trailing data")
	}
	for _, v := range []string{c.AccessKey, c.SecretKey} {
		if len(v) == 0 || len(v) > 4096 || strings.ContainsAny(v, ":\r\n\x00") {
			return nil, errors.New("invalid static S3 credentials")
		}
	}
	return []byte(c.AccessKey + ":" + c.SecretKey + "\n"), nil
}

const storageReady = `awk '$2=="/dataset" && $3=="fuse.s3fs" {n++; opts="," $4 ","; if (opts !~ /,ro,/ || opts !~ /,nodev,/ || opts !~ /,nosuid,/ || opts !~ /,noexec,/ || opts !~ /,default_permissions,/) exit 1} END {if(n!=1)exit 1}' /proc/mounts
timeout 12 stat /dataset >/dev/null 2>&1
`

// readStorageMarker reads only the reserved health object through envd and FUSE.
// The token must be the identity currently installed in envd, including during
// frozen restore before the snapshot identity is rotated.
func (w *Worker) readStorageMarker(ctx context.Context, i core.Instance, storage core.Storage, currentToken string) (err error) {
	if err := core.ValidatePortMappings(i.Ports); err != nil {
		return err
	}
	expected, err := hex.DecodeString(storage.ReadinessSHA256)
	if err != nil || len(expected) != sha256.Size {
		logSuspensionFailure(ctx, i, "", "storage-marker", "readiness-contract", err, 0)
		return errors.New("invalid storage readiness SHA256")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, i.RawURL()+"/files?path="+url.QueryEscape(core.ReadinessPath), nil)
	if err != nil {
		logSuspensionFailure(ctx, i, "", "storage-marker", "request-construct", err, 0)
		return errors.New("cannot construct storage readiness request")
	}
	request.Header.Set("X-Access-Token", currentToken)
	response, err := w.client.Do(request)
	if err != nil {
		logSuspensionFailure(ctx, i, "", "storage-marker", "transport", err, 0)
		return errors.New("storage readiness transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		logSuspensionFailure(ctx, i, "", "storage-marker", "response-status", nil, response.StatusCode)
		return errors.New("storage readiness object unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, core.MaxReadinessBytes+1))
	if err != nil {
		logSuspensionFailure(ctx, i, "", "storage-marker", "response-read", err, response.StatusCode)
		return errors.New("cannot read storage readiness object")
	}
	if len(data) == 0 || len(data) > core.MaxReadinessBytes {
		logSuspensionFailure(ctx, i, "", "storage-marker", "response-size", nil, response.StatusCode)
		return errors.New("storage readiness object must contain 1..4096 bytes")
	}
	actual := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
		logSuspensionFailure(ctx, i, "", "storage-marker", "response-hash", nil, response.StatusCode)
		return errors.New("storage readiness object hash mismatch")
	}
	return nil
}

// readCapturedCredentials treats the guest file as untrusted streaming input.
// Never copy it to host disk or include its body in native stdout/diagnostics.
// Restore supplies the captured token because refresh precedes identity rotation;
// ordinary refresh supplies the instance's currently installed token.
func (w *Worker) readCapturedCredentials(ctx context.Context, i core.Instance, token string) ([]byte, error) {
	if err := core.ValidatePortMappings(i.Ports); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, i.RawURL()+"/files?path=%2Frun%2Fplatform-storage%2Fpasswd", nil)
	if err != nil {
		return nil, errors.New("cannot construct captured credential request")
	}
	request.Header.Set("X-Access-Token", token)
	response, err := w.client.Do(request)
	if err != nil {
		return nil, errors.New("captured credential transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("captured credential file unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 8195))
	if err != nil {
		return nil, errors.New("cannot read captured credential file")
	}
	if len(data) > 8194 {
		return nil, errors.New("captured credential file exceeds size limit")
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, errors.New("malformed captured credential file")
	}
	content := data[:len(data)-1]
	separator := bytes.IndexByte(content, ':')
	if separator < 1 || separator > 4096 || len(content)-separator-1 < 1 || len(content)-separator-1 > 4096 || bytes.IndexAny(content, "\r\n\x00") >= 0 || bytes.IndexByte(content[separator+1:], ':') >= 0 {
		return nil, errors.New("malformed captured credential file")
	}
	return data, nil
}

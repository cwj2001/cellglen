package observability

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const maxMetricsTokenBytes = 4 << 10

var ErrMetricsTokenFile = errors.New("metricsTokenFile must be a readable, owned, regular 0600 single-link file containing one bearer token")

// PrometheusAuth is independent of management credentials. Its zero value denies all scrapes.
type PrometheusAuth struct {
	digest atomic.Pointer[[sha256.Size]byte]
}

// ValidatePrometheusAuth checks the two optional sources without opening files.
func ValidatePrometheusAuth(hash, tokenFile string) error {
	_, err := metricsDigest(hash, tokenFile)
	return err
}

func metricsDigest(hash, tokenFile string) (*[sha256.Size]byte, error) {
	if tokenFile != "" {
		if hash != "" {
			return nil, errors.New("metricsTokenFile and metricsApiKeySha256 are mutually exclusive")
		}
		if !filepath.IsAbs(tokenFile) || filepath.Clean(tokenFile) != tokenFile || tokenFile == "/" || strings.ContainsRune(tokenFile, 0) {
			return nil, errors.New("metricsTokenFile must be a canonical absolute path")
		}
	}
	if hash == "" {
		return nil, nil
	}
	var digest [sha256.Size]byte
	if len(hash) == hex.EncodedLen(len(digest)) {
		if _, err := hex.Decode(digest[:], []byte(hash)); err == nil {
			return &digest, nil
		}
	}
	return nil, errors.New("metricsApiKeySha256 must be a SHA256 hex digest")
}

// Reload publishes a complete digest or revokes a removed or unsafe token.
func (a *PrometheusAuth) Reload(hash, tokenFile string) error {
	digest, err := metricsDigest(hash, tokenFile)
	if err == nil && tokenFile != "" {
		digest, err = metricsTokenHash(tokenFile)
	}
	a.digest.Store(digest)
	return err
}

func metricsTokenHash(path string) (*[sha256.Size]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrMetricsTokenFile
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > maxMetricsTokenBytes {
		return nil, ErrMetricsTokenFile
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxMetricsTokenBytes+1))
	defer clear(raw)
	token := bytes.TrimSpace(raw)
	if err != nil || len(raw) > maxMetricsTokenBytes || !validMetricsToken(token) {
		return nil, ErrMetricsTokenFile
	}
	digest := sha256.Sum256(token)
	return &digest, nil
}

// The bearer grammar allows optional trailing padding, not separators or a
// list of credentials.
func validMetricsToken(token []byte) bool {
	token = bytes.TrimRight(token, "=")
	if len(token) == 0 {
		return false
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func (a *PrometheusAuth) Authorize(keys []string) bool {
	expected := a.digest.Load()
	if expected == nil || len(keys) != 1 || keys[0] == "" || len(keys[0]) > maxMetricsTokenBytes {
		return false
	}
	actual := sha256.Sum256([]byte(keys[0]))
	return subtle.ConstantTimeCompare(actual[:], expected[:]) == 1
}

// PrometheusAPIKey accepts a single X-API-KEY or a GET-only ServiceMonitor
// bearer credential. Never choose between two supplied authentication forms.
func PrometheusAPIKey(r *http.Request) []string {
	keys, hasKey := r.Header["X-Api-Key"]
	authorization, hasAuthorization := r.Header["Authorization"]
	if !hasAuthorization {
		if len(keys) != 1 || keys[0] == "" {
			return nil
		}
		return keys
	}
	// The ServeMux GET pattern also matches HEAD; leave bearer GET-only.
	if hasKey || len(authorization) != 1 || r.Method != http.MethodGet {
		return nil
	}
	scheme, key, ok := strings.Cut(authorization[0], " ")
	key = strings.TrimLeft(key, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || key == "" || strings.ContainsAny(key, " \t\r\n,") {
		return nil
	}
	return []string{key}
}

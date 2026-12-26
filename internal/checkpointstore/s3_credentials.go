package checkpointstore

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/minio/minio-go/v7/pkg/credentials"
)

var (
	roleARNPattern = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}:role/[!-~]+$`)
	awsRegion      = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$`)
	imdsRole       = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
)

func validateS3Auth(cfg Config) error {
	switch cfg.AuthMode {
	case "", "static":
		if cfg.RoleARN != "" || cfg.WebIdentityTokenFile != "" {
			return ErrInvalid
		}
		if cfg.CredentialsFile == "" {
			return ErrPrivatePath
		}
	case "iam":
		if cfg.CredentialsFile != "" || (cfg.RoleARN != "" && !roleARNPattern.MatchString(cfg.RoleARN)) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func s3Credentials(cfg Config) (*credentials.Credentials, error) {
	if cfg.AuthMode != "iam" {
		secret, err := readPrivate(cfg.CredentialsFile, 16<<10)
		if err != nil {
			return nil, err
		}
		var creds struct {
			AccessKey string `json:"accessKey"`
			SecretKey string `json:"secretKey"`
		}
		if decodeStrict(secret, &creds) != nil || creds.AccessKey == "" || creds.SecretKey == "" {
			return nil, ErrInvalid
		}
		return credentials.NewStaticV4(creds.AccessKey, creds.SecretKey, ""), nil
	}

	role, tokenFile := cfg.RoleARN, cfg.WebIdentityTokenFile
	if role == "" {
		role = os.Getenv("AWS_ROLE_ARN")
	}
	if tokenFile == "" {
		tokenFile = os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
	}
	if role != "" || tokenFile != "" {
		if !roleARNPattern.MatchString(role) || !absoluteS3File(tokenFile) {
			return nil, ErrInvalid
		}
		return newWebIdentityCredentials(cfg.Region, role, tokenFile, newCredentialHTTPClient()), nil
	}
	return credentials.New(&imdsProvider{client: newCredentialHTTPClient()}), nil
}

// Neither AWS identity discovery nor the S3 client uses the ambient proxy.
// Credential endpoints also never redirect, even on their original host.
func newCredentialHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:        dialer.DialContext,
			TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
			IdleConnTimeout:    30 * time.Second,
			DisableCompression: true,
		},
	}
}

func newWebIdentityCredentials(region, role, tokenFile string, client *http.Client) *credentials.Credentials {
	endpoint := credentials.DefaultSTSRoleEndpoint
	if awsRegion.MatchString(region) {
		endpoint = "https://sts." + region + ".amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			endpoint += ".cn"
		}
	}
	provider := &credentials.STSWebIdentity{
		Client: client, STSEndpoint: endpoint, RoleARN: role,
		GetWebIDTokenExpiry: func() (*credentials.WebIdentityToken, error) {
			token, err := readWebIdentityToken(tokenFile)
			if err != nil {
				return nil, err
			}
			return &credentials.WebIdentityToken{Token: token}, nil
		},
	}
	return credentials.New(stsProvider{provider})
}

// Avoid returning provider errors that may contain a token, credentials or a
// local filename. A successful exchange must yield signed session credentials.
type stsProvider struct{ *credentials.STSWebIdentity }

func (p stsProvider) Retrieve() (credentials.Value, error) {
	return p.RetrieveWithCredContext(nil)
}

func (p stsProvider) RetrieveWithCredContext(_ *credentials.CredContext) (credentials.Value, error) {
	v, err := p.STSWebIdentity.RetrieveWithCredContext(nil)
	if err != nil {
		return credentials.Value{}, ErrUnavailable
	}
	if !validRoleCredentials(v) {
		// The SDK updates expiry before we validate the returned credentials.
		p.SetExpiration(time.Time{}, 0)
		return credentials.Value{}, ErrUnavailable
	}
	return v, nil
}

func readWebIdentityToken(path string) (string, error) {
	// Kubernetes projects the token through symlinks within its mount and
	// swaps them on rotation. Resolve only within that directory on each read.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", ErrPrivatePath
	}
	defer root.Close()
	file, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", ErrPrivatePath
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return "", ErrPrivatePath
	}
	uid := info.Sys().(*syscall.Stat_t).Uid
	if uid != 0 && uid != uint32(os.Geteuid()) {
		return "", ErrPrivatePath
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return "", ErrPrivatePath
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, " \t\r\n\x00") {
		return "", ErrInvalid
	}
	return token, nil
}

// MinIO's generic IAM provider also consults ambient ECS credential URLs and
// can fall back to IMDSv1. Keep EC2 discovery on the fixed IMDSv2 endpoint.
type imdsProvider struct {
	credentials.Expiry
	client *http.Client
}

func (p *imdsProvider) RetrieveWithCredContext(_ *credentials.CredContext) (credentials.Value, error) {
	return p.Retrieve()
}

func (p *imdsProvider) Retrieve() (credentials.Value, error) {
	token, err := p.request(http.MethodPut, credentials.TokenPath, "")
	if err != nil || len(token) == 0 {
		return credentials.Value{}, ErrUnavailable
	}
	path := credentials.DefaultIAMSecurityCredsPath
	roles, err := p.request(http.MethodGet, path, string(token))
	role := strings.TrimSpace(string(roles))
	if err != nil || !imdsRole.MatchString(role) || role == "." || role == ".." {
		return credentials.Value{}, ErrUnavailable
	}
	data, err := p.request(http.MethodGet, path+url.PathEscape(role), string(token))
	if err != nil {
		return credentials.Value{}, err
	}
	var reply struct {
		Code            string
		AccessKeyID     string
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	if json.Unmarshal(data, &reply) != nil || reply.Code != "Success" {
		return credentials.Value{}, ErrUnavailable
	}
	v := credentials.Value{AccessKeyID: reply.AccessKeyID, SecretAccessKey: reply.SecretAccessKey,
		SessionToken: reply.Token, Expiration: reply.Expiration, SignerType: credentials.SignatureV4}
	if !validRoleCredentials(v) {
		return credentials.Value{}, ErrUnavailable
	}
	p.SetExpiration(v.Expiration, credentials.DefaultExpiryWindow)
	return v, nil
}

func validRoleCredentials(v credentials.Value) bool {
	return v.AccessKeyID != "" && v.SecretAccessKey != "" && v.SessionToken != "" && v.Expiration.After(time.Now())
}

func (p *imdsProvider) request(method, path, token string) ([]byte, error) {
	req, err := http.NewRequest(method, credentials.DefaultIAMRoleEndpoint+path, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if method == http.MethodPut {
		req.Header.Set(credentials.TokenRequestTTLHeader, credentials.TokenTTL)
	} else {
		req.Header.Set(credentials.TokenRequestHeader, token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	const limit = 16 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit {
		return nil, ErrUnavailable
	}
	return data, nil
}

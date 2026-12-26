package checkpointstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/credentials"
)

const exampleRoleARN = "arn:aws:iam::123456789012:role/cellglen-checkpoints"

func TestS3AuthModesAndStrictConfig(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient-access")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
	t.Setenv("AWS_ROLE_ARN", "invalid-ambient-role")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "invalid-ambient-path")
	path := filepath.Join(t.TempDir(), "s3.json")
	if err := os.WriteFile(path, []byte(`{"accessKey":"file-access","secretKey":"file-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Endpoint: "https://s3.example", Bucket: "checkpoints", Region: "us-east-1", MaxArchiveBytes: 1, CredentialsFile: path}
	for _, mode := range []string{"", "static"} {
		cfg.AuthMode = mode
		client, err := OpenS3Client(cfg)
		if err != nil {
			t.Fatal(err)
		}
		value, err := client.GetCreds()
		if err != nil || value.AccessKeyID != "file-access" || value.SecretAccessKey != "file-secret" {
			t.Fatal("static auth used credentials other than the configured file")
		}
	}
	cfg.CredentialsFile = ""
	if _, err := OpenS3Client(cfg); err == nil {
		t.Fatal("missing explicit static credentials accepted via environment")
	}
	if _, err := OpenS3Client(Config{Endpoint: cfg.Endpoint, Bucket: cfg.Bucket, Region: cfg.Region, MaxArchiveBytes: cfg.MaxArchiveBytes, AuthMode: "iam"}); err == nil {
		t.Fatal("misconfigured IRSA fell back to instance credentials")
	}

	body := `{"endpoint":"https://s3.example","bucket":"checkpoints","region":"us-east-1","maxArchiveBytes":1,"authMode":"iam","roleArn":"` + exampleRoleARN + `","webIdentityTokenFile":"/var/run/secrets/token"}`
	if err := json.Unmarshal([]byte(body), &cfg); err != nil {
		t.Fatal(err)
	}
	store, err := Open(cfg) // Explicit IRSA fields override the invalid environment; no exchange at open.
	if err != nil || store.config.RoleARN != exampleRoleARN {
		t.Fatalf("explicit IRSA fields failed to configure checkpoint storage: %v", err)
	}
	for _, tail := range []string{`,"authMode":"static"`, `,"webIdentityTokenFile":null`, `,"roleARN":"unknown"`} {
		if err := json.Unmarshal([]byte(strings.TrimSuffix(body, "}")+tail+"}"), new(Config)); err == nil {
			t.Fatal("ambiguous, null or unknown IAM configuration field accepted")
		}
	}
	bad := cfg
	bad.CredentialsFile = path
	if _, err := Open(bad); err == nil {
		t.Fatal("IAM mode accepted simultaneous static credentials")
	}
	bad = cfg
	bad.AuthMode = "static"
	if _, err := Open(bad); err == nil {
		t.Fatal("static mode accepted an IRSA configuration")
	}
	bad = cfg
	bad.WebIdentityTokenFile = "relative-token-path"
	if _, err := Open(bad); err == nil {
		t.Fatal("accepted a relative web identity token path")
	}

	t.Setenv("AWS_ROLE_ARN", exampleRoleARN)
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", cfg.WebIdentityTokenFile)
	cfg.RoleARN, cfg.WebIdentityTokenFile = "", ""
	if _, err := Open(cfg); err != nil {
		t.Fatalf("ambient EKS identity did not configure lazy credentials: %v", err)
	}
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	if _, err := Open(cfg); err == nil {
		t.Fatal("incomplete IRSA configuration fell back to EC2 credentials")
	}
}

func TestS3IRSARefreshReadsProjectedTokenAndFailsClosed(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "projection")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "token")
	for _, version := range []string{"one", "two"} {
		dir := filepath.Join(root, version)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte("jwt-"+version+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("..data/token", path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("one", filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}

	client := newCredentialHTTPClient()
	calls := 0
	client.Transport = s3CredentialRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodPost || req.URL.String() != "https://sts.cn-north-1.amazonaws.com.cn" {
			t.Fatal("web identity exchange went to an unexpected endpoint")
		}
		if err := req.ParseForm(); err != nil || req.Form.Get("Action") != "AssumeRoleWithWebIdentity" || req.Form.Get("RoleArn") != exampleRoleARN || req.Form.Get("RoleSessionName") == "" {
			t.Fatal("invalid STS request")
		}
		want := "jwt-one"
		if calls > 1 {
			want = "jwt-two"
		}
		if req.Form.Get("WebIdentityToken") != want {
			t.Fatal("STS did not receive the current projected token")
		}
		if calls == 3 {
			return s3CredentialResponse(http.StatusOK, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"/>`), nil
		}
		return s3CredentialResponse(http.StatusOK, fmt.Sprintf(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>sts-key-%d</AccessKeyId><SecretAccessKey>sts-secret</SecretAccessKey><SessionToken>sts-session</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, calls, time.Now().Add(time.Hour).Format(time.RFC3339))), nil
	})
	creds := newWebIdentityCredentials("cn-north-1", exampleRoleARN, path, client)
	check := func(want string) {
		t.Helper()
		v, err := creds.Get()
		if err != nil || v.AccessKeyID != want || v.SecretAccessKey != "sts-secret" || v.SessionToken != "sts-session" || v.SignerType != credentials.SignatureV4 {
			t.Fatalf("did not obtain signed temporary credentials: %v", err)
		}
	}
	check("sts-key-1")
	check("sts-key-1")
	if err := os.Symlink("two", filepath.Join(root, "..new")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "..new"), filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	creds.Expire()
	check("sts-key-2")
	creds.Expire()
	if _, err := creds.Get(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("incomplete STS response did not fail closed: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "foreign-token"), []byte("foreign-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../foreign-token", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readWebIdentityToken(path); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("projected token escaped its directory")
	}
}

func TestS3IRSARefreshRetriesMalformedFutureCredentials(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	firstExpiry := start.Add(time.Hour)
	clock := start
	calls := 0
	client := newCredentialHTTPClient()
	client.Transport = s3CredentialRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		token := "<SessionToken>sts-session</SessionToken>"
		expiry := firstExpiry
		if calls > 1 {
			expiry = firstExpiry.Add(time.Hour)
		}
		if calls == 2 {
			token = "" // The SDK accepts the response and sets its future expiry.
		}
		return s3CredentialResponse(http.StatusOK, fmt.Sprintf(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>sts-key-%d</AccessKeyId><SecretAccessKey>sts-secret</SecretAccessKey>%s<Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, calls, token, expiry.Format(time.RFC3339))), nil
	})
	creds := credentials.New(stsProvider{&credentials.STSWebIdentity{
		Client: client, STSEndpoint: credentials.DefaultSTSRoleEndpoint, RoleARN: exampleRoleARN,
		Expiry: credentials.Expiry{CurrentTime: func() time.Time { return clock }},
		GetWebIDTokenExpiry: func() (*credentials.WebIdentityToken, error) {
			return &credentials.WebIdentityToken{Token: "fixture-token"}, nil
		},
	}})
	if v, err := creds.Get(); err != nil || v.AccessKeyID != "sts-key-1" {
		t.Fatalf("initial credentials not loaded: %v", err)
	}
	clock = firstExpiry
	if v, err := creds.Get(); !errors.Is(err, ErrUnavailable) || v != (credentials.Value{}) {
		t.Fatalf("malformed refresh did not fail closed: %v", err)
	}
	// Retry without forcing expiry: the malformed response must not make the
	// old cached credentials look current.
	if v, err := creds.Get(); err != nil || v.AccessKeyID != "sts-key-3" || v.SessionToken != "sts-session" {
		t.Fatalf("next retrieval did not refresh credentials (STS calls %d): %v", calls, err)
	}
}

func TestS3IMDSv2RequiresTokenAndRefreshesRole(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.invalid")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://ambient.invalid/credentials")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "ambient-token")
	client := newCredentialHTTPClient()
	if client.Transport.(*http.Transport).Proxy != nil || !errors.Is(client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatal("identity client permits an ambient proxy or redirect")
	}
	calls := 0
	client.Transport = s3CredentialRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Scheme != "http" || req.URL.Host != "169.254.169.254" || req.Header.Get("Authorization") != "" {
			t.Fatal("IMDS left its fixed endpoint or used ambient authorization")
		}
		if calls == 7 {
			return nil, context.DeadlineExceeded
		}
		switch req.URL.Path {
		case credentials.TokenPath:
			if req.Method != http.MethodPut || req.Header.Get(credentials.TokenRequestTTLHeader) == "" {
				t.Fatal("IMDSv2 token request lacks requirements")
			}
			return s3CredentialResponse(http.StatusOK, "metadata-token"), nil
		case credentials.DefaultIAMSecurityCredsPath, credentials.DefaultIAMSecurityCredsPath + "cellglen-role":
			if req.Method != http.MethodGet || req.Header.Get(credentials.TokenRequestHeader) != "metadata-token" {
				t.Fatal("requested IMDS without its token")
			}
			if req.URL.Path == credentials.DefaultIAMSecurityCredsPath {
				return s3CredentialResponse(http.StatusOK, "cellglen-role\n"), nil
			}
			return s3CredentialResponse(http.StatusOK, fmt.Sprintf(`{"Code":"Success","AccessKeyId":"imds-key-%d","SecretAccessKey":"imds-secret","Token":"imds-session","Expiration":%q}`, calls, time.Now().Add(time.Hour).Format(time.RFC3339))), nil
		default:
			t.Fatal("unexpected metadata path")
			return nil, ErrUnavailable
		}
	})
	clock := time.Now()
	provider := &imdsProvider{Expiry: credentials.Expiry{CurrentTime: func() time.Time { return clock }}, client: client}
	creds := credentials.New(provider)
	v, err := creds.Get()
	if err != nil || v.AccessKeyID != "imds-key-3" || v.SessionToken != "imds-session" {
		t.Fatalf("IMDS did not provide temporary role credentials: %v", err)
	}
	clock = clock.Add(time.Hour)
	v, err = creds.Get()
	if err != nil || v.AccessKeyID != "imds-key-6" {
		t.Fatalf("expired IMDS credentials were not refreshed: %v", err)
	}
	creds.Expire()
	if _, err := creds.Get(); !errors.Is(err, ErrUnavailable) || calls != 7 {
		t.Fatalf("failed IMDSv2 token request fell back to IMDSv1: calls=%d, err=%v", calls, err)
	}
}

type s3CredentialRoundTripper func(*http.Request) (*http.Response, error)

func (f s3CredentialRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func s3CredentialResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

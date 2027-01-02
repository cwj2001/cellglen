package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const maxResponse = 4 << 20

// newClient never imports proxy/key-log environment or shares credential state
// between management, role and sandbox data requests.
func newClient(p profile, authority string) (*http.Client, string, error) {
	ca, e := trustRead(p.CAFile)
	if e != nil {
		return nil, "", e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, "", hintErr("CA file contains no valid PEM certificate: " + safePathForDiag(p.CAFile))
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	key := ""
	switch authority {
	case "role":
		cert, e := privateRead(p.OperatorTLS.CertFile)
		if e != nil {
			return nil, "", e
		}
		priv, e := privateRead(p.OperatorTLS.KeyFile)
		if e != nil {
			return nil, "", e
		}
		pair, e := tls.X509KeyPair(cert, priv)
		if e != nil {
			return nil, "", hintErr("operator TLS cert/key pair is invalid or mismatched")
		}
		tc.Certificates = []tls.Certificate{pair}
	case "management":
		key, e = readManagementKey(p.ManagementKeyFile)
		if e != nil {
			return nil, "", e
		}
	case "data":
	default:
		return nil, "", errInput
	}
	t := &http.Transport{Proxy: nil, TLSClientConfig: tc, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: time.Duration(p.Timeout) * time.Second, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true}
	clientTimeout := time.Duration(p.Timeout) * time.Second
	if authority == "data" {
		clientTimeout = 0
	}
	return &http.Client{Transport: t, Timeout: clientTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, key, nil
}
func readManagementKey(path string) (string, error) {
	b, err := privateRead(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(b))
	if key == "" || strings.ContainsAny(key, "\r\n\x00") {
		return "", hintErr("management API key file is empty or contains invalid characters")
	}
	return key, nil
}

func closeClient(c *http.Client) { c.CloseIdleConnections() }
func decodeResponse(b []byte) (any, error) {
	var data any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if e := d.Decode(&data); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errInput
	}
	return data, nil
}
func refusal(status int) int {
	switch {
	case status == 401 || status == 403:
		return 3
	case status == 404:
		return 4
	case status >= 500:
		return 8
	default:
		return 5
	}
}

// Error bodies remain private to the caller; they may contain capabilities
// even when the only displayable fields are the server's code and message.
func doProfileJSON(ctx context.Context, p profile, authority, method, path string, body []byte, sensitive ...string) (data any, headers http.Header, status int, failure *safeError, hint string, exit int) {
	return requestProfileJSON(ctx, p, authority, method, path, body, nil, sensitive)
}

// A private reply decoder allows only the command's success schema to reach
// output and keeps all remote refusal text private.
func requestProfileJSON(ctx context.Context, p profile, authority, method, path string, body []byte, privateReply func(int, []byte) (any, error), sensitive []string) (data any, headers http.Header, status int, failure *safeError, hint string, exit int) {
	client, key, e := newClient(p, authority)
	if e != nil {
		return nil, nil, 0, &safeError{Code: "invalid_credentials_or_trust"}, errorHint(e), 2
	}
	defer closeClient(client)
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, e := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.ManagementOrigin, "/")+path, r)
	if e != nil {
		return nil, nil, 0, &safeError{Code: "invalid_request"}, "", 2
	}
	if authority == "management" {
		req.Header.Set("X-API-KEY", key)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, nil, 0, &safeError{Code: "request_failed"}, "", 8
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	if privateReply != nil && (status < 200 || status >= 300) {
		return nil, resp.Header, status, &safeError{Code: "remote_refusal", ServerCode: status}, "", refusal(status)
	}
	if privateReply == nil && status == http.StatusNoContent {
		return map[string]any{"status": "ok"}, resp.Header, status, nil, "", 0
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if status < 200 || status >= 300 {
		if e == nil && len(b) <= maxResponse {
			data, _ = decodeResponse(b)
		}
		if req.URL.RawQuery != "" {
			query := req.URL.Query()
			sensitive = append(sensitive, query.Get("cursor"), query.Get("nextToken"))
		}
		return data, resp.Header, status, remoteJSONError(data, status, key, sensitive), "", refusal(status)
	}
	if e != nil || len(b) > maxResponse {
		return nil, resp.Header, status, &safeError{Code: "invalid_response"}, "", 8
	}
	if privateReply != nil {
		decoded, e := privateReply(status, b)
		if e != nil {
			return nil, resp.Header, status, &safeError{Code: "invalid_response"}, "", 8
		}
		return decoded, resp.Header, status, nil, "", 0
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return map[string]any{"status": "ok"}, resp.Header, status, nil, "", 0
	}
	decoded, e := decodeResponse(b)
	if e != nil {
		return nil, resp.Header, status, &safeError{Code: "invalid_response"}, "", 8
	}
	return decoded, resp.Header, status, nil, "", 0
}

// Suppress hex access tokens (including longer traffic tokens) and labeled
// credentials so proxy errors cannot echo either kind of secret.
var remoteCredentialText = regexp.MustCompile(`(?i)[a-f0-9]{48}|(?:bearer[ ]+|(?:authorization|[a-z_-]*token|api[ _-]?key|password|secret)[ ]*[:=][ ]*)\S`)

func safeRemoteText(text string, data any, key string, sensitive []string) bool {
	if len(text) == 0 || len(text) > 512 || strings.TrimSpace(text) == "" || strings.ContainsAny(text, "<>&") ||
		strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) ||
		remoteCredentialText.MatchString(text) || (key != "" && strings.Contains(text, key)) {
		return false
	}
	for _, value := range sensitive {
		if value != "" && strings.Contains(text, value) {
			return false
		}
	}
	return !containsResponseCredential(data, text)
}

func containsResponseCredential(value any, text string) bool {
	switch v := value.(type) {
	case map[string]any:
		for name, field := range v {
			if secret, ok := field.(string); ok {
				switch strings.ToLower(name) {
				case "accesstoken", "envdaccesstoken", "trafficaccesstoken", "token", "authorization", "apikey", "x-api-key", "password", "secret":
					if secret != "" && strings.Contains(text, secret) {
						return true
					}
				}
			} else if containsResponseCredential(field, text) {
				return true
			}
		}
	case []any:
		for _, field := range v {
			if containsResponseCredential(field, text) {
				return true
			}
		}
	}
	return false
}

func remoteJSONError(data any, status int, key string, sensitive []string) *safeError {
	result := &safeError{Code: "remote_refusal"}
	fields, ok := data.(map[string]any)
	if !ok {
		return result
	}
	for _, name := range []string{"error_code", "code"} {
		switch code := fields[name].(type) {
		case string:
			if len(code) <= 64 && identifier(code) && safeRemoteText(code, data, key, sensitive) {
				result.ServerCode = code
			}
		case json.Number:
			if n, err := code.Int64(); err == nil && n == int64(status) {
				result.ServerCode = code
			}
		}
		if result.ServerCode != nil {
			break
		}
	}
	if message, ok := fields["message"].(string); ok && result.ServerCode != nil && safeRemoteText(message, data, key, sensitive) {
		result.Message = message
	}
	if hint, ok := fields["hint"].(string); ok && result.ServerCode != nil && safeRemoteText(hint, data, key, sensitive) {
		result.Hint = hint
	}
	return result
}

func readRemote(ctx context.Context, p profile, path string, role, raw bool) (any, int, string, string, int) {
	authority := "management"
	if role {
		authority = "role"
	}
	client, key, e := newClient(p, authority)
	if e != nil {
		return nil, 0, "invalid_credentials_or_trust", errorHint(e), 2
	}
	defer closeClient(client)
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.ManagementOrigin, "/")+path, nil)
	if e != nil {
		return nil, 0, "invalid_request", "", 2
	}
	if !role {
		req.Header.Set("X-API-KEY", key)
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, 0, "observation_unavailable", "", 8
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	if status < 200 || status >= 300 {
		return nil, status, "remote_refusal", "", refusal(status)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(b) > maxResponse {
		return nil, status, "invalid_response", "", 8
	}
	if raw {
		return string(b), status, "", "", 0
	}
	data, e := decodeResponse(b)
	if e != nil {
		return nil, status, "invalid_response", "", 8
	}
	if m, ok := data.(map[string]any); strings.HasPrefix(path, "/v1/diagnostics/") && ok && (m["availability"] == "partial" || m["availability"] == "unavailable") {
		return data, status, "observation_partial_or_unavailable", "", 8
	}
	return data, status, "", "", 0
}

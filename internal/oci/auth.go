// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/sys/unix"
)

const maxAuthBytes = 64 << 10

var (
	errCredentials = fmt.Errorf("%w: registry credentials must be a private 0600 JSON file with registry, username and password", ErrUnauthorized)
	errChallenge   = fmt.Errorf("%w: unsupported or invalid registry authentication challenge", ErrUnauthorized)
)

type credentials struct {
	tokenHost, basic string
}

type credentialRecord struct {
	TokenHost string `json:"tokenHost"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

func loadCredentials(path string) (map[string]credentials, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, errCredentials
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode() != 0o600 {
		return nil, nil, errCredentials
	}
	data, err := readBounded(f, maxAuthBytes)
	defer clear(data)
	var raw struct {
		credentialRecord
		Registry   string                      `json:"registry"`
		Registries map[string]credentialRecord `json:"registries"`
	}
	if err != nil || json.Unmarshal(data, &raw) != nil {
		return nil, nil, errCredentials
	}
	if raw.Registries == nil {
		raw.Registries = map[string]credentialRecord{raw.Registry: raw.credentialRecord}
	} else if len(raw.Registries) == 0 || raw.Registry != "" || raw.credentialRecord != (credentialRecord{}) {
		return nil, nil, errCredentials
	}

	out := make(map[string]credentials, len(raw.Registries))
	for name, entry := range raw.Registries {
		host, err := registryName(name)
		if err != nil || out[host].basic != "" || entry.Username == "" || entry.Password == "" || strings.ContainsAny(entry.Username, ":\r\n\x00") {
			return nil, nil, errCredentials
		}
		if entry.TokenHost != "" {
			entry.TokenHost, err = canonicalAuthority(entry.TokenHost)
			if err != nil {
				return nil, nil, errCredentials
			}
		}
		out[host] = credentials{tokenHost: entry.TokenHost, basic: "Basic " + base64.StdEncoding.EncodeToString([]byte(entry.Username+":"+entry.Password))}
	}
	return out, st, nil
}

func (c *Client) credentialsFor(ctx context.Context, registry string) credentials {
	if c.credentialsFile == "" {
		return credentials{}
	}
	c.credentialsMu.Lock()
	st, err := os.Lstat(c.credentialsFile)
	if last := c.credentialsStat; err == nil && (last == nil || st.Mode() != last.Mode() ||
		st.Size() != last.Size() || !st.ModTime().Equal(last.ModTime()) || !os.SameFile(st, last)) {
		var updated map[string]credentials
		updated, st, err = loadCredentials(c.credentialsFile)
		if err == nil {
			c.credentials, c.credentialsStat = updated, st
		}
	}
	if err != nil {
		// Retry even if a repair restores the last successful file metadata.
		c.credentialsStat = nil
	}
	creds := c.credentials[registry]
	c.credentialsMu.Unlock()
	if err != nil {
		slog.WarnContext(ctx, "OCI registry credential reload failed; using last known good credentials")
	}
	return creds
}

// A pull owns its challenge state. Never cache a token across repositories,
// callers, or redirects to a blob store.
type session struct {
	client        *Client
	ref           Reference
	host          string
	authorization string
	layers        []descriptor
	runtime       ImageRuntimeSpec
}

func (c *Client) session(raw string) (*session, error) {
	ref, err := ParseReference(raw)
	if err != nil {
		return nil, err
	}
	host := ref.Registry
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	return &session{client: c, ref: ref, host: host}, nil
}

// authItem splits only at commas outside HTTP quoted strings. A quoted-pair
// consumes the next byte, including a quote or comma.
func authItem(text string) (item, rest string) {
	quoted := false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '"':
			quoted = !quoted
		case '\\':
			if quoted {
				i++
			}
		case ',':
			if !quoted {
				return strings.TrimSpace(text[:i]), text[i+1:]
			}
		}
	}
	return strings.TrimSpace(text), ""
}

// RFC 9110 §5.6.4: backslash quotes a single visible, whitespace or
// obs-text byte. It never introduces a Go string escape.
func authValue(raw string) (string, bool) {
	if !strings.HasPrefix(raw, `"`) {
		return raw, httpguts.ValidHeaderFieldName(raw)
	}
	var buf strings.Builder
	start := 1
	for i := 1; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			if start == 1 {
				return raw[1:i], i == len(raw)-1
			}
			buf.WriteString(raw[start:i])
			return buf.String(), i == len(raw)-1
		case '\\':
			buf.WriteString(raw[start:i])
			i++
			if i == len(raw) {
				return "", false
			}
			start = i
		}
		if raw[i] < ' ' && raw[i] != '\t' || raw[i] == 0x7f {
			return "", false
		}
	}
	return "", false
}

// A syntactically sound challenge can still have an unusable issuer. Don't
// let that hide another registry scheme later in the response.
func bearerRealm(scheme string, params map[string]string) *url.URL {
	if scheme != "bearer" || params["realm"] == "" {
		return nil
	}
	u, err := url.Parse(params["realm"])
	if err != nil || !secureEndpoint(u) {
		return nil
	}
	u.Host, err = canonicalAuthority(u.Host)
	if err != nil {
		return nil
	}
	return u
}

// A nil realm with no error selects Basic authentication.
func challenge(headers []string) (*url.URL, map[string]string, error) {
	basic := false
	for _, header := range headers {
		var scheme string
		var params map[string]string
		for header != "" {
			var item string
			item, header = authItem(header)
			if item == "" {
				continue
			}
			n := strings.IndexAny(item, " \t=")
			if n < 0 {
				n = len(item)
			}
			rest := strings.TrimSpace(item[n:])
			if !strings.HasPrefix(rest, "=") {
				// A scheme starts a new challenge, even when preceded by
				// an unrecognized token68 or malformed parameters.
				if realm := bearerRealm(scheme, params); realm != nil {
					return realm, params, nil
				}
				basic = basic || scheme == "basic"
				scheme = strings.ToLower(item[:n])
				params = nil
				item = rest
			}
			if item == "" || scheme != "bearer" && scheme != "basic" {
				continue
			}
			key, raw, ok := strings.Cut(item, "=")
			key = strings.ToLower(strings.TrimSpace(key))
			value, valid := authValue(strings.TrimSpace(raw))
			if _, duplicate := params[key]; !ok || !valid || duplicate || !httpguts.ValidHeaderFieldName(key) {
				scheme = ""
				continue
			}
			if params == nil {
				params = make(map[string]string)
			}
			params[key] = value
		}
		if realm := bearerRealm(scheme, params); realm != nil {
			return realm, params, nil
		}
		basic = basic || scheme == "basic"
	}
	if basic {
		return nil, nil, nil
	}
	return nil, nil, errChallenge
}

func (s *session) authenticate(ctx context.Context, headers []string) (string, error) {
	realm, params, err := challenge(headers)
	if err != nil {
		return "", err
	}
	creds := s.client.credentialsFor(ctx, s.ref.Registry)
	if realm == nil {
		if creds.basic == "" {
			return "", fmt.Errorf("%w: registry requires Basic credentials", ErrUnauthorized)
		}
		return creds.basic, nil
	}
	q := realm.Query()
	if service := params["service"]; service != "" {
		q.Set("service", service)
	}
	// The registry cannot widen our requested repository or actions.
	q.Set("scope", "repository:"+s.ref.Repository+":pull")
	realm.RawQuery = q.Encode()
	var basic string
	if realm.Host == s.host || realm.Host == creds.tokenHost || s.ref.Registry == "docker.io" && realm.Host == "auth.docker.io" {
		basic = creds.basic
	}
	resp, err := s.get(ctx, realm, "application/json", basic)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("%w: registry token exchange failed (HTTP %d)", ErrUnauthorized, resp.StatusCode)
		}
		return "", errors.New("registry token exchange failed")
	}
	body, err := readBounded(resp.Body, maxAuthBytes)
	defer clear(body)
	var reply struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err != nil || json.Unmarshal(body, &reply) != nil {
		return "", fmt.Errorf("%w: invalid registry token response", ErrUnauthorized)
	}
	token := reply.Token
	if token == "" {
		token = reply.AccessToken
	}
	if token == "" || strings.ContainsAny(token, "\r\n\x00 \t") {
		return "", fmt.Errorf("%w: invalid registry bearer token", ErrUnauthorized)
	}
	return "Bearer " + token, nil
}

func secureEndpoint(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (s *session) get(ctx context.Context, u *url.URL, accept, auth string) (*http.Response, error) {
	// Compare canonical authorities but keep signed blob URLs intact.
	target := u.Host
	if target != s.host {
		var err error
		target, err = canonicalAuthority(target)
		if err != nil {
			return nil, ErrDestinationNotPermitted
		}
	}
	client, err := s.httpFor(target)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid registry endpoint", ErrDestinationNotPermitted)
	}
	req.Header.Set("Accept", accept)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := client.Do(req)
	if err != nil {
		// url.Error can contain a signed blob URL or opaque token query.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrDestinationNotPermitted) {
			return nil, ErrDestinationNotPermitted
		}
		return nil, errors.New("registry HTTPS request failed")
	}
	return resp, nil
}

func (s *session) fetch(ctx context.Context, kind, key string) (*http.Response, error) {
	endpoint := &url.URL{Scheme: "https", Host: s.host, Path: "/v2/" + s.ref.Repository + "/" + kind + "/" + key}
	accept := "application/octet-stream"
	if kind == "manifests" {
		accept = manifestType + ", " + dockerManifest + ", " + indexType + ", " + dockerList
	}
	resp, err := s.get(ctx, endpoint, accept, s.authorization)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		s.authorization, err = s.authenticate(ctx, resp.Header.Values("WWW-Authenticate"))
		if err != nil {
			return nil, err
		}
		resp, err = s.get(ctx, endpoint, accept, s.authorization)
		if err != nil {
			return nil, err
		}
	}
	// Registries commonly redirect blobs to signed object-store URLs. Never
	// relay credentials or accept a new auth challenge at that destination.
	for i := 0; i < 5 && kind == "blobs" && resp.StatusCode >= 300 && resp.StatusCode < 400; i++ {
		resp.Body.Close()
		next, err := resp.Location()
		if err != nil {
			return nil, errors.New("invalid registry blob redirect")
		}
		if !secureEndpoint(next) {
			return nil, fmt.Errorf("%w: invalid registry blob redirect", ErrDestinationNotPermitted)
		}
		resp, err = s.get(ctx, next, accept, "")
		if err != nil {
			return nil, err
		}
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusNotFound:
			return nil, fmt.Errorf("registry %s: HTTP %d: %w", kind, resp.StatusCode, ErrNotFound)
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, fmt.Errorf("registry %s: HTTP %d: %w", kind, resp.StatusCode, ErrUnauthorized)
		}
		if resp.Request.URL.Host != s.host {
			return nil, errors.New("registry blob redirect failed")
		}
		return nil, fmt.Errorf("registry %s: HTTP %d", kind, resp.StatusCode)
	}
	return resp, nil
}

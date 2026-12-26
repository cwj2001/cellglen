// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const maxAuthBytes = 64 << 10

var (
	errCredentials = errors.New("registry credentials must be a private 0600 JSON file with registry, username and password")
	errChallenge   = errors.New("unsupported or invalid registry authentication challenge")
)

type credentials struct {
	registry, tokenHost, basic string
}

func loadCredentials(path string) (credentials, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return credentials{}, errCredentials
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode() != 0o600 {
		return credentials{}, errCredentials
	}
	data, err := readBounded(f, maxAuthBytes)
	defer clear(data)
	var raw struct {
		Registry  string `json:"registry"`
		TokenHost string `json:"tokenHost"`
		Username  string `json:"username"`
		Password  string `json:"password"`
	}
	if err != nil || json.Unmarshal(data, &raw) != nil || raw.Username == "" || raw.Password == "" || strings.ContainsAny(raw.Username, ":\r\n\x00") {
		return credentials{}, errCredentials
	}
	host, err := registryName(raw.Registry)
	if err != nil {
		return credentials{}, errCredentials
	}
	if raw.TokenHost != "" {
		if _, err := registryName(raw.TokenHost); err != nil {
			return credentials{}, errCredentials
		}
	}
	return credentials{registry: host, tokenHost: strings.ToLower(raw.TokenHost), basic: "Basic " + base64.StdEncoding.EncodeToString([]byte(raw.Username+":"+raw.Password))}, nil
}

// A pull owns its challenge state. Never cache a token across repositories,
// callers, or redirects to a blob store.
type session struct {
	client        *Client
	ref           Reference
	host          string
	authorization string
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

// A comma can separate parameters, challenges, or occur inside a quoted
// value (notably scope). Prefer Bearer when both schemes are offered.
func challenge(headers []string) (string, map[string]string, error) {
	var basic bool
	for _, header := range headers {
		var scheme string
		var params map[string]string
		for rest := strings.TrimSpace(header); rest != ""; {
			n := strings.IndexAny(rest, " \t,=")
			if n < 0 {
				n = len(rest)
			}
			if n == 0 {
				return "", nil, errChallenge
			}
			word := strings.ToLower(rest[:n])
			rest = strings.TrimSpace(rest[n:])
			if !strings.HasPrefix(rest, "=") {
				if scheme == "bearer" {
					return scheme, params, nil
				}
				scheme = word
				basic = basic || scheme == "basic"
				params = make(map[string]string)
				if !strings.HasPrefix(rest, ",") {
					continue
				}
			} else {
				if scheme == "" {
					return "", nil, errChallenge
				}
				rest = strings.TrimSpace(rest[1:])
				var value string
				if strings.HasPrefix(rest, `"`) {
					quoted, err := strconv.QuotedPrefix(rest)
					if err != nil {
						return "", nil, errChallenge
					}
					value, err = strconv.Unquote(quoted)
					if err != nil {
						return "", nil, errChallenge
					}
					rest = strings.TrimSpace(rest[len(quoted):])
				} else {
					value, _, _ = strings.Cut(rest, ",")
					rest = rest[len(value):]
					value = strings.TrimSpace(value)
				}
				if _, duplicate := params[word]; duplicate {
					return "", nil, errChallenge
				}
				params[word] = value
			}
			if rest != "" && rest[0] != ',' {
				return "", nil, errChallenge
			}
			rest = strings.TrimSpace(strings.TrimPrefix(rest, ","))
		}
		if scheme == "bearer" {
			return scheme, params, nil
		}
	}
	if basic {
		return "basic", nil, nil
	}
	return "", nil, errChallenge
}

func (s *session) authenticate(ctx context.Context, headers []string) (string, error) {
	scheme, params, err := challenge(headers)
	if err != nil {
		return "", err
	}
	creds := s.client.credentials
	if creds.registry != s.ref.Registry {
		creds = credentials{}
	}
	if scheme == "basic" {
		if creds.basic == "" {
			return "", errors.New("registry requires Basic credentials")
		}
		return creds.basic, nil
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || !secureEndpoint(realm) {
		return "", errChallenge
	}
	q := realm.Query()
	if service := params["service"]; service != "" {
		q.Set("service", service)
	}
	// The registry cannot widen our requested repository or actions.
	q.Set("scope", "repository:"+s.ref.Repository+":pull")
	realm.RawQuery = q.Encode()
	var basic string
	if strings.EqualFold(realm.Host, s.host) || strings.EqualFold(realm.Host, creds.tokenHost) ||
		(s.ref.Registry == "docker.io" && strings.EqualFold(realm.Host, "auth.docker.io")) {
		basic = creds.basic
	}
	resp, err := s.client.get(ctx, realm, "application/json", basic)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry token exchange: HTTP %d", resp.StatusCode)
	}
	body, err := readBounded(resp.Body, maxAuthBytes)
	defer clear(body)
	var reply struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err != nil || json.Unmarshal(body, &reply) != nil {
		return "", errors.New("invalid registry token response")
	}
	token := reply.Token
	if token == "" {
		token = reply.AccessToken
	}
	if token == "" || strings.ContainsAny(token, "\r\n\x00 \t") {
		return "", errors.New("invalid registry bearer token")
	}
	return "Bearer " + token, nil
}

func secureEndpoint(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (c *Client) get(ctx context.Context, u *url.URL, accept, auth string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid registry endpoint")
	}
	req.Header.Set("Accept", accept)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error can contain a signed blob URL or opaque token query.
		if ctx.Err() != nil {
			return nil, ctx.Err()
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
	resp, err := s.client.get(ctx, endpoint, accept, s.authorization)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		s.authorization, err = s.authenticate(ctx, resp.Header.Values("WWW-Authenticate"))
		if err != nil {
			return nil, err
		}
		resp, err = s.client.get(ctx, endpoint, accept, s.authorization)
		if err != nil {
			return nil, err
		}
	}
	// Registries commonly redirect blobs to signed object-store URLs. Never
	// relay credentials or accept a new auth challenge at that destination.
	for i := 0; i < 5 && kind == "blobs" && resp.StatusCode >= 300 && resp.StatusCode < 400; i++ {
		resp.Body.Close()
		next, err := resp.Location()
		if err != nil || !secureEndpoint(next) {
			return nil, errors.New("invalid registry blob redirect")
		}
		resp, err = s.client.get(ctx, next, accept, "")
		if err != nil {
			return nil, err
		}
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("registry %s: HTTP %d", kind, resp.StatusCode)
	}
	return resp, nil
}

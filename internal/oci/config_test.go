// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestParseReference(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for input, want := range map[string]string{
		"busybox":                                               "docker.io/library/busybox:latest",
		"docker.io/alpine:3.21":                                 "docker.io/library/alpine:3.21",
		"index.docker.io/foo/bar":                               "docker.io/foo/bar:latest",
		"registry-1.docker.io/library/node":                     "docker.io/library/node:latest",
		"acme/widget:V1.2-rc_3":                                 "docker.io/acme/widget:V1.2-rc_3",
		"harbor.corp:8443/a/b__c/d--test:dev":                   "harbor.corp:8443/a/b__c/d--test:dev",
		"123456789012.dkr.ecr.us-east-1.amazonaws.com/team/app": "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/app:latest",
		"corp.azurecr.io/project/a@" + digest:                   "corp.azurecr.io/project/a@" + digest,
		"localhost:5000/a:v1@" + digest:                         "localhost:5000/a@" + digest,
		"[::1]:443/one":                                         "[::1]:443/one:latest",
		"alpine@" + digest:                                      "docker.io/library/alpine@" + digest,
	} {
		r, err := ParseReference(input)
		if err != nil || r.String() != want {
			t.Errorf("%s: got %s, %v, want %s", input, r, err, want)
		}
	}
	for _, input := range []string{"", "./bin", "../x", "/foo", "foo/", "foo//bar", "user:secret@reg/a", "https://host/name", "host:65536/app", "bad_.host/app", "name?tag", "name#x", "FOO", "app:", "app::tag", "app:-bad", "app:" + strings.Repeat("x", 129), "foo@sha256:dead", "foo@" + strings.ToUpper(digest), "foo@" + digest + "@" + digest, "foo@sha512:" + strings.Repeat("0", 128)} {
		if _, err := ParseReference(input); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid reference accepted or leaked: %q", input)
		}
	}
}

func TestImageRuntimeSpec(t *testing.T) {
	env := []string{"A=1", "A=2=3", "EMPTY=", "PATH=/app/bin"}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY", "No_Proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED", "E2B_SANDBOX", "BASH_ENV"} {
		env = append(env, key+"=untrusted")
	}
	b, err := json.Marshal(map[string]any{"os": "linux", "architecture": "amd64", "config": map[string]any{
		"Env": env, "User": "1000:1000", "WorkingDir": "/app", "Entrypoint": []string{"/bin/widget"}, "Cmd": []string{"--read", "a b"}, "ExposedPorts": map[string]struct{}{"80/tcp": {}, "53/udp": {}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ParseImageConfig(b)
	if err != nil || !maps.Equal(spec.Env, map[string]string{"A": "2=3", "EMPTY": "", "PATH": "/app/bin"}) || spec.User != "1000:1000" || spec.WorkingDir != "/app" || !slices.Equal(spec.Entrypoint, []string{"/bin/widget"}) || !slices.Equal(spec.Cmd, []string{"--read", "a b"}) || !maps.Equal(spec.ExposedPorts, map[string]struct{}{"80/tcp": {}, "53/udp": {}}) {
		t.Fatalf("runtime config = %+v, %v", spec, err)
	}
	for _, config := range []string{`{"Env":["bad"]}`, `{"Env":["=secret"]}`, `{"Env":["K=\u0000"]}`, `{"User":"x:y:z"}`, `{"WorkingDir":"relative"}`, `{"Cmd":["\u0000"]}`} {
		if _, err := ParseImageConfig([]byte(`{"architecture":"amd64","os":"linux","config":` + config + `}`)); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("accepted or echoed invalid config: %s", config)
		}
	}
}

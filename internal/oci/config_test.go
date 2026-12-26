// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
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
		"[::1]:443/one":                                         "[::1]/one:latest",
		"alpine@" + digest:                                      "docker.io/library/alpine@" + digest,
	} {
		r, err := ParseReference(input)
		if err != nil || r.String() != want {
			t.Errorf("%s: got %s, %v, want %s", input, r, err, want)
		}
	}
	for _, input := range []string{"", "./bin", "../x", "/foo", "foo/", "foo//bar", "user:secret@reg/a", "https://host/name", "host:65536/app", "bad_.host/app", "name?tag", "name#x", "FOO", "app:", "app::tag", "app:-bad", "app:" + strings.Repeat("x", 129), "foo@sha256:dead", "foo@" + strings.ToUpper(digest), "foo@" + digest + "@" + digest, "foo@sha512:" + strings.Repeat("0", 128)} {
		if _, err := ParseReference(input); !errors.Is(err, ErrInvalidReference) || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid reference accepted or leaked: %q", input)
		}
	}
}

func TestImageRuntimeSpec(t *testing.T) {
	env := []string{"A=1", "A=2=3", "EMPTY=", "PATH=/app/bin"}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY", "No_Proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "Aws_CA_Bundle", "GIT_SSL_CAINFO", "GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED", "E2B_SANDBOX", "BASH_ENV"} {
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
	for _, config := range []string{`{"Env":["bad"]}`, `{"Env":["=secret"]}`, `{"Env":["K=\u0000"]}`, `{"Cmd":["\u0000"]}`} {
		if _, err := parseTestImageConfig(config); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("accepted or echoed invalid config: %s", config)
		}
	}
}

func parseTestImageConfig(config string) (ImageRuntimeSpec, error) {
	return ParseImageConfig([]byte(`{"architecture":"amd64","os":"linux","config":` + config + `}`))
}

func TestImageRuntimeUser(t *testing.T) {
	for _, user := range []string{
		"", "root", "0", "00042", "4294967294", "1000:4294967294", "app:staff", "app:1000", "1000:staff", "1000:1000", "1000app:staff-1",
	} {
		spec, err := parseTestImageConfig(`{"User":` + strconv.Quote(user) + `}`)
		if err != nil || spec.User != user {
			t.Errorf("User %q: got %q, %v", user, spec.User, err)
		}
	}
	for _, user := range []string{
		":", ":staff", "app:", "x:y:z", " leading", "trailing ", "a b", "app:\tstaff", "app:sta\u00a0ff",
		"ap\x00p", "app:sta\rff", "app:sta\nff", "a\x7fp", "app:sta\u0080ff",
		"+1", "-1", "app:+1", "1:-1", "4294967295", "app:4294967295", "4294967296", "1:4294967296",
		"0004294967295", "18446744073709551616",
	} {
		encoded, err := json.Marshal(user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseTestImageConfig(`{"User":` + string(encoded) + `}`); err == nil {
			t.Errorf("accepted invalid User %q", user)
		}
	}
}

func TestImageRuntimeWorkingDir(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", ""}, {"app", "/app"}, {".", "/"}, {"../out", "/out"}, {"../../", "/"},
		{"./app//run/../", "/app"}, {"//srv///app/./work/..", "/srv/app"}, {"/a/../../b", "/b"},
		{"/with space", "/with space"},
	} {
		spec, err := parseTestImageConfig(`{"WorkingDir":` + strconv.Quote(tc.input) + `}`)
		if err != nil || spec.WorkingDir != tc.want {
			t.Errorf("WorkingDir %q: got %q, %v; want %q", tc.input, spec.WorkingDir, err, tc.want)
		}
	}
	for _, config := range []string{
		`{"WorkingDir":"\u0000/.."}`, `{"WorkingDir":"/a\tb"}`, `{"WorkingDir":"a\nb"}`,
		`{"WorkingDir":"a\u007fb"}`, `{"WorkingDir":"a\u0085b"}`,
	} {
		if _, err := parseTestImageConfig(config); err == nil {
			t.Errorf("accepted invalid WorkingDir: %s", config)
		}
	}
}

func TestImageRuntimeExposedPorts(t *testing.T) {
	want := map[string]struct{}{"1": {}, "53/udp": {}, "65535/tcp": {}}
	spec, err := parseTestImageConfig(`{"ExposedPorts":{"1":{},"53/udp":{},"65535/tcp":{}}}`)
	if err != nil || !maps.Equal(spec.ExposedPorts, want) {
		t.Fatalf("ExposedPorts = %v, %v; want %v", spec.ExposedPorts, err, want)
	}
	for _, key := range []string{
		"", "0", "65536", "80-81", "-80", "+80", "80/", "/tcp", "80/TCP", "80/sctp",
		"80/tcp/udp", "80/tcp ", " 80", "80\n", "80/tcp\x00", "80/ud\u0085p",
	} {
		encoded, err := json.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseTestImageConfig(`{"ExposedPorts":{` + string(encoded) + `:{}}}`); err == nil {
			t.Errorf("accepted invalid ExposedPorts key %q", key)
		}
	}
	ports := make(map[string]struct{}, maxExposedPorts+1)
	for i := 1; i <= maxExposedPorts; i++ {
		ports[strconv.Itoa(i)] = struct{}{}
	}
	parsePorts := func() (ImageRuntimeSpec, error) {
		t.Helper()
		config, err := json.Marshal(map[string]any{"ExposedPorts": ports})
		if err != nil {
			t.Fatal(err)
		}
		return parseTestImageConfig(string(config))
	}
	spec, err = parsePorts()
	if err != nil || !maps.Equal(spec.ExposedPorts, ports) {
		t.Fatalf("ExposedPorts at limit: got %d entries, %v; want %d", len(spec.ExposedPorts), err, maxExposedPorts)
	}
	ports["1/tcp"] = struct{}{}
	if _, err := parsePorts(); err == nil {
		t.Fatal("accepted ExposedPorts above limit")
	}
}

func TestImageRuntimeStringCollections(t *testing.T) {
	for _, config := range []string{
		`{"Entrypoint":["run", null]}`, `{"Cmd":[null, "run"]}`, `{"Env":["K=", null]}`,
	} {
		if _, err := parseTestImageConfig(config); err == nil {
			t.Errorf("accepted null string element: %s", config)
		}
	}
	spec, err := parseTestImageConfig(`{"Entrypoint":null,"Cmd":null,"Env":null}`)
	if err != nil || spec.Entrypoint != nil || spec.Cmd != nil || len(spec.Env) != 0 {
		t.Fatalf("null arrays should omit defaults: %+v, %v", spec, err)
	}
	spec, err = parseTestImageConfig(`{"Entrypoint":["run",""],"Cmd":[""],"Env":["K=","L=null"]}`)
	if err != nil || !slices.Equal(spec.Entrypoint, []string{"run", ""}) || !slices.Equal(spec.Cmd, []string{""}) || !maps.Equal(spec.Env, map[string]string{"K": "", "L": "null"}) {
		t.Fatalf("valid string elements were not preserved: %+v, %v", spec, err)
	}
}

func TestImageRuntimeEffectiveArgs(t *testing.T) {
	entrypoint := []string{"run", "unused"}
	cmd := []string{"--flag", ""}
	spec := ImageRuntimeSpec{Entrypoint: entrypoint[:1], Cmd: cmd}
	args := spec.EffectiveArgs()
	if !slices.Equal(args, []string{"run", "--flag", ""}) {
		t.Fatalf("EffectiveArgs() = %q", args)
	}
	args[0], args[1] = "changed", "changed"
	if !slices.Equal(entrypoint, []string{"run", "unused"}) || !slices.Equal(cmd, []string{"--flag", ""}) {
		t.Fatal("EffectiveArgs aliases a source slice")
	}
	for _, part := range []ImageRuntimeSpec{{Entrypoint: entrypoint[:1]}, {Cmd: entrypoint[:1]}} {
		args = part.EffectiveArgs()
		if !slices.Equal(args, []string{"run"}) {
			t.Fatalf("EffectiveArgs() with a single source = %q", args)
		}
		args[0] = "changed"
		if entrypoint[0] != "run" {
			t.Fatal("EffectiveArgs with a single source aliases it")
		}
	}
	if args := (ImageRuntimeSpec{}).EffectiveArgs(); args != nil {
		t.Errorf("EffectiveArgs() without arguments = %q", args)
	}
	if args := (ImageRuntimeSpec{Entrypoint: []string{}}).EffectiveArgs(); args == nil || len(args) != 0 {
		t.Errorf("EffectiveArgs() lost the explicit empty entrypoint: %#v", args)
	}
}

func TestRuntimeSpecArgsRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name        string
		imageConfig string
		entrypoint  []string
		cmd         []string
	}{
		{"omitted", `{}`, nil, nil},
		{"empty-entrypoint", `{"Entrypoint":[]}`, []string{}, nil},
		{"empty-cmd", `{"Cmd":[]}`, nil, []string{}},
		{"nonempty", `{"Entrypoint":["run",""],"Cmd":["--",""]}`, []string{"run", ""}, []string{"--", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := parseTestImageConfig(tc.imageConfig)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if err := writeRuntimeSpec(root, spec, false); err != nil {
				t.Fatal(err)
			}
			got, err := ReadRuntimeSpec(root)
			if err != nil || !reflect.DeepEqual(got.Entrypoint, tc.entrypoint) || !reflect.DeepEqual(got.Cmd, tc.cmd) {
				t.Fatalf("runtime args = %#v + %#v, %v; want %#v + %#v", got.Entrypoint, got.Cmd, err, tc.entrypoint, tc.cmd)
			}
		})
	}
}

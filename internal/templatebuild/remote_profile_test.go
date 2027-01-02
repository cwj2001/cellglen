package templatebuild

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRemotePoolRedactsLegacyBuilderDiagnostics(t *testing.T) {
	const arg = "remote-argument-long"
	prefix := strings.Repeat(".", maxBuildLogBytes-4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		if r.URL.Path == builderStatusPath {
			_ = enc.Encode(BuilderStatusResponse{BuilderID: "legacy", TotalSlots: 1, AvailableSlots: 1})
			return
		}
		var req RemoteBuildWireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Spec.BuildArgs["OPTION"] != arg || req.Spec.BuildArgs["API_KEY"] != "!" {
			t.Error("remote request did not carry the original arguments")
		}
		w.Header().Set("Content-Type", builderContentType)
		_ = enc.Encode(RemoteBuildStreamEvent{Type: "log", Line: "received " + arg + " ! 42"})
		_ = enc.Encode(RemoteBuildStreamEvent{Type: "log", Line: prefix + arg[:4]})
		_ = enc.Encode(RemoteBuildStreamEvent{Type: "error", Code: "legacy_failed", Message: "refused " + arg + " !"})
	}))
	t.Cleanup(server.Close)
	pool := &RemotePoolBuilder{client: server.Client(), endpoints: []string{server.URL}}
	req := BuildRequest{BuildID: "attempt", Spec: BuildSpec{TemplateID: "legacy", BaseImage: "alpine",
		BuildArgs: map[string]string{"OPTION": arg, "SHORTER": "remote-argument", "API_KEY": "!", "VERSION": "42"},
	}}
	var logs []string
	_, err := pool.BuildAndPublish(t.Context(), req, func(line string) { logs = append(logs, line) })
	if err == nil || err.Error() != "remote builder failed (legacy_failed): refused [REDACTED] [REDACTED]" ||
		!slices.Equal(logs, []string{"received [REDACTED] [REDACTED] 42", prefix + "[REDACTED]"}) {
		t.Fatalf("unexpected diagnostics from legacy builder: %q, %v", logs, err)
	}
}

func TestRemoteOCIProfile(t *testing.T) {
	base := BuilderStatusResponse{BuilderID: "one", TotalSlots: 1, AvailableSlots: 1, Arch: "amd64", OCINative: true, VolumeSlots: 3, Balloon: true, Vsock: true}
	var posts atomic.Int32
	serve := func(status *atomic.Pointer[BuilderStatusResponse]) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != builderStatusPath {
				posts.Add(1)
				w.WriteHeader(503)
				return
			}
			_ = json.NewEncoder(w).Encode(status.Load())
		}))
		t.Cleanup(s.Close)
		return s
	}
	var first, second atomic.Pointer[BuilderStatusResponse]
	first.Store(&base)
	other := base
	other.BuilderID, other.AvailableSlots = "two", 0
	second.Store(&other)
	one, two := serve(&first), serve(&second)
	pool := func() *RemotePoolBuilder {
		return &RemotePoolBuilder{client: one.Client(), endpoints: []string{one.URL, two.URL}}
	}
	b := pool()
	profile, err := b.BuilderProfile(t.Context())
	if err != nil || profile != (BuilderProfile{Arch: "amd64", OCINative: true, VolumeSlots: 3, Balloon: true, Vsock: true}) {
		t.Fatalf("builder profile %+v: %v", profile, err)
	}
	for _, change := range []func(*BuilderStatusResponse){
		func(s *BuilderStatusResponse) { s.Arch = "arm64" },
		func(s *BuilderStatusResponse) { s.OCINative = false },
		func(s *BuilderStatusResponse) { s.VolumeSlots++ },
		func(s *BuilderStatusResponse) { s.Balloon = false },
		func(s *BuilderStatusResponse) { s.Vsock = false },
		func(s *BuilderStatusResponse) {
			*s = BuilderStatusResponse{BuilderID: "old", TotalSlots: 1, AvailableSlots: 1}
		},
	} {
		conflict := other
		change(&conflict)
		second.Store(&conflict)
		if got, err := pool().BuilderProfile(t.Context()); err == nil {
			t.Fatalf("accepted mixed profiles %+v and %+v: %+v", base, conflict, got)
		}
	}
	// A rolling upgrade between lookup and dispatch must not silently put a
	// different recipe or device layout under the old content address.
	digest := "sha256:" + strings.Repeat("1", 64)
	spec := BuildSpec{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 32, BaseImage: "app@" + digest}
	spec.TemplateID, err = ComputeOCITemplateID(profile.ImageKey(spec, digest))
	if err != nil {
		t.Fatal(err)
	}
	spec.Alias = spec.TemplateID
	changed := base
	changed.OCINative = false
	first.Store(&changed)
	second.Store(&changed)
	if _, err := b.BuildAndPublish(t.Context(), BuildRequest{BuildID: "attempt", Spec: spec}, nil); err == nil || posts.Load() != 0 {
		t.Fatalf("dispatched under changed profile: %v, posts=%d", err, posts.Load())
	}
	changedProfile, err := b.BuilderProfile(t.Context())
	if err != nil || changedProfile.OCINative {
		t.Fatalf("did not retain observed profile: %+v, %v", changedProfile, err)
	}
}

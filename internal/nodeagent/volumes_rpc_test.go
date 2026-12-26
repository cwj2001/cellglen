package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/volumes"
)

// The catalog reports an in-use error on one reservation; the other requests
// execute against the real catalog, staging driver, and agent.
type liveVolumeReservationFixture struct{ volumes.Store }

func (s liveVolumeReservationFixture) AttachVolume(ctx context.Context, spec volumes.AttachSpec, now time.Time) (volumes.Volume, volumes.Attachment, error) {
	if spec.VolumeID == "leased" {
		return volumes.Volume{}, volumes.Attachment{}, fmt.Errorf("private catalog details: %w", volumes.ErrVolumeInUse)
	}
	return s.Store.AttachVolume(ctx, spec, now)
}

func newLiveVolumeRPCFixture(t *testing.T) *harness {
	t.Helper()
	catalog, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "metadata.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { catalog.Close() })
	driver, err := volumes.NewLocalDriver(volumes.LocalDriverConfig{RootDir: t.TempDir(), SkipFormat: true})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: liveVolumeReservationFixture{catalog}, Driver: driver})
	mustOK(t, err)
	for _, id := range []string{"work", "cache", "leased"} {
		_, err := manager.Create(t.Context(), volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 3}
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	startRemoteSuspensionHarness(t, h, e, false)
	return h
}

func TestLiveVolumeRPCMutatesAndListsExactSandbox(t *testing.T) {
	ctx := t.Context()
	h := newLiveVolumeRPCFixture(t)
	s, ok := Service(h.client).(LiveVolumeService)
	if !ok {
		t.Fatal("remote execution service does not support live volumes")
	}
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	other, err := h.client.Create(ctx, h.request())
	mustOK(t, err)

	check := func(id string, want ...SandboxVolumeAttachment) {
		t.Helper()
		got, err := s.ListSandboxVolumes(ctx, id)
		if err != nil || got == nil || !slices.Equal(got, want) {
			t.Fatalf("list %s = %#v, %v; want %#v", id, got, err, want)
		}
	}
	attach := func(id, volume, path string, readOnly bool) (SandboxVolumeAttachment, error) {
		return s.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: id, VolumeID: volume, MountPath: path, ReadOnly: readOnly})
	}
	detach := func(id string) error {
		return s.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: id, VolumeID: "work"})
	}
	checkErr := func(got, want error) {
		t.Helper()
		var remote *Error
		if !errors.Is(got, want) || !errors.As(got, &remote) || !remote.AuthenticatedDisposition() {
			t.Fatalf("got %v; want authenticated %v", got, want)
		}
		if strings.Contains(got.Error(), "private catalog details") {
			t.Fatalf("remote exposed a private error: %v", got)
		}
		for _, different := range []error{ErrNotFound, volumes.ErrNotFound, volumes.ErrAttachmentNotFound, volumes.ErrVolumeBusy, volumes.ErrVolumeInUse, volumes.ErrInvalidInput} {
			if different != want && errors.Is(got, different) {
				t.Fatalf("%v also matched the unrelated %v", got, different)
			}
		}
	}

	check(i.ID)
	work := SandboxVolumeAttachment{VolumeID: "work", MountPath: "/workspace", Slot: 0}
	got, err := attach(i.ID, "work", "", false)
	if err != nil || got != work {
		t.Fatalf("attach default workspace: %#v, %v", got, err)
	}
	check(i.ID, work)
	check(other.ID)
	_, err = attach(other.ID, "work", "/mnt/work", false)
	checkErr(err, volumes.ErrVolumeBusy)
	_, err = attach(i.ID, "leased", "/mnt/leased", false)
	checkErr(err, volumes.ErrVolumeInUse)
	_, err = attach(i.ID, "missing", "/mnt/missing", false)
	checkErr(err, volumes.ErrNotFound)
	_, err = attach(i.ID, "cache", "/etc", true)
	checkErr(err, volumes.ErrInvalidInput)
	checkErr(detach(other.ID), volumes.ErrAttachmentNotFound)
	_, err = s.ListSandboxVolumes(ctx, h.request().ID)
	checkErr(err, ErrNotFound)
	_, err = s.ListSandboxVolumes(ctx, "../outside")
	checkErr(err, volumes.ErrInvalidInput)

	cache := SandboxVolumeAttachment{VolumeID: "cache", MountPath: "/mnt/cache", ReadOnly: true, Slot: 1}
	got, err = attach(i.ID, "cache", cache.MountPath, true)
	if err != nil || got != cache {
		t.Fatalf("attach read-only: %#v, %v", got, err)
	}
	check(i.ID, work, cache)
	mustOK(t, detach(i.ID))
	check(i.ID, cache)
	work.MountPath = "/mnt/work"
	got, err = attach(other.ID, "work", work.MountPath, false)
	if err != nil || got != work {
		t.Fatalf("detach did not release the lease for another sandbox: %#v, %v", got, err)
	}
	check(other.ID, work)
	_, err = h.client.Suspend(ctx, i.ID, "resident", "pause-volume-sandbox")
	mustOK(t, err)
	_, err = s.ListSandboxVolumes(ctx, i.ID)
	checkErr(err, ErrConflict)
}

func TestLiveVolumeRPCReportsUnsupportedNode(t *testing.T) {
	h, engine := autoPauseHarness(t, 13000, 13009)
	startRemoteSuspensionHarness(t, h, engine, false)
	i, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	_, err = Service(h.client).(LiveVolumeService).ListSandboxVolumes(t.Context(), i.ID)
	var remote *Error
	if !errors.Is(err, ErrLiveVolumesUnsupported) || !errors.As(err, &remote) || !remote.AuthenticatedDisposition() {
		t.Fatalf("node without live volumes returned %v, want authenticated unsupported response", err)
	}
}

func TestLiveVolumeRPCRejectsMixedRequestsAndWrongOwners(t *testing.T) {
	h := newLiveVolumeRPCFixture(t)
	i, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	post := func(client *Client, generation uint64, fields string) (int, string) {
		t.Helper()
		body := fmt.Sprintf(`{"format":3,"id":%q,%s}`, i.ID, fields)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.server.URL+"/v1/commands", strings.NewReader(body))
		mustOK(t, err)
		headers(r, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, generation)
		r.Header.Set("Content-Type", "application/json")
		res, err := client.http.Do(r)
		mustOK(t, err)
		defer res.Body.Close()
		var envelope struct{ Code string }
		if res.StatusCode == http.StatusOK {
			mustOK(t, json.NewDecoder(res.Body).Decode(&envelope))
		}
		return res.StatusCode, envelope.Code
	}
	for _, fields := range []string{
		`"operation":"volumeAttach","volumeID":"work","readOnly":null`,
		`"operation":"volumeAttach","volumeID":"work","readOnly":true,"readOnly":false`,
		`"operation":"volumeAttach","volumeId":"work"`,
		`"operation":"volumeAttach","volumeID":"work","create":null`,
		`"operation":"volumeDetach","volumeID":"work","readOnly":false`,
		`"operation":"volumeAttach","volumeID":"work","waitReady":false`,
		`"operation":"volumeList","volumeID":"work"`,
	} {
		status, code := post(h.client, i.Owner.Generation, fields)
		if status != http.StatusOK || code != "invalid_request" {
			t.Fatalf("malformed command %s: status %d, code %q", fields, status, code)
		}
	}
	const valid = `"operation":"volumeAttach","volumeID":"work"`
	if status, code := post(h.client, i.Owner.Generation+1, valid); status != http.StatusOK || code != "owner_mismatch" {
		t.Fatalf("stale owner could reach attach: %d %q", status, code)
	}
	cfg := h.client.cfg
	cfg.ControllerIdentity = "volume-observer"
	cfg.TLS = h.ca.identity(t, cfg.ControllerIdentity)
	wrongRole, err := NewClient(cfg)
	mustOK(t, err)
	t.Cleanup(func() { wrongRole.Close() })
	if status, _ := post(wrongRole, i.Owner.Generation, valid); status != http.StatusForbidden {
		t.Fatalf("non-controller mTLS identity reached attach: %d", status)
	}
	items, err := Service(h.client).(LiveVolumeService).ListSandboxVolumes(t.Context(), i.ID)
	if err != nil || len(items) != 0 {
		t.Fatalf("refused commands changed the sandbox: %#v, %v", items, err)
	}
}

func TestLiveVolumeRPCAcceptsAdditivePeerObservations(t *testing.T) {
	h := newLiveVolumeRPCFixture(t)
	ctx := t.Context()
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	client := placementCorruptingClient(t, h, func(body []byte) []byte {
		body = bytes.Replace(body, []byte(`{`), []byte(`{"peerDiagnostics":{"epoch":5},`), 1)
		return bytes.Replace(body, []byte(`"volumeID":"work"`), []byte(`"volumeID":"work","attachmentMetadata":{"revision":9}`), 1)
	})
	service := Service(client).(LiveVolumeService)
	want := SandboxVolumeAttachment{VolumeID: "work", MountPath: volumes.DefaultMountPath, ReadOnly: true}
	attached, err := service.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{
		SandboxID: instance.ID, VolumeID: want.VolumeID, ReadOnly: want.ReadOnly,
	})
	if err != nil || attached != want {
		t.Fatalf("extended attach = %#v, %v; want %#v", attached, err, want)
	}
	items, err := service.ListSandboxVolumes(ctx, instance.ID)
	if err != nil || !slices.Equal(items, []SandboxVolumeAttachment{want}) {
		t.Fatalf("extended list = %#v, %v; want %#v", items, err, want)
	}
}

func TestLiveVolumeRPCRejectsMalformedAuthenticatedList(t *testing.T) {
	h := newLiveVolumeRPCFixture(t)
	i, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	req := LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"}
	_, err = Service(h.client).(LiveVolumeService).AttachSandboxVolume(t.Context(), req)
	mustOK(t, err)
	known := `"volumes":[{"volumeID":"work","mountPath":"/workspace","readOnly":false,"slot":0}]`
	variants := []string{
		`"volumes":null`,
		`"volumes":[null]`,
		`"volumes":[{"volumeID":"work","mountPath":"/workspace","slot":0}]`,
		`"volumes":[{"volumeID":"work","mountPath":"/workspace","readOnly":false,"slot":999}]`,
		`"volumes":[],"volumes":[]`,
		`"volumes":[],"detached":true`,
		`"volumes":[],"code":"volume_not_found"`,
		`"volumes":[],"VolumeSandboxID":"other"`,
		`"volumes":[],"pending":false`,
		`"volumes":[{"volumeID":"work","volumeId":"other","mountPath":"/workspace","readOnly":false,"slot":0}]`,
		`"volumes":[{"volumeID":"work","mountPath":"/workspace","readOnly":false,"slot":0,"metadata":{"revision":1,"revision":2}}]`,
	}
	var mode atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded := &managementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}
		h.agent.Handler().ServeHTTP(recorded, r)
		reply := recorded.Body.String()
		if recorded.Code != http.StatusOK || !strings.Contains(reply, known) {
			t.Error("node did not produce the real attachment list")
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, strings.Replace(reply, known, variants[mode.Load()], 1))
	}))
	server.TLS, err = tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg := h.client.cfg
	cfg.Address = server.URL
	client, err := NewClient(cfg)
	mustOK(t, err)
	t.Cleanup(func() { client.Close() })
	for n, variant := range variants {
		mode.Store(int32(n))
		items, err := Service(client).(LiveVolumeService).ListSandboxVolumes(t.Context(), i.ID)
		var remote *Error
		if items != nil || !errors.As(err, &remote) || remote.Code != "response_uncertain" || remote.AuthenticatedDisposition() {
			t.Fatalf("malformed response %s crossed client boundary: %#v, %v", variant, items, err)
		}
	}
}

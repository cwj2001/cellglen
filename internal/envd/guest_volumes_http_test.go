// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestvolume"
)

const validGuestVolumeJSON = `{"device":"/dev/vdb","mountPath":"/workspace/vol","sizeBytes":1048576,"readOnly":true}`

type testGuestVolumeControl struct {
	mount   func(guestvolume.Request) error
	unmount func(guestvolume.Request) error
	sync    func(guestvolume.Request) error
}

func (v testGuestVolumeControl) mountVolume(_ context.Context, req guestvolume.Request) error {
	return v.mount(req)
}

func (v testGuestVolumeControl) quiesceVolume(_ context.Context, req guestvolume.Request, unmount bool) error {
	if !unmount {
		return v.sync(req)
	}
	return v.unmount(req)
}

func TestGuestVolumeRejectsGuestOriginEvenWithToken(t *testing.T) {
	server, handler, _ := newTestServer(t)
	server.initialized.Store(true)
	server.tokens.Set([]byte(testTokenA))
	for _, remote := range []string{"[::1]:4333", "[::ffff:0.0.0.0]:4333", "4:1000", "2:1000"} {
		req := httptest.NewRequest(http.MethodPost, guestvolume.MountPath, strings.NewReader(validGuestVolumeJSON))
		req.RemoteAddr = remote
		req.Header.Set(accessTokenHeader, testTokenA)
		want := http.StatusForbidden
		if !strings.HasPrefix(remote, "[") {
			req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, VsockAddr{CID: 4}))
			if remote == "2:1000" {
				want = http.StatusNoContent
			}
		}
		server.guestVolumes = testGuestVolumeControl{mount: func(guestvolume.Request) error { return nil }}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("peer %s: got %d, want %d", remote, rec.Code, want)
		}
	}
}

func TestGuestVolumeHTTPStrictAuthAndJSON(t *testing.T) {
	server, handler, _ := newTestServer(t)
	server.tokens.Set([]byte(testTokenA))
	if rec := doReq(t, handler, http.MethodPost, guestvolume.MountPath, testTokenA, strings.NewReader(validGuestVolumeJSON), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("uninitialized mount status = %d", rec.Code)
	}
	server.tokens.Set(nil)
	server.initialized.Store(true)
	if rec := doReq(t, handler, http.MethodPost, guestvolume.UnmountPath, "", strings.NewReader(validGuestVolumeJSON), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no-token mode unmount status = %d", rec.Code)
	}
	server.tokens.Set([]byte(testTokenA))

	var called int
	server.guestVolumes = testGuestVolumeControl{mount: func(req guestvolume.Request) error {
		called++
		if req != (guestvolume.Request{Device: "/dev/vdb", MountPath: "/workspace/vol", SizeBytes: 1048576, ReadOnly: true, ResumeExisting: true}) {
			t.Errorf("received request %+v", req)
		}
		return nil
	}}
	for _, tc := range []struct {
		name, method, path, token, body string
		status                          int
	}{
		{"missing-token", "POST", guestvolume.MountPath, "", validGuestVolumeJSON, 401},
		{"wrong-token", "POST", guestvolume.UnmountPath, testTokenB, validGuestVolumeJSON, 401},
		{"wrong-method", "GET", guestvolume.MountPath, testTokenA, validGuestVolumeJSON, 405},
		{"uncanonical-route", "POST", guestvolume.MountPath + "/", testTokenA, validGuestVolumeJSON, 404},
		{"missing-size", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, `"sizeBytes":1048576,`, "", 1), 400},
		{"null-mode", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, "true", "null", 1), 400},
		{"negative-capacity", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, "1048576", "-512", 1), 400},
		{"non-sector-capacity", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, "1048576", "511", 1), 400},
		{"invalid-device", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, "/dev/vdb", "/dev/vda", 1), 400},
		{"reserved-target", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, "/workspace/vol", "/etc/vol", 1), 400},
		{"unknown-field", "POST", guestvolume.MountPath, testTokenA, strings.TrimSuffix(validGuestVolumeJSON, "}") + `,"hostPath":"/fake"}`, 400},
		{"duplicate-field", "POST", guestvolume.MountPath, testTokenA, strings.TrimSuffix(validGuestVolumeJSON, "}") + `,"readOnly":false}`, 400},
		{"wrong-case", "POST", guestvolume.MountPath, testTokenA, strings.Replace(validGuestVolumeJSON, "sizeBytes", "SizeBytes", 1), 400},
		{"trailing-object", "POST", guestvolume.MountPath, testTokenA, validGuestVolumeJSON + " {}", 400},
		{"oversize", "POST", guestvolume.MountPath, testTokenA, validGuestVolumeJSON + strings.Repeat(" ", maxGuestVolumeBodyBytes), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doReq(t, handler, tc.method, tc.path, tc.token, strings.NewReader(tc.body), nil)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
		})
	}
	if called != 0 {
		t.Fatalf("rejected requests performed %d mount operations", called)
	}
	body := strings.TrimSuffix(validGuestVolumeJSON, "}") + `,"resumeExisting":true}`
	if rec := doReq(t, handler, http.MethodPost, guestvolume.MountPath, testTokenA, strings.NewReader(body), nil); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || called != 1 {
		t.Fatalf("mount status=%d body=%q mount calls=%d", rec.Code, rec.Body.String(), called)
	}
}

func TestGuestVolumeHTTPRequireExisting(t *testing.T) {
	server, handler, _ := newTestServer(t)
	server.initialized.Store(true)
	server.tokens.Set([]byte(testTokenA))
	for _, tc := range []struct {
		name, path, fields string
		err                error
		code               int
	}{
		{"exact", guestvolume.MountPath, `,"requireExisting":true`, nil, 204},
		{"conflict", guestvolume.MountPath, `,"requireExisting":true`, errGuestVolumeBusy, 409},
		{"both-flags", guestvolume.MountPath, `,"requireExisting":true,"resumeExisting":true`, nil, 400},
		{"on-unmount", guestvolume.UnmountPath, `,"requireExisting":true`, nil, 400},
		{"on-sync", guestvolume.SyncPath, `,"requireExisting":true`, nil, 400},
		{"null", guestvolume.MountPath, `,"requireExisting":null`, nil, 400},
		{"duplicate", guestvolume.MountPath, `,"requireExisting":true,"requireExisting":false`, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			server.guestVolumes = testGuestVolumeControl{mount: func(req guestvolume.Request) error {
				calls++
				if !req.RequireExisting || req.ResumeExisting {
					t.Fatalf("incorrect mode: %+v", req)
				}
				return tc.err
			}}
			body := strings.TrimSuffix(validGuestVolumeJSON, "}") + tc.fields + "}"
			rec := doReq(t, handler, http.MethodPost, tc.path, testTokenA, strings.NewReader(body), nil)
			wantCalls := 1
			if tc.code == http.StatusBadRequest {
				wantCalls = 0
			}
			if rec.Code != tc.code || calls != wantCalls {
				t.Fatalf("status = %d, mount handler calls = %d, want %d and %d", rec.Code, calls, tc.code, wantCalls)
			}
		})
	}
}

func TestGuestVolumeHTTPProofStatuses(t *testing.T) {
	server, handler, _ := newTestServer(t)
	server.initialized.Store(true)
	server.tokens.Set([]byte(testTokenA))
	for _, tc := range []struct {
		path string
		err  error
		code int
	}{
		{guestvolume.MountPath, errors.New("mount failed"), http.StatusInternalServerError},
		{guestvolume.MountPath, errGuestVolumeBusy, http.StatusInternalServerError},
		{guestvolume.MountPath, errors.Join(errGuestVolumeSafeRollback, errors.New("mount failed")), http.StatusUnprocessableEntity},
		{guestvolume.UnmountPath, errGuestVolumeBusy, http.StatusConflict},
		{guestvolume.UnmountPath, errors.New("flush failed"), http.StatusInternalServerError},
		{guestvolume.UnmountPath, nil, http.StatusNoContent},
		{guestvolume.SyncPath, nil, http.StatusNoContent},
	} {
		operation := func(guestvolume.Request) error { return tc.err }
		server.guestVolumes = testGuestVolumeControl{mount: operation, unmount: operation, sync: operation}
		rec := doReq(t, handler, http.MethodPost, tc.path, testTokenA, strings.NewReader(validGuestVolumeJSON), nil)
		if rec.Code != tc.code {
			t.Fatalf("%s (%v) status = %d, want %d: %s", tc.path, tc.err, rec.Code, tc.code, rec.Body)
		}
	}
}

type guestVolumeWaitingContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *guestVolumeWaitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func guestVolumeHTTPAsync(ctx context.Context, h http.Handler, path, token string) <-chan int {
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(validGuestVolumeJSON))
	request.Header.Set(accessTokenHeader, token)
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, request)
		done <- rec.Code
	}()
	return done
}

func awaitGuestVolumeTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for guest volume operation")
		var zero T
		return zero
	}
}

func TestGuestVolumeHTTPLockRechecksRotatedToken(t *testing.T) {
	server, handler, _ := newTestServer(t)
	server.initialized.Store(true)
	server.tokens.Set([]byte(testTokenA))
	server.guestVolumes = testGuestVolumeControl{mount: func(guestvolume.Request) error { return nil }}
	if err := server.initLock.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx := &guestVolumeWaitingContext{Context: t.Context(), waiting: make(chan struct{})}
	done := guestVolumeHTTPAsync(ctx, handler, guestvolume.MountPath, testTokenA)
	awaitGuestVolumeTest(t, ctx.waiting)
	server.tokens.Set([]byte(testTokenB))
	server.initLock.Release()
	if code := awaitGuestVolumeTest(t, done); code != http.StatusUnauthorized {
		t.Fatalf("rotated-out request status = %d", code)
	}
}

func TestGuestVolumeHTTPSerializesMountAndProofUnmount(t *testing.T) {
	server, handler, _ := newTestServer(t)
	server.initialized.Store(true)
	server.tokens.Set([]byte(testTokenA))
	start := make(chan struct{})
	continueMount := make(chan struct{})
	var finishedMount atomic.Bool
	server.guestVolumes = testGuestVolumeControl{
		mount: func(guestvolume.Request) error {
			close(start)
			select {
			case <-continueMount:
			case <-t.Context().Done():
				return t.Context().Err()
			}
			finishedMount.Store(true)
			return nil
		},
		unmount: func(guestvolume.Request) error {
			if !finishedMount.Load() {
				return errors.New("unmount ran before mount completed")
			}
			return nil
		},
	}
	mountCtx, cancelMount := context.WithCancel(t.Context())
	defer cancelMount()
	mountDone := guestVolumeHTTPAsync(mountCtx, handler, guestvolume.MountPath, testTokenA)
	awaitGuestVolumeTest(t, start)
	cancelMount() // The kernel mount may still be in progress after the host loses its reply.
	ctx := &guestVolumeWaitingContext{Context: t.Context(), waiting: make(chan struct{})}
	unmountDone := guestVolumeHTTPAsync(ctx, handler, guestvolume.UnmountPath, testTokenA)
	awaitGuestVolumeTest(t, ctx.waiting)
	close(continueMount)
	if mount, unmount := awaitGuestVolumeTest(t, mountDone), awaitGuestVolumeTest(t, unmountDone); mount != http.StatusNoContent || unmount != http.StatusNoContent {
		t.Fatalf("mount=%d unmount=%d, want 204 for both", mount, unmount)
	}
}

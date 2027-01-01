package datagateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func assertTerminalGatewayResponse(t *testing.T, w *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	var got struct {
		Code      int    `json:"code"`
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
		Hint      string `json:"hint"`
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &got))
	if code != "" && (!strings.Contains(got.Hint, "/v2/sandboxes/") || !strings.Contains(got.Hint, "DELETE")) ||
		code == "" && got.Hint != "" {
		t.Fatalf("unexpected terminal guidance: %s", w.Body.String())
	}
	if w.Code != status || got.Code != status || got.ErrorCode != code || got.Message != message ||
		w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d %v %q; want %d %q %q", w.Code, w.Header(), w.Body.String(), status, code, message)
	}
}

func TestGatewayTerminalFailureRouteAndAdmissionStage(t *testing.T) {
	for _, route := range []struct {
		method, path string
		port         int
		nativeEnvd   bool
	}{
		{"POST", "/dir/../%65xec", core.EnvdPort, true},
		{"GET", "/pty/attach", core.EnvdPort, true},
		{"GET", "/health", core.EnvdPort, false},
		{"POST", "/files/compose", core.EnvdPort, false},
		{"POST", "/process.Process/Start", core.EnvdPort, false},
		{"POST", "/filesystem.Filesystem/Stat", core.EnvdPort, false},
		{"GET", "/health", 8080, false},
	} {
		for _, stage := range []string{"initial", "late"} {
			t.Run(strconv.Itoa(route.port)+"/"+route.path+"/"+stage, func(t *testing.T) {
				problem := &guestproxy.Error{Status: http.StatusGone, ErrorCode: "sandbox_oom_killed", Message: "sandbox was killed after running out of memory"}
				if route.port == core.EnvdPort && !route.nativeEnvd {
					problem = &guestproxy.Error{Status: http.StatusBadGateway, Message: nodeagent.EnvdNotFoundMessage}
				}
				h := setupTestHandler(setupDataTargetFunc(func(ctx context.Context, _, _ string, _ int) (url.URL, http.RoundTripper, error) {
					if guestproxy.IsNativeEnvdRoute(ctx) != route.nativeEnvd ||
						guestproxy.IsEnvdHealthProbe(ctx) != (route.port == core.EnvdPort && route.path == "/health") {
						t.Fatal("target did not receive the validated envd route classification")
					}
					if stage == "initial" {
						return url.URL{}, nil, problem
					}
					return url.URL{Scheme: "http", Host: "guest"}, setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return nil, problem
					}), nil
				}))
				r := dataRequest(t, t.Context(), route.method, "http://gateway"+route.path, "sandbox")
				r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(route.port))
				w := httptest.NewRecorder()
				h.ServeHTTP(&setupRecorder{w}, r)
				assertTerminalGatewayResponse(t, w, problem.Status, problem.ErrorCode, problem.Message)
			})
		}
	}
}

func TestGatewayPassesThroughGuestGone(t *testing.T) {
	// Even a guest response that happens to use the same status and failure
	// code belongs to the guest, not to the execution node's admission gate.
	const body = `{"error_code":"sandbox_oom_killed","code":410,"message":"guest state","extra":0}`
	for _, path := range []string{"", "/v1/executions/sandbox"} {
		h := setupTestHandler(setupDataTargetFunc(func(context.Context, string, string, int) (url.URL, http.RoundTripper, error) {
			return url.URL{Scheme: "http", Host: "upstream", Path: path}, setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusGone, Header: http.Header{
					"Content-Type": {"application/problem+json"}, "X-Guest": {"true"},
				}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
			}), nil
		}))
		r := dataRequest(t, t.Context(), http.MethodGet, "http://gateway/preview", "sandbox")
		r.Header.Set("E2b-Sandbox-Port", "8080")
		w := httptest.NewRecorder()
		h.ServeHTTP(&setupRecorder{w}, r)
		if w.Code != http.StatusGone || w.Header().Get("Content-Type") != "application/problem+json" ||
			w.Header().Get("X-Guest") != "true" || w.Body.String() != body {
			t.Fatalf("target path %q: guest response altered: %d %v %q", path, w.Code, w.Header(), w.Body.String())
		}
	}
}

func TestGatewayScopedPortCookieBootstrapPreservesTerminalRefusal(t *testing.T) {
	const body = `{"code":410,"error_code":"sandbox_failed","message":"sandbox failed"}`
	h := NewHandlerWithOptions(func(string) (DataTarget, error) {
		return setupDataTargetFunc(func(context.Context, string, string, int) (url.URL, http.RoundTripper, error) {
			return url.URL{Scheme: "https", Host: "relay", Path: "/v1/executions/sandbox"}, setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusGone, Body: io.NopCloser(strings.NewReader(body))}, nil
			}), nil
		}), nil
	}, HandlerOptions{SandboxDomain: "apps.example.com", AllowScopedPortCookie: true})
	r := httptest.NewRequest(http.MethodGet, "https://8080-sandbox.apps.example.com"+guestproxy.PortCookieBootstrapPath, nil)
	r.Header.Set("X-Access-Token", "v2_"+strings.Repeat("t", 48))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertTerminalGatewayResponse(t, w, http.StatusGone, "sandbox_failed", "sandbox failed")
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatal("terminal sandbox issued a port cookie")
	}
}

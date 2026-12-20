package nodeagent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestPublicAppConfigRequiresDeclaredPorts(t *testing.T) {
	cfg := newHarnessConfig(t, nil, 40000, 40010).cfg
	cfg.HTTPPorts = []int{8081, 8080}
	cfg.PublicAppPorts = []int{8081, 8080}
	got, err := NormalizeConfigFields(cfg, false)
	if err != nil || !slices.Equal(got.PublicAppPorts, []int{8080, 8081}) {
		t.Fatalf("bad normalized public ports: %v, %v", got.PublicAppPorts, err)
	}
	for _, ports := range [][]int{{8082}, {core.EnvdPort}, {8080, 8080}} {
		cfg.PublicAppPorts = ports
		if _, err := NormalizeConfigFields(cfg, false); err == nil {
			t.Errorf("accepted public ports %v", ports)
		}
	}
}

type fileTarget interface {
	DataTarget(context.Context, string, string, int) (url.URL, http.RoundTripper, error)
}

func fileClaim(i core.Instance, op string, v2 bool) guestproxy.SignedFileAuth {
	auth := guestproxy.SignedFileAuth{Path: "/tmp/file + x", Operation: op, Username: "user"}
	sign := guestproxy.SignFileV1
	if v2 {
		auth.Expiration = strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
		sign = guestproxy.SignFileHMAC
	}
	auth.Signature = sign(i.AccessToken, auth.Path, op, auth.Username, auth.Expiration)
	return auth
}

func envdStatus(t *testing.T, res *http.Response, err error) int {
	t.Helper()
	if err != nil {
		var problem *guestproxy.Error
		if !errors.As(err, &problem) || problem.Status == 502 && problem.Message != "sandbox was not found" {
			t.Fatalf("unexpected envd error: %v", err)
		}
		return problem.Status
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	mustOK(t, err)
	if (res.StatusCode == 502 || res.StatusCode == 409) && string(body) != "sandbox was not found\n" {
		t.Fatalf("unexpected envd refusal: HTTP %d %q", res.StatusCode, body)
	}
	return res.StatusCode
}

// Resolve and send separately so a change to live authority between those
// operations cannot be hidden by a fresh lookup at the gateway.
func resolveFile(t *testing.T, target fileTarget, id string, auth guestproxy.SignedFileAuth) func() int {
	t.Helper()
	ctx := guestproxy.WithSignedFileAuth(t.Context(), auth)
	base, transport, err := target.DataTarget(ctx, id, "", core.EnvdPort)
	if err != nil {
		return func() int { return envdStatus(t, nil, err) }
	}
	base.Path += "/files"
	q := url.Values{"signature": {auth.Signature}, "path": {auth.Path}, "username": {auth.Username}}
	if auth.Expiration != "" {
		q.Set("signature_expiration", auth.Expiration)
	}
	base.RawQuery = q.Encode()
	method := "GET"
	if auth.Operation == "write" {
		method = "POST"
	}
	return func() int {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base.String(), nil)
		mustOK(t, err)
		res, err := transport.RoundTrip(r)
		return envdStatus(t, res, err)
	}
}

func TestSignedFilesRequireLiveNodeAuthority(t *testing.T) {
	var calls atomic.Int32
	var expected atomic.Value
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if values := r.Header.Values("X-Access-Token"); len(values) != 1 || values[0] != expected.Load() || r.URL.Path != "/files" || r.URL.Query().Get("path") != "/tmp/file + x" || r.URL.Query().Get("signature") == "" || r.Header.Values(HeaderPublicApp) != nil {
			t.Error("signed request did not receive exactly the live guest token and original claim")
		}
		w.WriteHeader(204)
	}))
	defer guest.Close()
	h, i, client := newBudgetAgent(t, guest.URL, 2, true)
	expected.Store(i.AccessToken)
	targets := []fileTarget{h.agent, client}
	for _, target := range targets {
		for _, v2 := range []bool{false, true} {
			for _, op := range []string{"read", "write"} {
				auth := fileClaim(i, op, v2)
				if got := resolveFile(t, target, i.ID, auth)(); got != 204 {
					t.Fatalf("%T %s v2=%v status %d", target, op, v2, got)
				}
				for _, change := range []func(*guestproxy.SignedFileAuth){
					func(a *guestproxy.SignedFileAuth) { a.Path += "-other" },
					func(a *guestproxy.SignedFileAuth) { a.Signature += "x" },
					func(a *guestproxy.SignedFileAuth) { a.Expiration = "1" },
					func(a *guestproxy.SignedFileAuth) { a.Username = "other" },
					func(a *guestproxy.SignedFileAuth) {
						if a.Operation == "read" {
							a.Operation = "write"
						} else {
							a.Operation = "read"
						}
					},
				} {
					bad := auth
					change(&bad)
					if got := resolveFile(t, target, i.ID, bad)(); got != 401 {
						t.Fatalf("%T modified %s status %d", target, op, got)
					}
				}
			}
		}
		if _, _, err := target.DataTarget(t.Context(), i.ID, "", core.EnvdPort); err == nil {
			t.Fatal("empty token accepted without signed context")
		}
		if _, _, err := target.DataTarget(guestproxy.WithPublicAppAccess(t.Context()), i.ID, "", core.EnvdPort); err == nil {
			t.Fatal("public context granted envd access")
		}
		if _, _, err := target.DataTarget(guestproxy.WithSignedFileAuth(t.Context(), fileClaim(i, "read", true)), i.ID, "", 8080); err == nil {
			t.Fatal("file context granted app access")
		}
	}
	if calls.Load() != 8 {
		t.Fatalf("invalid request reached guest: %d calls", calls.Load())
	}
	old := fileClaim(i, "read", true)
	local := resolveFile(t, h.agent, i.ID, old)
	remote := resolveFile(t, client, i.ID, old)
	// Change the journal binding, not the process clock. The independent
	// deadline sweeper must not turn the expired gate into a removal race.
	updateBinding := func(binding core.Instance) {
		t.Helper()
		raw := fixtureJSON(t, instanceWire(binding))
		h.agent.mu.Lock()
		_, err := h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", raw, i.ID)
		h.agent.mu.Unlock()
		mustOK(t, err)
	}
	i.AccessToken = randomID()
	updateBinding(i)
	expected.Store(i.AccessToken)
	if local() != 401 || remote() != 401 {
		t.Fatal("pre-resolved signed URL survived live token rotation")
	}
	fresh := fileClaim(i, "read", false)
	for _, target := range targets {
		if got := resolveFile(t, target, i.ID, fresh)(); got != 204 {
			t.Fatalf("rotated token status %d", got)
		}
	}
	expired := i
	expired.ExpiresAt = time.Now().Add(-time.Second)
	updateBinding(expired)
	for _, target := range targets {
		if got := resolveFile(t, target, i.ID, fresh)(); got != 502 {
			t.Fatalf("expired lease status %d", got)
		}
	}
	updateBinding(i)
	mustOK(t, h.agent.Remove(t.Context(), i.ID))
	for _, target := range targets {
		if got := resolveFile(t, target, i.ID, fresh)(); got != 502 {
			t.Fatalf("removed sandbox status %d", got)
		}
	}
	if calls.Load() != 10 {
		t.Fatalf("stale grants reached guest: %d calls", calls.Load())
	}
}

func TestSuspendedSandboxRejectsSignedFile(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("suspended guest contacted") }))
	defer guest.Close()
	f := newStreamLifecycleFixture(t, guest.URL, 1)
	i := f.create(t, 60)
	auth := fileClaim(i, "read", true)
	before := resolveFile(t, f.harness.agent, i.ID, auth)
	_, err := f.service.(SuspensionService).Suspend(t.Context(), i.ID, "resident", "pause-signed-file")
	mustOK(t, err)
	if got := before(); got != 502 {
		t.Fatalf("pending transport status %d after suspension", got)
	}
	if got := resolveFile(t, f.harness.agent, i.ID, auth)(); got != 502 {
		t.Fatalf("suspended sandbox status %d", got)
	}
	// The private relay signals suspension with 409 before gateway translation.
	if got := resolveFile(t, f.service, i.ID, auth)(); got != 409 {
		t.Fatalf("suspended sandbox status %d", got)
	}
}

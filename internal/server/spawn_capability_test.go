package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestSpawnCapabilitySigningAndRotation(t *testing.T) {
	old, next := sha256.Sum256([]byte("old test seed")), sha256.Sum256([]byte("new test seed"))
	initial := &spawnCapabilityKeys{current: old}
	rotated := &spawnCapabilityKeys{current: next, previous: &old}
	current := &spawnCapabilityKeys{current: next}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	options := spawnCapabilityOptions{Depth: 2, MaxChildren: 3, AllowedTemplates: []string{"test"}}
	oldToken, err := initial.mint(options, "parent", "root", now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := rotated.mint(options, "parent", "root", now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{oldToken, newToken} {
		claims, err := rotated.verify(token, now)
		if err != nil || claims.ParentID != "parent" || claims.RootID != "root" || claims.RemainingDepth != 2 || claims.MaxChildren != 3 || len(claims.AllowedTemplates) != 1 || claims.AllowedTemplates[0] != "test" {
			t.Fatalf("unexpected claims: %+v, %v", claims, err)
		}
	}
	if _, err := current.verify(newToken, now); err != nil {
		t.Fatal(err)
	}
	payload, sig, _ := strings.Cut(strings.TrimPrefix(newToken, spawnTokenPrefix), ".")
	replacement := byte('A')
	if sig[0] == replacement {
		replacement = 'B'
	}
	badSig := spawnTokenPrefix + payload + "." + string(replacement) + sig[1:]
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte(`{"v":1,`), decoded[1:]...)
	duplicateToken := spawnTokenPrefix + base64.RawURLEncoding.EncodeToString(duplicate) + "." + base64.RawURLEncoding.EncodeToString(spawnMAC(&next, duplicate))
	for _, token := range []string{oldToken, badSig, duplicateToken, newToken + ".", spawnTokenPrefix + strings.Repeat("A", maxSpawnClaimBytes*2) + "." + sig} {
		if _, err := current.verify(token, now); err == nil {
			t.Fatal("invalid or retired token accepted")
		}
	}
	if _, err := rotated.verify(newToken, now.Add(time.Minute)); err == nil {
		t.Fatal("token accepted at its expiry boundary")
	}
}

func TestSpawnConfigValidation(t *testing.T) {
	for _, raw := range []string{
		`{"spawnCapabilityKeyFile":"relative"}`,
		`{"previousSpawnCapabilityKeyFile":"/keys/old"}`,
		`{"spawnCapabilityKeyFile":"/keys/new","previousSpawnCapabilityKeyFile":"/keys/../old"}`,
		`{"egress":{"version":1,"mode":"unknown"}}`,
		`{"egress":{"mode":"allow"}}`,
	} {
		if _, err := DecodeConfig([]byte(raw)); err == nil {
			t.Fatalf("invalid spawn configuration accepted: %s", raw)
		}
	}
	_, err := DecodeConfig([]byte(`{"managementBodyTimeoutSeconds":2,"spawnCapabilityKeyFile":"/keys/new","previousSpawnCapabilityKeyFile":"/keys/old","egress":{"version":1,"mode":"deny"}}`))
	if err != nil {
		t.Fatal(err)
	}
}

func TestSpawnCapabilityKeyFiles(t *testing.T) {
	dir := t.TempDir()
	key := sha256.Sum256([]byte("test seed"))
	path := filepath.Join(dir, "current")
	if err := os.WriteFile(path, key[:], 0600); err != nil {
		t.Fatal(err)
	}
	if keys, err := loadSpawnCapabilityKeys(path, ""); err != nil || keys.current != key {
		t.Fatalf("load key: %v", err)
	}
	if keys, err := loadSpawnCapabilityKeys("", ""); err != nil || keys != nil {
		t.Fatal("empty config must disable spawn capabilities")
	}
	if _, err := loadSpawnCapabilityKeys("", path); err == nil {
		t.Fatal("previous key enabled a disabled signer")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, key[:len(key)-1], 0600); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(dir, "long")
	if err := os.WriteFile(long, append(key[:], '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{link, short, long, dir} {
		if _, err := loadSpawnCapabilityKeys(invalid, ""); err == nil {
			t.Fatal("accepted invalid current key file")
		}
		if _, err := loadSpawnCapabilityKeys(path, invalid); err == nil {
			t.Fatal("accepted invalid previous key file")
		}
	}
	previous := filepath.Join(dir, "previous")
	if err := os.WriteFile(previous, key[:], 0600); err != nil {
		t.Fatal(err)
	}
	if keys, err := loadSpawnCapabilityKeys(path, previous); err != nil || keys.previous == nil || *keys.previous != key {
		t.Fatalf("load singly linked previous key: %v", err)
	}
	hardlink := filepath.Join(dir, "hardlink")
	if err := os.Link(previous, hardlink); err != nil {
		t.Fatal(err)
	}
	for _, linked := range []string{previous, hardlink} {
		if _, err := loadSpawnCapabilityKeys(linked, ""); err == nil {
			t.Fatalf("accepted hardlinked current key %s", filepath.Base(linked))
		}
		if _, err := loadSpawnCapabilityKeys(path, linked); err == nil {
			t.Fatalf("accepted hardlinked previous key %s", filepath.Base(linked))
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSpawnCapabilityKeys(path, ""); err == nil {
		t.Fatal("accepted over-permissive key file")
	}
}

const spawnTestAPIKey = "test-key"
const spawnTestOptions = `{"depth":2,"maxChildren":4,"allowedTemplates":["test"]}`

type spawnNodeFixture struct {
	*e2bCompatMockService
	createRequests []nodeagent.CreateRequest
	beforeCreate   func() error
	removedIDs     []string
	timeoutRequest nodeagent.TimeoutRequest
}

func (n *spawnNodeFixture) Create(ctx context.Context, q nodeagent.CreateRequest) (core.Instance, error) {
	n.createRequests = append(n.createRequests, q)
	if n.beforeCreate != nil {
		if err := n.beforeCreate(); err != nil {
			return core.Instance{}, err
		}
	}
	i, err := n.e2bCompatMockService.Create(ctx, q)
	if err == nil && !q.ExpiresNoLaterThan.IsZero() && i.ExpiresAt.After(q.ExpiresNoLaterThan) {
		i.ExpiresAt = q.ExpiresNoLaterThan
		n.instances[i.ID] = i
	}
	return i, err
}

func (n *spawnNodeFixture) Instance(ctx context.Context, id string) (core.Instance, error) {
	i, err := n.e2bCompatMockService.Instance(ctx, id)
	if err == nil && i.State == "failed" {
		return i, &nodeagent.Error{Code: i.ErrorCode}
	}
	return i, err
}

func (n *spawnNodeFixture) Remove(ctx context.Context, id string) error {
	n.removedIDs = append(n.removedIDs, id)
	return n.e2bCompatMockService.Remove(ctx, id)
}

func (n *spawnNodeFixture) SetTimeout(ctx context.Context, q nodeagent.TimeoutRequest) (core.Instance, error) {
	n.timeoutRequest = q
	return n.e2bCompatMockService.SetTimeout(ctx, q)
}

func newSpawnFixture(t *testing.T) (*Server, *spawnNodeFixture) {
	t.Helper()
	s, n := keyedCreateServer(t)
	svc := &spawnNodeFixture{e2bCompatMockService: n.e2bCompatMockService}
	s.router.nodes()[0].service = svc
	s.spawnKeys = &spawnCapabilityKeys{current: sha256.Sum256([]byte("fixture seed"))}
	var err error
	s.spawnQuota, err = newSpawnQuotaStore(t.Context(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return s, svc
}

func spawnRequest(t *testing.T, s *Server, method, path, body string, status int, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	for j := 0; j < len(headers); j += 2 {
		r.Header.Add(headers[j], headers[j+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(&createDeadlineWriter{ResponseRecorder: w}, r)
	if w.Code != status {
		t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, status)
	}
	return w
}

func spawnResponse(t *testing.T, w *httptest.ResponseRecorder) (id, token string) {
	t.Helper()
	var result struct{ SandboxID, SpawnCapability string }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), spawnTestAPIKey) {
		t.Fatal("unsafe credential response")
	}
	return result.SandboxID, result.SpawnCapability
}

func spawnAdminCreate(t *testing.T, s *Server, body string, headers ...string) string {
	t.Helper()
	id, _ := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", body, 201, append(headers, "X-API-KEY", spawnTestAPIKey)...))
	if id == "" {
		t.Fatal("missing sandbox ID")
	}
	return id
}

func spawnMint(t *testing.T, s *Server, parentID, options string) string {
	t.Helper()
	_, token := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes/"+parentID+"/spawn-capability", options, 201, "X-API-KEY", spawnTestAPIKey))
	if !strings.HasPrefix(token, spawnTokenPrefix) {
		t.Fatal("missing spawn capability")
	}
	return token
}

func TestSpawnCapabilityPostgresControllerToExecutionNode(t *testing.T) {
	key := sha256.Sum256([]byte("controller fixture"))
	path := filepath.Join(t.TempDir(), "spawn.key")
	if err := os.WriteFile(path, key[:], 0600); err != nil {
		t.Fatal(err)
	}
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 3, func(c *Config) { c.SpawnCapabilityKeyFile = path })
	parent := f.create(201)["sandboxID"].(string)
	minted := f.request(f.public, "POST", "/v2/sandboxes/"+parent+"/spawn-capability",
		`{"depth":1,"maxChildren":1,"allowedTemplates":["test"]}`, nil, 201)
	token := minted["spawnCapability"].(string)
	const body = `{"timeout":600,"envVars":{"PRIVATE":"retained"}}`
	create := func() string {
		t.Helper()
		id, _ := spawnResponse(t, spawnRequest(t, f.app, "POST", "/v2/sandboxes", body, 201,
			spawnTokenHeader, token, "Idempotency-Key", "one-child"))
		return id
	}
	child := create()
	if child == "" || create() != child {
		t.Fatal("idempotent PG replay created a second child")
	}
	p, err := f.app.owned(t.Context(), parent)
	if err != nil {
		t.Fatal(err)
	}
	i, err := f.app.owned(t.Context(), child)
	if err != nil || i.Metadata[spawnParentMetadata] != parent || i.ExpiresAt.After(p.ExpiresAt) {
		t.Fatalf("remote child lost its parent grant: %v", err)
	}
	spawnRequest(t, f.app, "POST", "/v2/sandboxes/"+child+"/timeout", `{"timeout":1}`, 204, spawnTokenHeader, token)
	spawnRequest(t, f.app, "DELETE", "/v2/sandboxes/"+child, "", 204, spawnTokenHeader, token)
	spawnRequest(t, f.app, "POST", "/v2/sandboxes", body, 429, spawnTokenHeader, token)
}

func TestSpawnCapabilityChildScopeAndRoutes(t *testing.T) {
	s, node := newSpawnFixture(t)
	parent := spawnAdminCreate(t, s, `{}`)
	unrelated := spawnAdminCreate(t, s, `{}`)
	token := spawnMint(t, s, parent, spawnTestOptions)
	spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token, "X-API-KEY", "")
	spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token, "X-API-KEY", "wrong")
	spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token, "Authorization", "Bearer "+token)
	spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token, spawnTokenHeader, token)
	spawnRequest(t, s, "HEAD", "/v2/sandboxes", "", 401, spawnTokenHeader, token)
	for _, endpoint := range []string{
		"POST /v2/sandboxes/batch", "POST /v2/sandboxes/" + parent + "/spawn-capability", "POST /v1/create-intents",
		"GET /secrets", "GET /v3/templates", "POST /v2/sandboxes/" + parent + "/connect", "PUT /sandboxes/" + parent + "/network",
	} {
		method, path, _ := strings.Cut(endpoint, " ")
		spawnRequest(t, s, method, path, `{}`, 401, spawnTokenHeader, token)
	}
	first, unasked := spawnResponse(t, spawnRequest(t, s, "POST", "/sandboxes", `{}`, 201, "Authorization", "Bearer "+token))
	if first == "" || unasked != "" {
		t.Fatal("create did not keep spawn capability opt-in")
	}
	second, _ := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 201, spawnTokenHeader, token))
	if first == second {
		t.Fatal("separate creates returned the same child")
	}
	copied := node.instances[first]
	copied.ID, _ = core.ExecutionIDForOperation(s.router.nodes()[0].info.RouteTag, false, "copied-metadata")
	node.instances[copied.ID] = copied
	for index, prefix := range []string{"/sandboxes", "/v2/sandboxes"} {
		w := spawnRequest(t, s, "GET", prefix, "", 200, spawnTokenHeader, token)
		var listed []struct{ SandboxID string }
		if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil || len(listed) != 2 || w.Header().Get("X-Total-Running") != "2" ||
			!strings.Contains(w.Body.String(), first) || !strings.Contains(w.Body.String(), second) {
			t.Fatalf("list escaped scope: %s", w.Body.String())
		}
		spawnRequest(t, s, "GET", prefix+"?state=queued", "", 403, spawnTokenHeader, token)
		for _, id := range []string{parent, unrelated, copied.ID} {
			spawnRequest(t, s, "GET", prefix+"/"+id, "", 404, spawnTokenHeader, token)
			spawnRequest(t, s, "DELETE", prefix+"/"+id, "", 404, spawnTokenHeader, token)
			spawnRequest(t, s, "POST", prefix+"/"+id+"/timeout", `{"timeout":1}`, 404, spawnTokenHeader, token)
		}
		own := []string{first, second}[index]
		spawnRequest(t, s, "GET", prefix+"/"+own, "", 200, spawnTokenHeader, token)
		spawnRequest(t, s, "POST", prefix+"/"+own+"/timeout", `{"timeout":60}`, 403, spawnTokenHeader, token)
		spawnRequest(t, s, "POST", prefix+"/"+own+"/timeout", `{"timeout":1}`, 204, spawnTokenHeader, token)
		if !node.timeoutRequest.ExpiresNoLaterThan.Equal(node.instances[parent].ExpiresAt) {
			t.Fatal("lifetime request was not capped at the parent deadline")
		}
	}
	spawnRequest(t, s, "DELETE", "/sandboxes/"+first, "", 204, spawnTokenHeader, token)
	spawnRequest(t, s, "DELETE", "/v2/sandboxes/"+second, "", 204, spawnTokenHeader, token)
	spawnRequest(t, s, "GET", "/v2/sandboxes/"+unrelated, "", 200, spawnTokenHeader, token, "X-API-KEY", spawnTestAPIKey)
	for _, command := range node.createRequests {
		for k, value := range command.EnvVars {
			if k == "CELLGLEN_SPAWN_TOKEN" || value == spawnTestAPIKey || strings.HasPrefix(value, spawnTokenPrefix) {
				t.Fatal("controller injected a management credential")
			}
		}
	}
	for _, state := range []string{"paused", "removed", "running"} {
		i := node.instances[parent]
		i.State = state
		if state == "running" {
			i.ExpiresAt = time.Now().Add(-time.Second)
		}
		node.instances[parent] = i
		spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token)
	}
	delete(node.instances, parent)
	spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token)
}

func TestSpawnCapabilityDismissesOnlyItsFailedChild(t *testing.T) {
	s, node := newSpawnFixture(t)
	parent := spawnAdminCreate(t, s, `{}`)
	unrelated := spawnAdminCreate(t, s, `{}`)
	token := spawnMint(t, s, parent, spawnTestOptions)
	child, _ := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 201, spawnTokenHeader, token))
	for _, id := range []string{child, unrelated} {
		i := node.instances[id]
		i.State, i.ErrorCode, i.AccessToken = "failed", "oom_killed", ""
		node.instances[id] = i
	}
	spawnRequest(t, s, "DELETE", "/v2/sandboxes/"+unrelated, "", 404, spawnTokenHeader, token)
	spawnRequest(t, s, "DELETE", "/v2/sandboxes/"+child, "", 204, spawnTokenHeader, token)
	spawnRequest(t, s, "GET", "/v2/sandboxes/"+child, "", 404, "X-API-KEY", spawnTestAPIKey)
	spawnRequest(t, s, "GET", "/v2/sandboxes/"+unrelated, "", 200, "X-API-KEY", spawnTestAPIKey)
}

func TestAnonymousCreateOrphanReclaimRespectsCustody(t *testing.T) {
	for _, mode := range []struct {
		name  string
		spawn bool
	}{
		{name: "sync"},
		{name: "bounded-spawn", spawn: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, tc := range []struct {
				name           string
				cancelMid      bool
				custodyUnknown bool
				wantRemove     bool
			}{
				{name: "indeterminate-live", custodyUnknown: true},
				{name: "indeterminate-cancelled", custodyUnknown: true, cancelMid: true},
				{name: "ordinary-pending-live"},
				{name: "ordinary-pending-cancelled", cancelMid: true, wantRemove: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s, node := newSpawnFixture(t)
					header, credential := "X-API-KEY", spawnTestAPIKey
					var deadline time.Time
					if mode.spawn {
						parent := spawnAdminCreate(t, s, `{}`)
						header, credential = spawnTokenHeader, spawnMint(t, s, parent, spawnTestOptions)
						deadline = node.instances[parent].ExpiresAt
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					node.beforeCreate = func() error {
						if tc.cancelMid {
							cancel()
						}
						return fmt.Errorf("node create: %w", &nodeagent.Error{
							Code: "operation_pending", Pending: true, Started: true, CustodyUnknown: tc.custodyUnknown,
						})
					}
					before := len(node.createRequests)
					r := httptest.NewRequestWithContext(ctx, "POST", "/v2/sandboxes", strings.NewReader(`{}`))
					r.Header.Set(header, credential)
					w := httptest.NewRecorder()
					s.ServeHTTP(&createDeadlineWriter{ResponseRecorder: w}, r)
					if w.Code != 502 {
						t.Errorf("create returned %d, want 502: %s", w.Code, w.Body)
					}
					if got := len(node.createRequests) - before; got != 1 {
						t.Fatalf("dispatched %d creates, want 1", got)
					}
					q := node.createRequests[before]
					if q.ID == "" || q.Async || !q.ExpiresNoLaterThan.Equal(deadline) {
						t.Fatalf("dispatched create id=%q async=%v deadline=%v, want a synchronous create with deadline %v", q.ID, q.Async, q.ExpiresNoLaterThan, deadline)
					}
					if tc.wantRemove {
						if len(node.removedIDs) != 1 || node.removedIDs[0] != q.ID {
							t.Errorf("Remove called for %v, want [%s]", node.removedIDs, q.ID)
						}
					} else if len(node.removedIDs) != 0 {
						t.Errorf("unexpected Remove calls for %v", node.removedIDs)
					}
				})
			}
		})
	}
}

type spawnAliasMetadata struct{ templatebuild.MetadataReader }

func (spawnAliasMetadata) LookupTemplate(_ context.Context, name string) (templatebuild.BuildRecord, error) {
	if name != "alias" {
		return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
	}
	return templatebuild.BuildRecord{Status: templatebuild.StatusReady, Spec: templatebuild.BuildSpec{Alias: name, TemplateID: "test"}}, nil
}

func TestSpawnCapabilityImageCreateRequiresReadyBuild(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	f.app.spawnKeys = &spawnCapabilityKeys{current: sha256.Sum256([]byte("fixture seed"))}
	image := "alpine@sha256:" + strings.Repeat("a", 64)
	body := fmt.Sprintf(`{"image":%q,"autoImport":true,"spawnCapability":%s}`, image, spawnTestOptions)
	f.request(f.public, "POST", "/v2/sandboxes", body, nil, 400)
	pull := f.request(f.public, "POST", "/v3/templates/pull", fmt.Sprintf(`{"image":%q}`, image), nil, 202)
	awaitOnlineTemplate(t, f, pull, "ready")
	created := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
	claims, err := f.app.spawnKeys.verify(created["spawnCapability"].(string), time.Now())
	if err != nil || claims.ParentID != created["sandboxID"] || created["templateID"] != pull["templateID"] {
		t.Fatalf("capability not bound to the cached image parent: %v", err)
	}
}

func TestSpawnCapabilityStrictCreationAndAttenuation(t *testing.T) {
	s, node := newSpawnFixture(t)
	s.cfg.Egress = egress.Ceiling{Mode: egress.Allow, Version: egress.SchemaVersion}
	root, token := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", `{"spawnCapability":{"depth":2,"maxChildren":2,"allowedTemplates":["test"]}}`, 201, "X-API-KEY", spawnTestAPIKey))
	if root == "" || token == "" {
		t.Fatal("admin opt-in failed")
	}
	s.cfg.DefaultStorageBindingID = "dataset"
	s.templateMetadata = spawnAliasMetadata{}
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"templateID":"other"}`, 403},
		{`{"templateID":"alias"}`, 403},
		{`{"image":"python:3.12","autoImport":true}`, 403},
		{`{"allow_internet_access":true}`, 403},
		{`{"egress":{"mode":"allowlist","rules":[{"cidr":"8.8.8.8/32","protocol":"tcp","ports":[[443,443]]}]}}`, 403},
		{`{"network":{"allowOut":["api.example.com"]}}`, 403},
		{`{"network":{"rules":{}}}`, 403},
		{`{"network":{"rules":{"api.example.com":[{"transform":{"headers":{"Authorization":"${e2b.secrets.fixture}"}}}]}}}`, 403},
		{`{"autoPause":true}`, 403},
		{`{"storageBindingID":"dataset"}`, 403},
		{`{"storageMode":"binding"}`, 403},
		{`{"volumeMounts":[{"name":"dataset","path":"/dataset"}]}`, 403},
		{`{"volumes":[{"volumeID":"work","mountPath":"/mnt/work"}]}`, 403},
		{`{"sharedDirs":[{"name":"data","guestPath":"/mnt/share","readOnly":true}]}`, 403},
		{`{"deterministic":{"seed":1,"fixedClockUnix":1700000000}}`, 403},
		{`{"metadata":{"cellglen.spawn.parentID":"forged"}}`, 400},
		{`{"spawnCapability":` + spawnTestOptions + `}`, 403},
		{`{"subSpawn":{"depth":2,"depth":1,"maxChildren":1}}`, 400},
	} {
		spawnRequest(t, s, "POST", "/v2/sandboxes", tc.body, tc.want, spawnTokenHeader, token)
	}
	spawnRequest(t, s, "POST", "/v2/sandboxes", `{"metadata":{"cellglen.spawn.rootID":"forged"}}`, 400, "X-API-KEY", spawnTestAPIKey)
	spawnRequest(t, s, "POST", "/v2/sandboxes?async=true", `{}`, 403, spawnTokenHeader, token)
	spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 403, spawnTokenHeader, token, "Prefer", "respond-async")
	if len(node.createRequests) != 1 {
		t.Fatal("forbidden options reached execution")
	}
	snapshot, err := core.ExecutionIDForOperation(s.router.nodes()[0].info.RouteTag, true, "snapshot-test")
	if err != nil {
		t.Fatal(err)
	}
	alias := spawnMint(t, s, root, fmt.Sprintf(`{"depth":2,"maxChildren":2,"allowedTemplates":["alias",%q]}`, snapshot))
	spawnRequest(t, s, "POST", "/v2/sandboxes", `{"templateID":"alias"}`, 403, spawnTokenHeader, alias)
	spawnRequest(t, s, "POST", "/v2/sandboxes", fmt.Sprintf(`{"templateID":%q}`, snapshot), 403, spawnTokenHeader, alias)

	child, sub := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes",
		`{"timeout":60,"envVars":{"APP_MODE":"test"},"subSpawn":{"depth":4,"maxChildren":64,"allowedTemplates":["test","other"],"networkCeiling":{"version":1,"mode":"allow"}}}`, 201, spawnTokenHeader, token))
	claims, err := s.spawnKeys.verify(sub, time.Now())
	if err != nil || claims.RootID != root || claims.ParentID != child || claims.RemainingDepth != 1 || claims.MaxChildren != 2 ||
		!claims.ParentExpiresAt.Equal(node.instances[child].ExpiresAt) || len(claims.AllowedTemplates) != 1 || claims.AllowedTemplates[0] != "test" || claims.NetworkCeiling.Mode != egress.Deny {
		t.Fatalf("bad attenuation: %+v, %v", claims, err)
	}
	command := node.createRequests[len(node.createRequests)-1]
	if command.StorageMode != "none" || command.StorageBindingID != "" || command.TimeoutSeconds >= 60 || !command.ExpiresNoLaterThan.Equal(node.instances[root].ExpiresAt) ||
		node.instances[child].ExpiresAt.After(node.instances[root].ExpiresAt) || command.Metadata[spawnParentMetadata] != root || command.Metadata[spawnRootMetadata] != root ||
		len(command.EnvVars) != 1 || command.EnvVars["APP_MODE"] != "test" {
		t.Fatal("child command widened parent bounds or injected credentials")
	}

	spawnRequest(t, s, "POST", "/v2/sandboxes", `{"subSpawn":`+spawnTestOptions+`}`, 403, spawnTokenHeader, sub)
	spawnRequest(t, s, "POST", "/v2/sandboxes", `{"templateID":"other"}`, 403, spawnTokenHeader, sub)
	spawnRequest(t, s, "POST", "/v2/sandboxes", `{"allowInternetAccess":true}`, 403, spawnTokenHeader, sub)
	grandchild, nested := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 201, spawnTokenHeader, sub))
	if nested != "" || node.instances[grandchild].Metadata[spawnRootMetadata] != root || node.instances[grandchild].Metadata[spawnParentMetadata] != child {
		t.Fatal("grandchild got implicit delegation or incorrect lineage")
	}
	spawnRequest(t, s, "GET", "/v2/sandboxes/"+grandchild, "", 404, spawnTokenHeader, token)
	spawnRequest(t, s, "GET", "/v2/sandboxes/"+grandchild, "", 200, spawnTokenHeader, sub)
}

func TestSpawnCapabilityPermittedRequestChecksCurrentClusterCeiling(t *testing.T) {
	s, node := newSpawnFixture(t)
	const rules = `[{"cidr":"8.8.8.8/32","protocol":"tcp","ports":[[443,443]]}]`
	const allowedNetwork = `{"version":1,"mode":"allowlist","rules":` + rules + `}`
	s.cfg.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allow}
	root := spawnAdminCreate(t, s, `{}`)
	token := spawnMint(t, s, root, `{"depth":1,"maxChildren":1,"allowedTemplates":["alias","test"],"networkCeiling":`+allowedNetwork+`}`)
	s.templateMetadata = spawnAliasMetadata{}
	body := `{"templateID":"alias","egress":{"mode":"allowlist","rules":` + rules + `}}`
	s.cfg.Egress = egress.Ceiling{}
	spawnRequest(t, s, "POST", "/v2/sandboxes", body, 403, spawnTokenHeader, token)
	s.cfg.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allow}
	child, _ := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", body, 201, spawnTokenHeader, token))
	if i := node.instances[child]; i.TemplateID != "test" || len(i.Egress.Effective) == 0 {
		t.Fatal("permitted template alias and egress did not reach the node")
	}
}

func TestSpawnCapabilityDelegationChecksCurrentClusterCeiling(t *testing.T) {
	s, _ := newSpawnFixture(t)
	const shared = `{"cidr":"198.51.100.1/32","protocol":"tcp","ports":[[443,443]]}`
	const parentOnly = `{"cidr":"198.51.100.2/32","protocol":"tcp","ports":[[443,443]]}`
	const controllerOnly = `{"cidr":"198.51.100.3/32","protocol":"tcp","ports":[[443,443]]}`
	const parentCeiling = `{"version":1,"mode":"allowlist","rules":[` + shared + `,` + parentOnly + `]}`
	const currentCeiling = `{"version":1,"mode":"allowlist","rules":[` + shared + `,` + controllerOnly + `]}`
	s.cfg.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allow}
	root := spawnAdminCreate(t, s, `{}`)
	token := spawnMint(t, s, root, `{"depth":2,"maxChildren":2,"allowedTemplates":["test"],"networkCeiling":`+parentCeiling+`}`)
	ceiling, err := egress.DecodeCeiling([]byte(currentCeiling))
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Egress = ceiling

	const body = `{"subSpawn":{"depth":1,"maxChildren":1,"allowedTemplates":["test"],"networkCeiling":{"version":1,"mode":"allow"}}}`
	_, delegated := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", body, 201, spawnTokenHeader, token))
	claims, err := s.spawnKeys.verify(delegated, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rules := claims.NetworkCeiling.Rules
	if claims.NetworkCeiling.Mode != egress.Allowlist || len(rules) != 1 || rules[0].CIDR.String() != "198.51.100.1/32" ||
		rules[0].Protocol != egress.TCP || len(rules[0].Ports) != 1 || rules[0].Ports[0] != (egress.PortRange{443, 443}) {
		t.Fatalf("delegated network ceiling does not match the shared grant: %+v", claims.NetworkCeiling)
	}

	s.cfg.Egress = egress.Ceiling{}
	_, delegated = spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", body, 201, spawnTokenHeader, token))
	claims, err = s.spawnKeys.verify(delegated, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if claims.NetworkCeiling.Mode != egress.Deny || len(claims.NetworkCeiling.Rules) != 0 {
		t.Fatalf("zero controller ceiling delegated network grants: %+v", claims.NetworkCeiling)
	}
}

type spawnQuotaAfterReserve struct {
	SpawnQuotaStore
	after func()
}

func (q spawnQuotaAfterReserve) TryReserveChild(ctx context.Context, claims SpawnCapabilityClaims) (func(), func(), error) {
	release, commit, err := q.SpawnQuotaStore.TryReserveChild(ctx, claims)
	if err == nil && q.after != nil {
		q.after()
	}
	return release, commit, err
}

func TestSpawnCapabilityQuotaExpiryAndIdempotency(t *testing.T) {
	t.Run("refusals and churn", func(t *testing.T) {
		s, node := newSpawnFixture(t)
		root := spawnAdminCreate(t, s, `{}`)
		token := spawnMint(t, s, root, `{"depth":1,"maxChildren":1,"allowedTemplates":["test"]}`)
		node.beforeCreate = func() error { return &nodeagent.Error{Code: "egress_not_permitted", Cleaned: true} }
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 403, spawnTokenHeader, token)
		node.beforeCreate = nil
		child, _ := spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 201, spawnTokenHeader, token))
		spawnRequest(t, s, "DELETE", "/v2/sandboxes/"+child, "", 204, spawnTokenHeader, token)
		freshToken := spawnMint(t, s, root, `{"depth":1,"maxChildren":1,"allowedTemplates":["test"]}`)
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 429, spawnTokenHeader, freshToken)
	})
	t.Run("expiry after reservation", func(t *testing.T) {
		s, node := newSpawnFixture(t)
		root := spawnAdminCreate(t, s, `{}`)
		token := spawnMint(t, s, root, `{"depth":1,"maxChildren":1,"allowedTemplates":["test"]}`)
		parent := node.instances[root]
		cut := parent
		cut.ExpiresAt = time.Now().Add(-time.Second)
		store := s.spawnQuota
		s.spawnQuota = spawnQuotaAfterReserve{store, func() { node.instances[root] = cut }}
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 401, spawnTokenHeader, token)
		if len(node.createRequests) != 1 {
			t.Fatal("expired parent dispatched a child")
		}
		s.spawnQuota, node.instances[root] = store, parent
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 201, spawnTokenHeader, token)
	})
	t.Run("ambiguous dispatch does not redispatch", func(t *testing.T) {
		s, node := newSpawnFixture(t)
		root := spawnAdminCreate(t, s, `{}`)
		token := spawnMint(t, s, root, `{"depth":1,"maxChildren":1,"allowedTemplates":["test"]}`)
		node.beforeCreate = func() error { return errors.New("reply lost") }
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 502, spawnTokenHeader, token, "Idempotency-Key", "ambiguous")
		node.beforeCreate = nil
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 409, spawnTokenHeader, token, "Idempotency-Key", "ambiguous")
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 429, spawnTokenHeader, token, "Idempotency-Key", "different")
		if len(node.createRequests) != 2 {
			t.Fatal("ambiguous request caused a second node dispatch")
		}
	})
	t.Run("separate principals", func(t *testing.T) {
		s, node := newSpawnFixture(t)
		admin := spawnAdminCreate(t, s, `{}`, "Idempotency-Key", "same")
		one := spawnMint(t, s, admin, spawnTestOptions)
		two := spawnMint(t, s, admin, spawnTestOptions)
		request := func(token string) (string, string) {
			return spawnResponse(t, spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 201, spawnTokenHeader, token, "Idempotency-Key", "same"))
		}
		first, _ := request(one)
		replay, _ := request(one)
		second, _ := request(two)
		if first == admin || second == admin || first == second || first != replay || len(node.createRequests) != 3 {
			t.Fatal("idempotency did not isolate admin and capability principals")
		}
		i := node.instances[admin]
		i.State = "paused"
		node.instances[admin] = i
		spawnRequest(t, s, "POST", "/v2/sandboxes", `{}`, 401, spawnTokenHeader, one, "Idempotency-Key", "same")
	})
	t.Run("disabled", func(t *testing.T) {
		s, _ := newSpawnFixture(t)
		root := spawnAdminCreate(t, s, `{}`)
		token := spawnMint(t, s, root, spawnTestOptions)
		s.spawnKeys = nil
		spawnRequest(t, s, "POST", "/v2/sandboxes/"+root+"/spawn-capability", spawnTestOptions, 501, "X-API-KEY", spawnTestAPIKey)
		spawnRequest(t, s, "GET", "/v2/sandboxes", "", 401, spawnTokenHeader, token)
		spawnAdminCreate(t, s, `{}`)
	})
}

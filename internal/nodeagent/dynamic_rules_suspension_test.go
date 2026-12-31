package nodeagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/keyring"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Use the real egress planner without requiring a host network namespace.
type rulesPolicy struct{ names []string }

func (p rulesPolicy) PlanEgress(_ context.Context, _ string, req egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	ceiling := domainTestCeiling()
	ceiling.CredentialRoutes = p.names
	return egress.Resolve(ceiling, req)
}

func (p rulesPolicy) CheckEgressRestore(_ context.Context, _ string, c egress.Captured, _ string, _ core.Storage) error {
	ceiling := domainTestCeiling()
	ceiling.CredentialRoutes = p.names
	return egress.CheckRestore(ceiling, c)
}

const rulesSecret = "fixture-only-dynamic-secret-for-freeze"

func rulesRequest(h *harness) CreateRequest {
	q := h.request()
	q.AutoPause = true
	q.Egress = egress.Request{NetworkPresent: true, AllowDomains: []string{"api.example.com"}}
	q.DynamicCredentials = []egressbroker.DynamicRoute{{Host: "api.example.com", Headers: map[string][]byte{"X-Api-Key": []byte(rulesSecret)}}}
	return q
}

func checkRulesSession(t *testing.T, a *Agent, id, want string) {
	t.Helper()
	ca, _, dyn := a.sandboxBrokerSessionFor(id)
	defer egressbroker.ClearDynamicRoutes(dyn)
	if want == "" {
		if ca != nil || len(dyn) != 0 {
			t.Fatal("inactive sandbox retained its broker session")
		}
		return
	}
	if ca == nil || ca.CertPEMString() == "" || len(dyn) != 1 || dyn[0].Host != "api.example.com" || string(dyn[0].Headers["X-Api-Key"]) != want {
		t.Fatal("missing broker CA or incorrect active dynamic route")
	}
}

const (
	rulesEnvName     = "RULES_TOKEN"
	rulesPlaceholder = "fixture_sleep_token"
)

func suspensionRules(secret string, version byte) []egressbroker.DynamicRoute {
	if version == 1 {
		return []egressbroker.DynamicRoute{{Host: "api.example.com", Headers: map[string][]byte{"X-Api-Key": []byte(secret)}}}
	}
	return []egressbroker.DynamicRoute{{Host: "api.example.com", Substitutions: []egressbroker.PlaceholderSubstitution{
		{Placeholder: rulesPlaceholder, Secret: []byte(secret), EnvVar: rulesEnvName},
	}}}
}

func checkSuspensionRules(t *testing.T, dyn []egressbroker.DynamicRoute, secret string, version byte) {
	t.Helper()
	if len(dyn) != 1 || dyn[0].Host != "api.example.com" {
		t.Fatal("missing active dynamic route")
	}
	if version == 1 {
		if string(dyn[0].Headers["X-Api-Key"]) != secret || len(dyn[0].Substitutions) != 0 {
			t.Fatal("wrong revision of fixed headers")
		}
		return
	}
	subs := dyn[0].Substitutions
	if len(subs) != 1 || subs[0].Placeholder != rulesPlaceholder || subs[0].EnvVar != rulesEnvName || string(subs[0].Secret) != secret {
		t.Fatal("wrong revision of placeholder substitutions")
	}
}

func checkSuspensionRulesSession(t *testing.T, a *Agent, id, secret string, version byte) {
	t.Helper()
	_, _, dyn := a.sandboxBrokerSessionFor(id)
	defer egressbroker.ClearDynamicRoutes(dyn)
	checkSuspensionRules(t, dyn, secret, version)
	projection, err := a.BrokerRestoreFor(id, nil)
	mustOK(t, err)
	if version == 1 && len(projection.EnvVars) != 0 || version == 2 && (len(projection.EnvVars) != 1 || projection.EnvVars[rulesEnvName] != rulesPlaceholder) {
		t.Fatal("wake did not project the correct guest environment")
	}
}

func TestDynamicRulesAutoPauseDemotionAndWake(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		version      byte
	}{
		{"v1/create", "create", 1},
		{"v1/update", "update", 1},
		{"v2/create", "create", 2},
		{"v2/update", "update", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, version := tc.source, tc.version
			ctx := t.Context()
			h, base := autoPauseHarness(t, 12000, 12003)
			key := append(bytes.Repeat([]byte{0xab}, 30), '\r', '\n')
			h.cfg.DynamicRulesKeyFile = filepath.Join(t.TempDir(), "rules.key")
			mustOK(t, os.WriteFile(h.cfg.DynamicRulesKeyFile, key, 0600))
			h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour, Tier1MaxIdleDuration: time.Second}
			e := &struct {
				*suspensionStateEngine
				rulesPolicy
				networkUpdateEngine
			}{base, rulesPolicy{}, &updateNetworkTestEngine{domainLifecycleEngine: &domainLifecycleEngine{}, genByID: make(map[string]uint32)}}
			start := func() {
				startRemoteSuspensionHarness(t, h, e, false)
				h.agent.egressDNS.listen = loopbackDNSListen
				h.agent.egressBroker.listen = loopbackBrokerListen
			}
			start()
			q := rulesRequest(h)
			q.DynamicCredentials = suspensionRules(rulesSecret, version)
			i, err := h.client.Create(ctx, q)
			mustOK(t, err)
			if len(i.Egress.CredentialRoutes) != 0 || len(i.Egress.BrokerHosts) != 1 {
				t.Fatal("expected a dynamic-only broker sandbox")
			}
			want := rulesSecret
			if source == "update" {
				want = "rotated-fixture-value-only"
				_, err = h.client.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "rotate", Egress: q.Egress,
					DynamicCredentials: suspensionRules(want, version)})
				mustOK(t, err)
			}
			checkSuspensionRulesSession(t, h.agent, i.ID, want, version)
			checkSealed := func(stage string) []byte {
				t.Helper()
				r, err := h.agent.suspension(i.ID)
				mustOK(t, err)
				w, err := h.agent.readSuspensionStage(r.Key, stage)
				mustOK(t, err)
				if r.Stage != stage || !bytes.Equal(w.SealedDynamicRoutes, r.SealedDynamicRoutes) {
					t.Fatalf("%s witness differs from suspension authority", stage)
				}
				if len(r.SealedDynamicRoutes) == 0 || r.SealedDynamicRoutes[0] != version {
					t.Fatalf("expected version %d rules envelope", version)
				}
				dyn, err := egressbroker.OpenDynamicRoutes(key, h.cfg.ClusterID, i.ID, r.SealedDynamicRoutes)
				mustOK(t, err)
				defer egressbroker.ClearDynamicRoutes(dyn)
				checkSuspensionRules(t, dyn, want, version)
				for _, secret := range []string{rulesSecret, want} {
					assertNoSecretInJournalDB(t, h.agent, secret, base64.StdEncoding.EncodeToString([]byte(secret)))
				}
				return r.SealedDynamicRoutes
			}
			setWallTime(h.agent, i.ExpiresAt)
			h.agent.expiryWheel.Advance(i.ExpiresAt)
			waitAutoPausePhase(t, h.agent, i.ID, "paused")
			paused := checkSealed("paused")
			if source == "update" {
				h.stop()
				start()
				setWallTime(h.agent, i.ExpiresAt)
				checkRulesSession(t, h.agent, i.ID, "")
			}
			mustOK(t, h.agent.TieredDemoter().Sweep(ctx))
			if sealed := checkSealed("hibernated"); source == "update" && !bytes.Equal(sealed, paused) {
				t.Fatal("demotion without RAM credentials changed the frozen envelope")
			}
			checkRulesSession(t, h.agent, i.ID, "")
			broker := h.agent.egressBroker.broker
			h.stop()
			if broker.HasEnvelopeKey() {
				t.Fatal("shutdown left the keyring usable")
			}
			// The frozen envelope stays usable when the node returns with a
			// new active key and the old material retained under a different ID.
			rotated := []byte(`{"activeKeyId":"new","keys":{"retained":"` + hex.EncodeToString(key) + `","new":"` + strings.Repeat("ab", 32) + `"}}`)
			mustOK(t, os.WriteFile(h.cfg.DynamicRulesKeyFile, rotated, 0600))
			start()
			if source == "create" {
				woke, problem := h.agent.MaybeWakeForTraffic(ctx, guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}, i.Owner)
				if !woke || problem != nil {
					t.Fatalf("traffic wake failed: %v", problem)
				}
			} else {
				_, err = h.client.Resume(ctx, i.ID, "wake")
				mustOK(t, err)
			}
			checkSuspensionRulesSession(t, h.agent, i.ID, want, version)
			if source == "update" {
				_, err = h.client.UpdateNetwork(ctx, UpdateNetworkRequest{ID: i.ID, OperationID: "clear", Egress: q.Egress})
				mustOK(t, err)
				_, err = h.client.Suspend(ctx, i.ID, "resident", "refreeze")
				mustOK(t, err)
				r, err := h.agent.suspension(i.ID)
				mustOK(t, err)
				if len(r.SealedDynamicRoutes) != 0 {
					t.Fatal("a new freeze resurrected credentials cleared by UpdateNetwork")
				}
			}
			mustOK(t, h.client.Remove(ctx, i.ID))
			checkRulesSession(t, h.agent, i.ID, "")
		})
	}
}

func TestDynamicRulesKeyHotReload(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 12000, 12003)
	e := &struct {
		*suspensionStateEngine
		rulesPolicy
	}{base, rulesPolicy{}}
	path := filepath.Join(t.TempDir(), "rules.key")
	staged := path + ".next"
	h.cfg.DynamicRulesKeyFile = path
	legacy := bytes.Repeat([]byte{0x29}, keyring.KeySize)
	mustOK(t, os.WriteFile(path, legacy, 0600))
	startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	h.cfg.DynamicRulesKeyFile = path + ".other"

	keys := map[string]string{
		"retained": hex.EncodeToString(legacy),
		"current":  strings.Repeat("76", keyring.KeySize),
		"next":     strings.Repeat("ab", keyring.KeySize),
	}
	keyFile := func(active string, ids ...string) []byte {
		selected := make(map[string]string, len(ids))
		for _, id := range ids {
			selected[id] = keys[id]
		}
		return fixtureJSON(t, map[string]any{"activeKeyId": active, "keys": selected})
	}
	replaceFile := func(data []byte) {
		t.Helper()
		mustOK(t, os.WriteFile(staged, data, 0600))
		mustOK(t, os.Rename(staged, path))
	}

	i, err := a.Create(ctx, rulesRequest(h))
	mustOK(t, err)
	checkActiveKey := func(active string, envelope []byte) {
		t.Helper()
		only, err := keyring.Parse(keyFile(active, active), bytes.TrimSpace, 2*keyring.KeySize)
		mustOK(t, err)
		defer only.Clear()
		routes, err := egressbroker.OpenDynamicRoutesWithKeyring(only, h.cfg.ClusterID, i.ID, envelope)
		mustOK(t, err)
		defer egressbroker.ClearDynamicRoutes(routes)
		if len(routes) != 1 || string(routes[0].Headers["X-Api-Key"]) != rulesSecret {
			t.Fatal("new active key did not seal the sandbox's rules")
		}
	}

	_, err = a.Suspend(ctx, i.ID, "resident", "legacy-freeze")
	mustOK(t, err)
	frozen, err := a.suspension(i.ID)
	mustOK(t, err)
	routes, err := egressbroker.OpenDynamicRoutes(legacy, h.cfg.ClusterID, i.ID, frozen.SealedDynamicRoutes)
	mustOK(t, err)
	egressbroker.ClearDynamicRoutes(routes)

	current := keyFile("current", "retained", "current")
	replaceFile(current)
	mustOK(t, a.ReloadDynamicRulesKey())
	_, err = a.Resume(ctx, i.ID, "wake-legacy")
	mustOK(t, err)
	checkRulesSession(t, a, i.ID, rulesSecret)
	_, err = a.Suspend(ctx, i.ID, "resident", "current-freeze")
	mustOK(t, err)
	frozen, err = a.suspension(i.ID)
	mustOK(t, err)
	checkActiveKey("current", frozen.SealedDynamicRoutes)

	const secretMarker = "private-fixture-marker"
	replaceFile([]byte(`{"activeKeyId":"` + secretMarker + `"}`))
	if err := a.ReloadDynamicRulesKey(); err == nil || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), secretMarker) {
		t.Fatal("corrupt key file did not return a redacted error")
	}
	_, err = a.Resume(ctx, i.ID, "wake-current")
	mustOK(t, err)
	checkRulesSession(t, a, i.ID, rulesSecret)
	stillCurrent := suspensionRecord{Origin: "ready"}
	mustOK(t, a.sealSuspensionRoutes(i.ID, &stillCurrent))
	checkActiveKey("current", stillCurrent.SealedDynamicRoutes)

	// Publish the next file before releasing the readers. Renaming over an
	// already opened file can unlink it before fstat, which the private-file
	// reader must reject. Race the in-memory rotation with seal/restore instead.
	replaceFile(keyFile("next", "retained", "current", "next"))
	var workers sync.WaitGroup
	start := make(chan struct{})
	for range 4 {
		workers.Go(func() {
			<-start
			for range 16 {
				if err := a.ReloadDynamicRulesKey(); err != nil {
					t.Error(err)
					return
				}
			}
		})
		workers.Go(func() {
			<-start
			for range 16 {
				r := suspensionRecord{Origin: "ready"}
				if err := a.sealSuspensionRoutes(i.ID, &r); err != nil || len(r.SealedDynamicRoutes) == 0 {
					t.Error("concurrent reload lost the active seal key")
					return
				}
				if err := a.restoreSealedDynamicRoutes(i.ID, i.Egress, r.SealedDynamicRoutes); err != nil {
					t.Error("concurrent reload lost a retained open key")
					return
				}
			}
		})
	}
	close(start)
	workers.Wait()
	latest := suspensionRecord{Origin: "ready"}
	mustOK(t, a.sealSuspensionRoutes(i.ID, &latest))
	checkActiveKey("next", latest.SealedDynamicRoutes)
	mustOK(t, a.Remove(ctx, i.ID))

	closing := make(chan struct{})
	for range 4 {
		workers.Go(func() {
			<-closing
			if err := a.ReloadDynamicRulesKey(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		})
	}
	close(closing)
	closeErr := a.Close()
	workers.Wait()
	mustOK(t, closeErr)
	if err := a.ReloadDynamicRulesKey(); !errors.Is(err, net.ErrClosed) || a.egressBroker.broker.HasEnvelopeKey() {
		t.Fatal("reload republished keys after shutdown")
	}
}

func TestDynamicRulesWakeFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, level, phase, fault string
		version                   byte
	}{
		{"v1/resident/missing", "resident", "paused", "missing", 1},
		{"v1/hibernate/missing", "hibernate", "hibernated", "missing", 1},
		{"v1/hibernate/wrong", "hibernate", "hibernated", "wrong", 1},
		{"v1/hibernate/tampered", "hibernate", "hibernated", "tampered", 1},
		{"v2/resident/missing", "resident", "paused", "missing", 2},
		{"v2/hibernate/missing", "hibernate", "hibernated", "missing", 2},
		{"v2/hibernate/wrong", "hibernate", "hibernated", "wrong", 2},
		{"v2/hibernate/tampered", "hibernate", "hibernated", "tampered", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h, base := autoPauseHarness(t, 12000, 12003)
			e := &struct {
				*suspensionStateEngine
				rulesPolicy
			}{base, rulesPolicy{}}
			key := bytes.Repeat([]byte{0x42}, 32)
			h.cfg.DynamicRulesKey = key
			startRemoteSuspensionHarness(t, h, e, true)
			if h.agent.cfg.DynamicRulesKey != nil {
				t.Fatal("agent configuration retained unsealed key material")
			}
			mustOK(t, h.agent.ReloadDynamicRulesKey())
			q := rulesRequest(h)
			q.DynamicCredentials = suspensionRules(rulesSecret, tc.version)
			i, err := h.agent.Create(ctx, q)
			mustOK(t, err)
			_, err = h.agent.Suspend(ctx, i.ID, tc.level, "sleep")
			mustOK(t, err)
			r, err := h.agent.suspension(i.ID)
			mustOK(t, err)
			if len(r.SealedDynamicRoutes) == 0 {
				t.Fatal("freeze did not retain the original credentials")
			}
			original := bytes.Clone(r.SealedDynamicRoutes)
			writeRecord := func(r suspensionRecord) {
				t.Helper()
				_, err := h.agent.journal.db.Exec("UPDATE authority SET value=? WHERE key=?", fixtureJSON(t, r), "suspension:"+i.ID)
				mustOK(t, err)
			}
			switch tc.fault {
			case "missing":
				h.cfg.DynamicRulesKey = nil
			case "wrong":
				h.cfg.DynamicRulesKey = bytes.Repeat([]byte{0x24}, 32)
			case "tampered":
				r.SealedDynamicRoutes[len(original)-1] ^= 1
				writeRecord(r)
			}
			h.stop()
			if !bytes.Equal(key, bytes.Repeat([]byte{0x42}, 32)) {
				t.Fatal("agent wiped the caller-owned key")
			}
			startRemoteSuspensionHarness(t, h, e, true)
			_, err = h.agent.Resume(ctx, i.ID, "refuse")
			var refusal *Error
			if !errors.As(err, &refusal) || refusal.Pending || !refusal.Cleaned || refusal.Code != "execution_failed" || e.restores != 0 || e.resumes != 0 {
				t.Fatalf("expected a clean refusal before native wake: %v", err)
			}
			checkRulesSession(t, h.agent, i.ID, "")
			cur, err := h.agent.Instance(ctx, i.ID)
			mustOK(t, err)
			if cur.State != tc.phase {
				t.Fatalf("lost original suspension: %s", cur.State)
			}
			if tc.fault == "tampered" {
				r, err = h.agent.suspension(i.ID)
				mustOK(t, err)
				r.SealedDynamicRoutes = original
				writeRecord(r)
			}
			h.stop()
			h.cfg.DynamicRulesKey = key
			startRemoteSuspensionHarness(t, h, e, true)
			_, err = h.agent.Resume(ctx, i.ID, "retry")
			mustOK(t, err)
			checkSuspensionRulesSession(t, h.agent, i.ID, rulesSecret, tc.version)
			mustOK(t, h.agent.Remove(ctx, i.ID))
		})
	}
}

func TestDynamicSubstitutionsHibernateWithoutEnvelopeKey(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12003)
	e := &struct {
		*suspensionStateEngine
		rulesPolicy
	}{base, rulesPolicy{}}
	startRemoteSuspensionHarness(t, h, e, true)
	ctx := t.Context()
	q := rulesRequest(h)
	q.DynamicCredentials = suspensionRules(rulesSecret, 2)
	i, err := h.agent.Create(ctx, q)
	mustOK(t, err)
	checkSuspensionRulesSession(t, h.agent, i.ID, rulesSecret, 2)

	_, err = h.agent.Suspend(ctx, i.ID, "hibernate", "sleep")
	mustOK(t, err)
	r, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	if len(r.SealedDynamicRoutes) != 0 {
		t.Fatal("hibernate sealed substitutions without a configured key")
	}
	_, err = h.agent.Resume(ctx, i.ID, "wake")
	mustOK(t, err)
	init, err := h.agent.BrokerRestoreFor(i.ID, nil)
	mustOK(t, err)
	if init.CAPEM == "" || len(init.EnvVars) != 0 || len(h.agent.activeDynamicBrokerHosts(i.ID)) != 0 {
		t.Fatal("wake resurrected unsealed credentials")
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
}

func TestDynamicRulesRemoteResume(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 12000, 12003)
	store := remoteSuspensionS3(t)
	h.cfg.CheckpointStore, h.cfg.EnableRangeUFFDRestore = &store.config, true
	model := newCheckpointModel(h.engine)
	model.poolUUID = h.resources.Identity()
	remote := &remoteSuspensionEngine{suspensionStateEngine: base, checkpointBackend: model, model: model, portable: map[string]string{}, restoreIntents: map[string]worker.SuspensionIntent{}}
	e := &struct {
		*rangeSuspensionEngine
		rulesPolicy
	}{&rangeSuspensionEngine{remoteSuspensionEngine: remote}, rulesPolicy{}}
	manager, leases := openTestVolumeManager(t, t.TempDir(), nil)
	_, err := manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
	mustOK(t, err)
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	key := bytes.Repeat([]byte{0x55}, 32)
	h.cfg.DynamicRulesKey = key
	startRemoteSuspensionHarness(t, h, e, true)
	q := rulesRequest(h)
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	i, err := h.agent.Create(ctx, q)
	mustOK(t, err)
	_, err = h.agent.Suspend(ctx, i.ID, "hibernate", "local")
	mustOK(t, err)
	local, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	h.stop()
	h.cfg.DynamicRulesKey = nil
	startRemoteSuspensionHarness(t, h, e, true)
	_, err = h.agent.Suspend(ctx, i.ID, "remote", "publish")
	mustOK(t, err)
	r, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	if r.Format != 1 || r.Remote == nil || len(r.SealedDynamicRoutes) == 0 || !bytes.Equal(local.SealedDynamicRoutes, r.SealedDynamicRoutes) {
		t.Fatal("remote demotion lost the local envelope")
	}
	publishRangeCompanion(t, h.agent, r.Remote.Receipt, false)
	_, err = h.agent.Resume(ctx, i.ID, "missing-key")
	var refused *Error
	if !errors.As(err, &refused) || !refused.Cleaned || refused.Pending || e.restoreCalls != 0 {
		t.Fatalf("missing key did not prevent checkpoint restore: %v", err)
	}
	lease, err := leases.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if _, held := h.agent.rangeReaders.Load(i.ID); held || lease.State != volumes.AttachmentStateSuspendedBound {
		t.Fatal("failed wake held the range reader or active volume lease")
	}
	h.stop()
	h.cfg.DynamicRulesKey = key
	startRemoteSuspensionHarness(t, h, e, true)
	_, err = h.agent.Resume(ctx, i.ID, "retry-remote")
	mustOK(t, err)
	checkRulesSession(t, h.agent, i.ID, rulesSecret)
	if e.reader == nil || len(e.drives) != 1 || e.restoreCalls != 1 {
		t.Fatal("retry lost range, volume, or native restore custody")
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
	h.stop()
}

func TestDynamicRulesKeyAndAuthorityValidation(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12003)
	cfg := h.cfg
	cfg.TemplateCacheDir = t.TempDir()
	for _, path := range []string{" ", "bad\x00path", filepath.Join(cfg.TemplateCacheDir, "key")} {
		cfg.DynamicRulesKeyFile = path
		if _, err := NormalizeConfigFields(cfg, true); err == nil {
			t.Fatalf("accepted unsafe key path %q", path)
		}
	}
	cfg = h.cfg
	cfg.DynamicRulesKey = make([]byte, 31)
	if _, err := NormalizeConfigFields(cfg, true); err == nil {
		t.Fatal("accepted a short in-memory key")
	}
	cfg.DynamicRulesKey = bytes.Repeat([]byte{'K'}, 32)
	if raw := fixtureJSON(t, cfg); bytes.Contains(raw, []byte("dynamicRulesKey")) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(cfg.DynamicRulesKey))) {
		t.Fatal("serialized a private key or an unset key file")
	}
	cfg.DynamicRulesKeyFile = filepath.Join(t.TempDir(), "key")
	for _, data := range []string{strings.Repeat("x", 31), strings.Repeat("?", 64), strings.Repeat("a", 65), strings.Repeat("a", 64) + "\r\nextra"} {
		mustOK(t, os.WriteFile(cfg.DynamicRulesKeyFile, []byte(data), 0600))
		if _, err := loadDynamicRulesKey(cfg); err == nil {
			t.Fatal("invalid key file fell back to in-memory key")
		}
	}
	mustOK(t, os.WriteFile(cfg.DynamicRulesKeyFile, cfg.DynamicRulesKey, 0600))
	mustOK(t, os.Chmod(cfg.DynamicRulesKeyFile, 0644))
	if _, err := loadDynamicRulesKey(cfg); err == nil {
		t.Fatal("accepted public key material")
	}
	for _, r := range []suspensionRecord{{Key: "pause:s:one", Digest: "digest", Stage: "paused"}, remoteAuthorityFixture(), backingAuthorityFixture(t)} {
		raw := fixtureJSON(t, r)
		if bytes.Contains(raw, []byte("sealedDynamicRoutes")) {
			t.Fatal("empty envelope changed the legacy journal format")
		}
		var fields map[string]json.RawMessage
		mustOK(t, json.Unmarshal(raw, &fields))
		fields["sealedDynamicRoutes"] = json.RawMessage("null")
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, fields)); err == nil {
			t.Fatal("accepted null envelope")
		}
		r.SealedDynamicRoutes = make([]byte, maxSealedDynamicRoutes)
		_, err := decodeSuspensionAuthority(fixtureJSON(t, r))
		mustOK(t, err)
		r.SealedDynamicRoutes = append(r.SealedDynamicRoutes, 0)
		if _, err := decodeSuspensionAuthority(fixtureJSON(t, r)); err == nil {
			t.Fatal("accepted oversized envelope")
		}
	}
}

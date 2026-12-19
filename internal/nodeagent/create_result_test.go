package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

func createIntentRequest(h *harness) CreateRequest {
	q := h.request()
	q.OperationID = "ci1-" + strings.Repeat("a", 64)
	id, err := core.ExecutionIDForOperation(h.agent.routeTag, false, q.OperationID)
	mustOK(h.t, err)
	q.ID = id
	return q
}

func lookupCreateResult(t *testing.T, s Service, q CreateRequest, expected bool, acceptance, state string) CreateResult {
	t.Helper()
	r := CreateResultRequest{ID: q.ID, OperationID: q.OperationID}
	if expected {
		r.Expected = &q
	}
	out, err := s.CreateResult(context.Background(), r)
	mustOK(t, err)
	if out.Acceptance != acceptance || out.State != state {
		t.Fatalf("wanted %s/%s, got %s/%s (%s)", acceptance, state, out.Acceptance, out.State, out.Code)
	}
	if state != "ready" && out.Instance != nil {
		t.Fatal("non-ready lookup disclosed private instance")
	}
	return out
}

func createResultChanges(t *testing.T, a *Agent) int64 {
	t.Helper()
	var changes int64
	mustOK(t, a.journal.db.QueryRow("SELECT total_changes()").Scan(&changes))
	return changes
}

func requireCreateResultConflict(t *testing.T, s Service, q CreateRequest) {
	t.Helper()
	out, err := s.CreateResult(context.Background(), CreateResultRequest{ID: q.ID, OperationID: q.OperationID, Expected: &q})
	if !errors.Is(err, ErrConflict) || out.Instance != nil {
		t.Fatalf("changed original command did not conflict without disclosure: %v", err)
	}
}

func TestCreateResultAbsenceAndReadyAreReadOnly(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := createIntentRequest(h)
		before := createResultChanges(t, h.agent)
		// A lookup must not even ask the engine for configuration or proof.
		h.agent.engine = nil
		defer func() { h.agent.engine = h.engine }()
		lookupCreateResult(t, s, q, false, "unaccepted", "not_accepted")
		lookupCreateResult(t, s, q, true, "unaccepted", "not_accepted")
		if before != createResultChanges(t, h.agent) || h.engine.starts != 0 {
			t.Fatal("absence lookup admitted work or wrote journal")
		}
		h.agent.engine = h.engine
		i, err := s.Create(context.Background(), q)
		mustOK(t, err)
		h.agent.engine = nil
		before = createResultChanges(t, h.agent)
		for _, expected := range []bool{false, true, true} {
			out := lookupCreateResult(t, s, q, expected, "accepted", "ready")
			if out.Instance == nil || out.Instance.ID != i.ID || out.Instance.Owner != i.Owner || out.Instance.AccessToken != i.AccessToken || !sameTestPorts(*out.Instance, i) || !out.Instance.CreatedAt.Equal(i.CreatedAt) || !out.Instance.ExpiresAt.Equal(i.ExpiresAt) {
				t.Fatal("lookup changed accepted identity, credential, or canonical lifetime")
			}
		}
		changed := q
		changed.EnvVars = map[string]string{"PRIVATE_VALUE": "different"}
		requireCreateResultConflict(t, s, changed)
		changed = q
		changed.Metadata = map[string]string{"source": "different"}
		requireCreateResultConflict(t, s, changed)
		changed = q
		changed.TimeoutSeconds++
		requireCreateResultConflict(t, s, changed)
		if before != createResultChanges(t, h.agent) || h.engine.starts != 1 {
			t.Fatal("result reentry wrote journal or executed native startup")
		}
		var deadline int64
		mustOK(t, h.agent.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", q.ID).Scan(&deadline))
		if deadline != i.ExpiresAt.UnixNano() {
			t.Fatal("result reentry renewed canonical deadline")
		}
	})
}

func TestCreateResultAuthenticatesPinBeforeComparingClientIntent(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, true, nil)
	tpl := f.publish(t, "runtime", "first")
	_, err := f.service.(TemplateSyncService).SyncTemplate(ctx, tpl)
	mustOK(t, err)
	intent := createIntentRequest(f.harness)
	intent.TemplateID = tpl.TemplateID
	submit := intent
	submit.TemplateManifestSHA256 = tpl.ManifestSHA256
	_, err = f.service.Create(ctx, submit)
	mustOK(t, err)
	lookupCreateResult(t, f.service, intent, true, "accepted", "ready")
	lookupCreateResult(t, f.service, submit, true, "accepted", "ready")
	changed := submit
	changed.TemplateManifestSHA256 = testTemplateDigest("replacement")
	requireCreateResultConflict(t, f.service, changed)
	for _, replay := range []CreateRequest{intent, changed} {
		if _, err := f.service.Create(ctx, replay); !errors.Is(err, ErrConflict) {
			t.Fatalf("direct Create replay changed its pin: %v", err)
		}
	}

	// A canonical command with a substituted pin must still fail the stored
	// digest check, even when the client has no pin of its own.
	key := "create:" + intent.OperationID
	var raw []byte
	mustOK(t, f.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&raw))
	var accepted command
	mustOK(t, json.Unmarshal(raw, &accepted))
	if accepted.Create.TemplateManifestSHA256 != tpl.ManifestSHA256 {
		t.Fatal("journal did not retain the admitted generation")
	}
	accepted.Create.TemplateManifestSHA256 = changed.TemplateManifestSHA256
	raw, err = json.Marshal(accepted)
	mustOK(t, err)
	_, err = f.agent.journal.db.Exec("UPDATE intents SET payload=? WHERE key=?", raw, key)
	mustOK(t, err)
	got := lookupCreateResult(t, f.service, intent, true, "accepted", "unknown")
	if got.Code != "evidence_inconsistent" || f.engine.starts != 1 {
		t.Fatalf("substituted pin was not fenced: %s, starts=%d", got.Code, f.engine.starts)
	}
}

func TestCreateResultNormalizesEmptyMapsLikeOriginalCommand(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := createIntentRequest(h)
		q.Metadata = nil
		_, err := s.Create(context.Background(), q)
		mustOK(t, err)
		q.Metadata = map[string]string{}
		lookupCreateResult(t, s, q, true, "accepted", "ready")
	})
}

func TestCreateResultPendingDoesNotReplayNative(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := createIntentRequest(h)
		h.engine.entered = make(chan struct{}, 1)
		h.engine.release = make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(h.engine.release) }) }
		defer release()
		done := make(chan error, 1)
		go func() { _, err := s.Create(context.Background(), q); done <- err }()
		select {
		case <-h.engine.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("create never reached native boundary")
		}
		before := createResultChanges(t, h.agent)
		lookupCreateResult(t, s, q, false, "accepted", "pending")
		lookupCreateResult(t, s, q, true, "accepted", "pending")
		_, duplicateErr := s.Create(context.Background(), q)
		requirePending(t, duplicateErr)
		changed := q
		changed.TimeoutSeconds++
		requireCreateResultConflict(t, s, changed)
		if before != createResultChanges(t, h.agent) {
			t.Fatal("pending lookup mutated authority")
		}
		h.engine.mu.Lock()
		starts := h.engine.starts
		h.engine.mu.Unlock()
		if starts != 1 {
			t.Fatal("pending lookup retried native startup")
		}
		release()
		mustOK(t, <-done)
		lookupCreateResult(t, s, q, true, "accepted", "ready")
	})
}

func TestCreateResultAdmissionCommitAmbiguity(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-row", true: "lost-ack"}[committed], func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, s Service) {
				q := createIntentRequest(h)
				h.agent.mu.Lock()
				h.agent.journal.commitAdmission = func(tx *sql.Tx) error {
					if committed {
						if err := tx.Commit(); err != nil {
							return err
						}
					} else {
						if err := tx.Rollback(); err != nil {
							return err
						}
					}
					return errors.New("admission acknowledgement lost")
				}
				h.agent.mu.Unlock()
				_, err := s.Create(context.Background(), q)
				requirePending(t, err)
				acceptance := "unknown"
				if committed {
					acceptance = "accepted"
				}
				before := createResultChanges(t, h.agent)
				lookupCreateResult(t, s, q, false, acceptance, "unknown")
				lookupCreateResult(t, s, q, true, acceptance, "unknown")
				if committed {
					changed := q
					changed.TimeoutSeconds++
					requireCreateResultConflict(t, s, changed)
				}
				if before != createResultChanges(t, h.agent) || h.engine.starts != 0 {
					t.Fatal("ambiguous lookup replayed admission or native work")
				}
			})
		})
	}
}

func TestCreateResultTerminalFailureRequiresSettledCleanup(t *testing.T) {
	for _, clean := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncertain", true: "settled"}[clean], func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, s Service) {
				q := createIntentRequest(h)
				probe := &startupProbe{Engine: h.engine, err: startupDisposition{clean: clean, started: true}}
				h.agent.engine = probe
				_, err := s.Create(context.Background(), q)
				if err == nil {
					t.Fatal("startup disposition was lost")
				}
				state := "unknown"
				if clean {
					state = "failed"
				}
				before := createResultChanges(t, h.agent)
				out := lookupCreateResult(t, s, q, true, "accepted", state)
				if clean && out.Code != "execution_failed" {
					t.Fatal("settled failure reason lost")
				}
				changed := q
				changed.TimeoutSeconds++
				requireCreateResultConflict(t, s, changed)
				if before != createResultChanges(t, h.agent) || probe.attempts.Load() != 1 {
					t.Fatal("failure lookup changed execution responsibility")
				}
			})
		})
	}
}

func TestCreateResultCurrentBindingAndMutationFences(t *testing.T) {
	type fence struct {
		name, state string
		change      func(*testing.T, *Agent, CreateRequest, *instanceDTO)
	}
	exec := func(t *testing.T, a *Agent, statement string, args ...any) {
		t.Helper()
		_, err := a.journal.db.Exec(statement, args...)
		mustOK(t, err)
	}
	for _, test := range []fence{
		{"busy", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE bindings SET phase='capture-unknown' WHERE id=?", q.ID)
		}},
		{"active", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { a.active[q.ID] = true }},
		{"ambiguous", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { a.ambiguousAdmissions[q.ID] = true }},
		{"pending-mutation", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "INSERT INTO operations(key,sid,digest,phase,result) VALUES('refresh:fence',?,'digest','pending','{}')", q.ID)
		}},
		{"orphan-mutation-intent", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			raw, err := json.Marshal(command{Operation: "remove", Key: "remove:" + q.ID, ID: q.ID})
			mustOK(t, err)
			exec(t, a, "INSERT INTO intents VALUES(?,?)", "remove:"+q.ID, raw)
		}},
		{"missing-deadline", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "DELETE FROM deadlines WHERE id=?", q.ID)
		}},
		{"zero-deadline", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE deadlines SET expires=0 WHERE id=?", q.ID)
		}},
		{"different-deadline", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE deadlines SET expires=expires+1 WHERE id=?", q.ID)
		}},
		{"zero-expiry", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.ExpiresAt = time.Time{} }},
		{"changed-token", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.AccessToken = strings.Repeat("b", 48) }},
		{"changed-port", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.Ports[0].HostPort++ }},
		{"changed-sid", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.ID = "different" }},
		{"changed-owner", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.Owner.Incarnation = "different" }},
		{"changed-generation", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.Owner.Generation++ }},
		{"changed-template", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) { i.TemplateID = "different" }},
		{"changed-environment", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			i.EnvVars = map[string]string{"PRIVATE_VALUE": "different"}
		}},
		{"changed-metadata", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			i.Metadata = map[string]string{"source": "different"}
		}},
		{"missing-intent", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "DELETE FROM intents WHERE key=?", "create:"+q.OperationID)
		}},
		{"missing-operation", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "DELETE FROM operations WHERE key=?", "create:"+q.OperationID)
		}},
		{"missing-binding", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "DELETE FROM binding_ports WHERE id=?", q.ID)
			exec(t, a, "DELETE FROM bindings WHERE id=?", q.ID)
		}},
		{"corrupt-result", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE operations SET result='not-json' WHERE key=?", "create:"+q.OperationID)
		}},
		{"invalid-digest", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE operations SET digest='invalid' WHERE key=?", "create:"+q.OperationID)
		}},
		{"conflicting-operation-sid", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE operations SET sid='different' WHERE key=?", "create:"+q.OperationID)
		}},
		{"checkpoint-target", "unknown", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "INSERT INTO checkpoint_imports VALUES('artifact',?,'digest','accepted','{}')", q.ID)
		}},
		{"cancelled", "gone", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "INSERT INTO cancellations VALUES(?,'instance')", q.ID)
			a.active[q.ID] = true
		}},
		{"cancelling", "gone", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE bindings SET phase='cancelling' WHERE id=?", q.ID)
			a.active[q.ID] = true
		}},
		{"expired", "gone", func(t *testing.T, a *Agent, q CreateRequest, i *instanceDTO) {
			exec(t, a, "UPDATE deadlines SET expires=? WHERE id=?", time.Now().Add(-time.Second).UnixNano(), q.ID)
			a.active[q.ID] = true
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, s Service) {
				q := createIntentRequest(h)
				i, err := s.Create(context.Background(), q)
				mustOK(t, err)
				dto := instanceWire(i)
				func() {
					h.agent.mu.Lock()
					defer h.agent.mu.Unlock()
					test.change(t, h.agent, q, &dto)
					raw, err := json.Marshal(dto)
					mustOK(t, err)
					exec(t, h.agent, "UPDATE bindings SET payload=? WHERE id=?", raw, q.ID)
				}()
				before := createResultChanges(t, h.agent)
				lookupCreateResult(t, s, q, false, "accepted", test.state)
				lookupCreateResult(t, s, q, true, "accepted", test.state)
				if h.engine.starts != 1 {
					t.Fatal("fenced lookup retried native execution")
				}
				if test.state != "gone" && before != createResultChanges(t, h.agent) {
					t.Fatal("fenced lookup mutated journal")
				}
			})
		})
	}
}

func TestCreateResultRemovedNeverDisclosesHistoricalSuccess(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := createIntentRequest(h)
		_, err := s.Create(context.Background(), q)
		mustOK(t, err)
		mustOK(t, s.Remove(context.Background(), q.ID))
		before := createResultChanges(t, h.agent)
		lookupCreateResult(t, s, q, false, "accepted", "gone")
		lookupCreateResult(t, s, q, true, "accepted", "gone")
		q.TimeoutSeconds++
		requireCreateResultConflict(t, s, q)
		if before != createResultChanges(t, h.agent) || h.engine.starts != 1 {
			t.Fatal("gone lookup mutated retired intent")
		}
	})
}

func TestCreateResultAssociatedAuthorityPreventsAbsence(t *testing.T) {
	for _, authority := range []string{"active", "reserved", "ambiguous", "binding", "cancellation", "deadline", "operation", "intent", "checkpoint-target"} {
		t.Run(authority, func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, s Service) {
				q := createIntentRequest(h)
				h.agent.mu.Lock()
				var err error
				switch authority {
				case "active":
					h.agent.active[q.ID] = true
				case "reserved":
					h.agent.reservedPorts[q.ID] = []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: h.cfg.PortMin}}
				case "ambiguous":
					h.agent.ambiguousAdmissions[q.ID] = true
				case "binding":
					_, err = h.agent.journal.db.Exec("INSERT INTO bindings(id,kind,payload,phase) VALUES(?,'instance','{}','unknown')", q.ID)
				case "cancellation":
					_, err = h.agent.journal.db.Exec("INSERT INTO cancellations VALUES(?,'instance')", q.ID)
				case "deadline":
					_, err = h.agent.journal.db.Exec("INSERT INTO deadlines VALUES(?,?)", q.ID, time.Now().Add(time.Hour).UnixNano())
				case "operation":
					_, err = h.agent.journal.db.Exec("INSERT INTO operations(key,sid,digest,phase,result) VALUES('other',?,'digest','done','{}')", q.ID)
				case "checkpoint-target":
					_, err = h.agent.journal.db.Exec("INSERT INTO checkpoint_imports VALUES('artifact',?,'digest','accepted','{}')", q.ID)
				case "intent":
					other := q
					other.OperationID = "other"
					raw, e := json.Marshal(command{Operation: "create", Key: "create:other", Create: &other})
					mustOK(t, e)
					_, err = h.agent.journal.db.Exec("INSERT INTO intents VALUES('create:other',?)", raw)
				}
				h.agent.mu.Unlock()
				mustOK(t, err)
				before := createResultChanges(t, h.agent)
				lookupCreateResult(t, s, q, false, "unknown", "unknown")
				if before != createResultChanges(t, h.agent) || h.engine.starts != 0 {
					t.Fatal("associated-authority lookup mutated state")
				}
			})
		})
	}
}

func TestCreateResultUnreadableAuthorityPreservesKnownAcceptance(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		for _, fault := range []string{"closed", "missing-cancellations", "identity", "intent"} {
			t.Run(map[bool]string{false: "absent-", true: "accepted-"}[accepted]+fault, func(t *testing.T) {
				testServices(t, func(t *testing.T, h *harness, s Service) {
					q := createIntentRequest(h)
					if accepted {
						_, err := s.Create(context.Background(), q)
						mustOK(t, err)
					}
					h.agent.mu.Lock()
					var err error
					switch fault {
					case "closed":
						err = h.agent.journal.db.Close()
					case "missing-cancellations":
						_, err = h.agent.journal.db.Exec("DROP TABLE cancellations")
					case "identity":
						_, err = h.agent.journal.db.Exec("UPDATE identity SET incarnation='different'")
					case "intent":
						if accepted {
							_, err = h.agent.journal.db.Exec("UPDATE intents SET payload='not-json' WHERE key=?", "create:"+q.OperationID)
						} else {
							_, err = h.agent.journal.db.Exec("DROP TABLE intents")
						}
					}
					h.agent.mu.Unlock()
					mustOK(t, err)
					acceptance := "unknown"
					if accepted && fault != "closed" {
						acceptance = "accepted"
					}
					out := lookupCreateResult(t, s, q, false, acceptance, "unknown")
					if out.Code != "journal_unavailable" {
						t.Fatalf("unreadable authority not reported: %s", out.Code)
					}
				})
			})
		}
	}
}

func TestCreateResultRestartRetainsCanonicalResult(t *testing.T) {
	h := protocolHarness(t)
	q := createIntentRequest(h)
	i, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	h.stop()
	h.start()
	out := lookupCreateResult(t, h.client, q, false, "accepted", "ready")
	if out.Instance == nil || out.Instance.AccessToken != i.AccessToken || out.Instance.Owner != i.Owner || !out.Instance.CreatedAt.Equal(i.CreatedAt) || !out.Instance.ExpiresAt.Equal(i.ExpiresAt) || h.engine.starts != 1 {
		t.Fatal("intact-journal restart changed accepted execution or granted a new lifetime")
	}
}

func TestCreateResultRestartedUnsettledFailureRemainsUnknown(t *testing.T) {
	h := protocolHarness(t)
	q := createIntentRequest(h)
	h.agent.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: false, started: true}}
	_, err := h.client.Create(context.Background(), q)
	requirePending(t, err)
	h.stop()
	h.start()
	lookupCreateResult(t, h.client, q, false, "accepted", "unknown")
	lookupCreateResult(t, h.client, q, true, "accepted", "unknown")
	if h.engine.starts != 0 {
		t.Fatal("restart lookup resubmitted uncertain create")
	}
}

func TestCreateResultLocatorAndMTLSFences(t *testing.T) {
	h := protocolHarness(t)
	h.stop()
	h.cfg.DataGatewayIdentities = []string{"data-gateway"}
	h.start()
	q := createIntentRequest(h)
	_, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	for _, change := range []func(*CreateResultRequest){
		func(r *CreateResultRequest) { r.ID = "different" },
		func(r *CreateResultRequest) { r.OperationID = "ci1-" + strings.Repeat("A", 64) },
		func(r *CreateResultRequest) { r.OperationID = "ordinary-operation" },
		func(r *CreateResultRequest) { other := q; other.ID = "different"; r.Expected = &other },
		func(r *CreateResultRequest) { other := q; other.OperationID = "different"; r.Expected = &other },
	} {
		r := CreateResultRequest{ID: q.ID, OperationID: q.OperationID}
		change(&r)
		out, err := h.client.CreateResult(context.Background(), r)
		var rejected *Error
		if !errors.As(err, &rejected) || rejected.Code != "invalid_request" || out.Instance != nil {
			t.Fatal("incoherent locator was not rejected")
		}
	}
	for _, change := range []func(*ClientConfig){
		func(c *ClientConfig) { c.NodeID = "wrong-node" },
		func(c *ClientConfig) { c.Incarnation = "wrong-incarnation" },
		func(c *ClientConfig) { c.Incarnation = "" },
		func(c *ClientConfig) { c.ClusterID = "wrong-cluster" },
		func(c *ClientConfig) { c.Generation = 2 },
		func(c *ClientConfig) { c.ControllerIdentity = "data-gateway"; c.TLS = h.ca.identity(t, "data-gateway") },
	} {
		cfg := h.client.cfg
		change(&cfg)
		client, err := NewClient(cfg)
		mustOK(t, err)
		out, err := client.CreateResult(context.Background(), CreateResultRequest{ID: q.ID, OperationID: q.OperationID})
		client.Close()
		if err == nil || out.Instance != nil {
			t.Fatal("wrong role or full owner inspected accepted result")
		}
	}
	if h.engine.starts != 1 {
		t.Fatal("lookup fence changed native state")
	}
}

func TestCreateResultTaggedUnionAndCurrentSerialization(t *testing.T) {
	q := CreateResultRequest{ID: "sid", OperationID: "ci1-" + strings.Repeat("a", 64)}
	for _, operation := range []string{"info", "proof", "create", "instance", "remove", "policy", "diagnostics", "checkpointRestore", "templates", "import"} {
		if validCommand(command{Operation: operation, CreateResult: &q}) {
			t.Fatal("cross-operation result payload accepted")
		}
	}
	for _, mixed := range []command{
		{Operation: "createResult", CreateResult: &q, Key: "key"},
		{Operation: "createResult", CreateResult: &q, ID: "sid"},
		{Operation: "createResult", CreateResult: &q, Create: &CreateRequest{}},
		{Operation: "createResult", CreateResult: &q, Catalog: &CatalogRequest{}},
		{Operation: "createResult", CreateResult: &q, Policy: &NodePolicy{}},
	} {
		if validCommand(mixed) {
			t.Fatal("lookup accepted mutating or unrelated union field")
		}
	}
	old := command{Operation: "create", Key: "create:op", Create: &CreateRequest{ID: "sid", OperationID: "op", StorageBindingID: "binding", TemplateID: "template", TimeoutSeconds: 30}}
	raw, err := json.Marshal(old)
	mustOK(t, err)
	want := `{"format":3,"key":"create:op","operation":"create","create":{"egress":{},"id":"sid","operationId":"op","storageBindingId":"binding","templateId":"template","timeoutSeconds":30}}`
	if string(raw) != want {
		t.Fatalf("current accepted-command bytes changed: %s", raw)
	}
	oldResult := response{Code: "execution_failed", NativeStarted: true, CleanupConfirmed: true}
	raw, err = json.Marshal(oldResult)
	mustOK(t, err)
	want = `{"format":3,"owner":{"nodeId":"","incarnation":"","generation":0},"code":"execution_failed","nativeStarted":true,"cleanupComplete":true}`
	if string(raw) != want {
		t.Fatalf("current result/witness bytes changed: %s", raw)
	}
	raw, err = json.Marshal(completionWitness{Result: oldResult})
	mustOK(t, err)
	if bytes.Contains(raw, []byte("createResult")) {
		t.Fatal("completion witness gained lookup payload")
	}
}

func TestCreateResultPrivateWireOmitsNonReadySecrets(t *testing.T) {
	h := protocolHarness(t)
	q := createIntentRequest(h)
	i, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	mustOK(t, h.client.Remove(context.Background(), q.ID))
	raw, err := json.Marshal(command{Operation: "createResult", CreateResult: &CreateResultRequest{ID: q.ID, OperationID: q.OperationID}})
	mustOK(t, err)
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/commands", bytes.NewReader(raw))
	mustOK(t, err)
	headers(req, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
	res, err := h.client.http.Do(req)
	mustOK(t, err)
	defer res.Body.Close()
	var wire map[string]json.RawMessage
	mustOK(t, json.NewDecoder(res.Body).Decode(&wire))
	if _, leaked := wire["instance"]; leaked {
		t.Fatal("outer private response disclosed historical instance")
	}
	result := wire["createResult"]
	var projected createResultDTO
	mustOK(t, json.Unmarshal(result, &projected))
	if projected.Acceptance != "accepted" || projected.State != "gone" || projected.Instance != nil {
		t.Fatal("private wire did not project current Gone")
	}
	if bytes.Contains(result, []byte(i.AccessToken)) || bytes.Contains(result, []byte("instance")) || bytes.Contains(result, []byte("PRIVATE_VALUE")) {
		t.Fatal("gone result leaked token or original command")
	}
}

func TestCreateResultMTLSDeliveryAcrossCanonicalExpiryReturnsGone(t *testing.T) {
	h := protocolHarness(t)
	q := createIntentRequest(h)
	q.TimeoutSeconds = 1
	created, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	captured := make(chan response, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	handler := h.agent.Handler()
	delayed := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buffer := &managementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}
		handler.ServeHTTP(buffer, r)
		var observed response
		if json.Unmarshal(buffer.Body.Bytes(), &observed) != nil {
			observed.Code = "invalid_buffered_response"
		}
		captured <- observed
		<-release
		for key, values := range buffer.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(buffer.Code)
		_, _ = w.Write(buffer.Body.Bytes())
	}))
	delayed.TLS, err = tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	delayed.StartTLS()
	defer func() {
		unblock()
		delayed.Close()
	}()
	cfg := h.client.cfg
	cfg.Address = delayed.URL
	client, err := NewClient(cfg)
	mustOK(t, err)
	defer client.Close()
	type lookup struct {
		result CreateResult
		err    error
	}
	delivered := make(chan lookup, 1)
	go func() {
		result, err := client.CreateResult(context.Background(), CreateResultRequest{ID: q.ID, OperationID: q.OperationID})
		delivered <- lookup{result, err}
	}()
	select {
	case observed := <-captured:
		if observed.CreateResult == nil || observed.CreateResult.Acceptance != "accepted" || observed.CreateResult.State != "ready" || observed.CreateResult.Instance == nil || !observed.CreateResult.Instance.ExpiresAt.Equal(created.ExpiresAt) {
			t.Fatal("real node did not qualify Ready before buffering mTLS delivery")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("real node result was not captured")
	}
	timer := time.NewTimer(time.Until(created.ExpiresAt.Add(20 * time.Millisecond)))
	defer timer.Stop()
	<-timer.C
	unblock()
	select {
	case observed := <-delivered:
		mustOK(t, observed.err)
		if observed.result.Acceptance != "accepted" || observed.result.State != "gone" || observed.result.Code != "" || observed.result.Instance != nil {
			t.Fatalf("delivery expiry lost acceptance or exposed stale Ready: %+v", observed.result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("buffered mTLS delivery did not finish")
	}
	var original []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", "create:"+q.OperationID).Scan(&original))
	var accepted response
	mustOK(t, json.Unmarshal(original, &accepted))
	if accepted.Instance == nil || !accepted.Instance.ExpiresAt.Equal(created.ExpiresAt) || h.engine.starts != 1 {
		t.Fatal("delivery expiry renewed the accepted lease or execution")
	}
}

func TestCreateResultScopedAuthorityWithLargeUnrelatedHistory(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := createIntentRequest(h)
		created, err := s.Create(context.Background(), q)
		mustOK(t, err)
		tx, err := h.agent.journal.db.Begin()
		mustOK(t, err)
		defer tx.Rollback()
		intent, err := tx.Prepare("INSERT INTO intents VALUES(?,?)")
		mustOK(t, err)
		defer intent.Close()
		operation, err := tx.Prepare("INSERT INTO operations(key,sid,digest,phase,result) VALUES(?,?,?,'done','{}')")
		mustOK(t, err)
		defer operation.Close()
		for index := range 8192 {
			id := "unrelated-history-" + strconv.Itoa(index)
			key := "create:" + id
			body := CreateRequest{ID: id, OperationID: id, TemplateID: q.TemplateID, StorageBindingID: q.StorageBindingID, TimeoutSeconds: 30}
			acceptedCommand := command{Operation: "create", Key: key, Create: &body}
			raw, err := json.Marshal(acceptedCommand)
			mustOK(t, err)
			_, err = intent.Exec(key, raw)
			mustOK(t, err)
			_, err = operation.Exec(key, id, digestPayload(raw))
			mustOK(t, err)
		}
		mustOK(t, tx.Commit())
		before := createResultChanges(t, h.agent)
		for range 8 {
			result := lookupCreateResult(t, s, q, true, "accepted", "ready")
			if result.Instance == nil || result.Instance.AccessToken != created.AccessToken || !result.Instance.ExpiresAt.Equal(created.ExpiresAt) {
				t.Fatal("unrelated retained history changed current outcome")
			}
		}
		if before != createResultChanges(t, h.agent) {
			t.Fatal("scaled lookup modified retained authority")
		}

		// An orphan belonging to this SID remains relevant among unrelated
		// history, even without an operation row to supply a SID index entry.
		orphan := command{Operation: "refresh", Key: "orphan-refresh", ID: q.ID}
		raw, err := json.Marshal(orphan)
		mustOK(t, err)
		_, err = h.agent.journal.db.Exec("INSERT INTO intents VALUES(?,?)", orphan.Key, raw)
		mustOK(t, err)
		lookupCreateResult(t, s, q, false, "accepted", "unknown")
		_, err = h.agent.journal.db.Exec("DELETE FROM intents WHERE key=?", orphan.Key)
		mustOK(t, err)
		lookupCreateResult(t, s, q, false, "accepted", "ready")

		// Corrupt JSON cannot be ruled unrelated by either subject index.
		_, err = h.agent.journal.db.Exec("INSERT INTO intents VALUES('corrupt-orphan','not-json')")
		mustOK(t, err)
		lookupCreateResult(t, s, q, false, "accepted", "unknown")
		_, err = h.agent.journal.db.Exec("DELETE FROM intents WHERE key='corrupt-orphan'")
		mustOK(t, err)
		_, err = h.agent.journal.db.Exec("DELETE FROM operations WHERE key=?", "create:"+q.OperationID)
		mustOK(t, err)
		lookupCreateResult(t, s, q, false, "accepted", "unknown")
		if h.engine.starts != 1 {
			t.Fatal("scaled or incomplete authority replayed native create")
		}
	})
}

// These consumer regressions use the real local agent and mTLS command client;
// the existing lifecycle engine remains a source fixture, not native qualification.
func testCreateResultPortServices(t *testing.T, apps []int, run func(*testing.T, *harness, Service)) {
	t.Helper()
	for _, mode := range []string{"remote", "local"} {
		t.Run(mode, func(t *testing.T) {
			resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			t.Cleanup(func() { resources.Close() })
			h := newHarnessConfig(t, resources, 20000, 20005)
			h.cfg.HTTPPorts = slices.Clone(apps)
			var service Service
			if mode == "remote" {
				h.start()
				service = h.client
			} else {
				service, err = NewLocal(h.cfg, h.engine, resources)
				mustOK(t, err)
				h.agent = service.(*Agent)
			}
			run(t, h, service)
		})
	}
}

func TestCreateResultDeclaredHTTPPortsRetainWholeSetReadOnly(t *testing.T) {
	testCreateResultPortServices(t, []int{8080}, func(t *testing.T, h *harness, service Service) {
		q := createIntentRequest(h)
		created, err := service.Create(context.Background(), q)
		mustOK(t, err)
		if !slices.Equal(created.GuestPorts(), []int{8080, core.EnvdPort}) {
			t.Fatal("fixture did not create declared application and envd mappings")
		}
		before, admission := createResultChanges(t, h.agent), diagnosticAdmission(t, h.agent)
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=ON")
		mustOK(t, err)
		for _, expected := range []bool{false, true, true} {
			result := lookupCreateResult(t, service, q, expected, "accepted", "ready")
			if result.Instance == nil || result.Instance.ID != created.ID || result.Instance.Owner != created.Owner ||
				result.Instance.AccessToken != created.AccessToken || !sameTestPorts(*result.Instance, created) ||
				!result.Instance.CreatedAt.Equal(created.CreatedAt) || !result.Instance.ExpiresAt.Equal(created.ExpiresAt) ||
				!sameCreateMap(result.Instance.EnvVars, created.EnvVars) || !sameCreateMap(result.Instance.Metadata, created.Metadata) {
				t.Fatal("result lookup changed full owner, token, lifetime, maps, or allocation set")
			}
		}
		if before != createResultChanges(t, h.agent) || !bytes.Equal(admission, diagnosticAdmission(t, h.agent)) || h.engine.starts != 1 {
			t.Fatal("read-only lookup advanced journal, admission, or native execution")
		}
		_, err = h.agent.journal.db.Exec("PRAGMA query_only=OFF")
		mustOK(t, err)
		mustOK(t, service.Remove(context.Background(), q.ID))
		before = createResultChanges(t, h.agent)
		lookupCreateResult(t, service, q, false, "accepted", "gone")
		lookupCreateResult(t, service, q, true, "accepted", "gone")
		if before != createResultChanges(t, h.agent) || allocationRows(t, h.agent) != 0 || h.engine.starts != 1 {
			t.Fatal("retired result reclaimed mappings or replayed startup")
		}
	})
}

func TestCreateResultCompleteAllocationAndCanonicalResultFences(t *testing.T) {
	for _, fault := range []string{"missing-app", "extra-guest", "changed-host", "cache-missing-app", "binding-noncanonical", "outcome-noncanonical", "outcome-unknown-field"} {
		t.Run(fault, func(t *testing.T) {
			testCreateResultPortServices(t, []int{8080}, func(t *testing.T, h *harness, service Service) {
				q := createIntentRequest(h)
				created, err := service.Create(context.Background(), q)
				mustOK(t, err)
				key := "create:" + q.OperationID
				switch fault {
				case "missing-app":
					_, err = h.agent.journal.db.Exec("DELETE FROM binding_ports WHERE id=? AND guest_port=8080", q.ID)
				case "extra-guest":
					_, err = h.agent.journal.db.Exec("INSERT INTO binding_ports VALUES(?,8081,20005)", q.ID)
				case "changed-host":
					_, err = h.agent.journal.db.Exec("UPDATE binding_ports SET host_port=20005 WHERE id=? AND guest_port=8080", q.ID)
				case "cache-missing-app":
					h.agent.mu.Lock()
					h.agent.reservedPorts[q.ID] = slices.Clone(created.Ports[1:])
					h.agent.mu.Unlock()
				case "binding-noncanonical":
					_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=CAST(' ' AS BLOB)||payload WHERE id=?", q.ID)
				case "outcome-noncanonical":
					_, err = h.agent.journal.db.Exec("UPDATE operations SET result=CAST(' ' AS BLOB)||result WHERE key=?", key)
				case "outcome-unknown-field":
					_, err = h.agent.journal.db.Exec("UPDATE operations SET result=json_set(CAST(result AS TEXT),'$.unexpected',true) WHERE key=?", key)
				}
				mustOK(t, err)
				before := createResultChanges(t, h.agent)
				lookupCreateResult(t, service, q, false, "accepted", "unknown")
				lookupCreateResult(t, service, q, true, "accepted", "unknown")
				if before != createResultChanges(t, h.agent) || h.engine.starts != 1 {
					t.Fatal("inconsistent full-set or original-codec evidence was repaired or replayed")
				}
			})
		})
	}
}

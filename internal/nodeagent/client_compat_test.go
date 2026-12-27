package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestClientAcceptsAdditivePeerObservations(t *testing.T) {
	h := protocolHarness(t)
	client := placementCorruptingClient(t, h, func(body []byte) []byte {
		body = bytes.Replace(body, []byte(`"info":{`), []byte(`"futureEnvelope":true,"info":{"futureInfo":[1,2],`), 1)
		body = bytes.Replace(body, []byte(`"heartbeat":{`), []byte(`"heartbeat":{"futureObservation":{"version":2},`), 1)
		var stored response
		if json.Unmarshal(body, &stored) == nil {
			t.Error("persisted response accepted wire extensions")
		}
		return body
	})
	info, err := client.Info(t.Context())
	if err != nil || info.Owner != h.agent.owner(1) || info.Heartbeat.ID != h.cfg.ID || info.Heartbeat.Incarnation != h.agent.Incarnation() {
		t.Fatalf("node observation lost: owner=%+v heartbeat=%+v err=%v", info.Owner, info.Heartbeat, err)
	}
}

func TestClientAcceptsAdditiveInstanceAndEnvdObservation(t *testing.T) {
	h := portSetHarness(t, 6)
	h.engine.version = "0.10.0-new-peer"
	created, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	defer h.client.Remove(t.Context(), created.ID)
	client := placementCorruptingClient(t, h, func(body []byte) []byte {
		body = bytes.Replace(body, []byte(`"instance":{`), []byte(`"instance":{"futureInstance":true,`), 1)
		body = bytes.Replace(body, []byte(`"envdObservation":{`), []byte(`"envdObservation":{"futureCapability":"v2",`), 1)
		var stored response
		if json.Unmarshal(body, &stored) == nil {
			t.Error("journal accepted a peer-only instance extension")
		}
		return body
	})
	instance, err := client.Instance(t.Context(), created.ID)
	mustOK(t, err)
	if instance.ID != created.ID || instance.Owner != created.Owner {
		t.Fatal("instance identity changed across wire extension")
	}
	requireEnvdVersion(t, instance, h.engine.version)
	page, err := client.Instances(t.Context(), CatalogRequest{Limit: 1})
	mustOK(t, err)
	if len(page.Items) != 1 || page.Items[0].ID != created.ID {
		t.Fatal("instance missing from extended catalog response")
	}
	requireEnvdVersion(t, page.Items[0], h.engine.version)
}

func TestClientAuthenticatedPlacementHintExtensions(t *testing.T) {
	h := placementHintHarness(t)
	ctx := t.Context()
	info, err := h.client.Info(ctx)
	mustOK(t, err)
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	extend := func(body []byte) []byte {
		return bytes.Replace(body, []byte(`"placementHint":{`), []byte(`"placementHint":{"futureCapacity":{"disk":42},`), 1)
	}
	client := placementCorruptingClient(t, h, extend)
	var observed *PlacementCapacityHint
	client.SetPlacementHintObserver(func(hint *PlacementCapacityHint, _ time.Duration) { observed = hint })
	for _, code := range []string{"node_capacity", "node_draining"} {
		t.Run(code, func(t *testing.T) {
			version := uint64(1)
			if code == "node_draining" {
				mustOK(t, h.client.Remove(ctx, instance.ID))
				version = 2
				mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: version, Draining: true, MaxInstances: 1, MaxSnapshots: 1}))
			}
			observed = nil
			_, err := client.Create(ctx, h.request())
			var remote *Error
			if !errors.As(err, &remote) || remote.Code != code || !remote.AuthenticatedDisposition() || !NotAccepted(err) {
				t.Fatalf("lost authenticated refusal: %v", err)
			}
			if observed == nil || remote.PlacementHint != observed || observed.PolicyVersion != version ||
				observed.ResourceEpoch != info.Placement.ResourceEpoch || observed.ResourceSequence <= info.Placement.ResourceSequence ||
				observed.AvailableSlots != 0 || observed.CreateGateOpen {
				t.Fatalf("lost placement feedback: %+v", observed)
			}
		})
	}
	for _, key := range []string{"unexpected", "authenticatedDisposition"} {
		t.Run(key, func(t *testing.T) {
			bad := placementCorruptingClient(t, h, func(body []byte) []byte {
				return bytes.Replace(extend(body), []byte(`{`), []byte(`{"`+key+`":true,`), 1)
			})
			bad.SetPlacementHintObserver(func(*PlacementCapacityHint, time.Duration) { t.Error("reported untrusted hint") })
			_, err := bad.Create(ctx, h.request())
			var remote *Error
			if !errors.As(err, &remote) || remote.Code != "response_uncertain" || remote.AuthenticatedDisposition() || remote.PlacementHint != nil || NotAccepted(err) {
				t.Fatalf("trusted unknown error root: %v", err)
			}
		})
	}
}

func TestClientAuthenticatedErrorObservationExtensions(t *testing.T) {
	h := portSetHarness(t, 6)
	h.engine.version = "0.10.0-new-peer"
	created, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	defer h.client.Remove(t.Context(), created.ID)
	for _, code := range []string{"execution_failed", "operation_pending", "expired"} {
		t.Run(code, func(t *testing.T) {
			client := placementCorruptingClient(t, h, func(body []byte) []byte {
				var reply response
				if json.Unmarshal(body, &reply) != nil || reply.Instance == nil {
					t.Error("missing source instance")
					return nil
				}
				reply.Code, reply.Pending = code, code == "operation_pending"
				reply.Instance.AccessToken = ""
				body, err := json.Marshal(reply)
				if err != nil {
					t.Error(err)
					return nil
				}
				body = bytes.Replace(body, []byte(`"instance":{`), []byte(`"instance":{"futureState":1,`), 1)
				body = bytes.Replace(body, []byte(`"envdObservation":{`), []byte(`"envdObservation":{"futureVersion":2,`), 1)
				if json.Unmarshal(body, &reply) == nil {
					t.Error("journal accepted extended peer error")
				}
				return body
			})
			got, err := client.Instance(t.Context(), created.ID)
			var remote *Error
			if !errors.As(err, &remote) || remote.Code != code || !remote.AuthenticatedDisposition() || remote.Pending != (code == "operation_pending") {
				t.Fatalf("lost error disposition: %v", err)
			}
			if got.ID != created.ID || got.Owner != created.Owner || got.EnvdObservation != created.EnvdObservation {
				t.Fatal("lost instance identity or captured observation")
			}
			requireEnvdVersion(t, got, "") // Error observations are not running-version authority.
		})
	}
}

func TestPeerErrorNestedPayloads(t *testing.T) {
	const instance = `{"format":3,"id":"sandbox","future":1}`
	const snapshot = `{"id":"snapshot","future":1}`
	body := []byte(`{"format":3,"code":"operation_pending","instances":[` + instance + `],"snapshot":` + snapshot +
		`,"snapshots":[` + snapshot + `],"createResult":{"future":true,"state":"pending","instance":` + instance + `}}`)
	var out peerResponse
	mustOK(t, json.Unmarshal(body, &out))
	if len(out.Instances) != 1 || out.Instances[0].ID != "sandbox" || out.Snapshot == nil || out.Snapshot.ID != "snapshot" ||
		len(out.Snapshots) != 1 || out.Snapshots[0].ID != "snapshot" || out.CreateResult == nil || out.CreateResult.State != "pending" ||
		out.CreateResult.Instance == nil || out.CreateResult.Instance.ID != "sandbox" {
		t.Fatal("error lost nested observations")
	}
	for _, invalid := range []string{
		`"placementHint":{"availableSlots":"many"}`,
		`"placementHint":{"future":true,"future":false}`,
		`"instance":{"format":3,"egress":{"futureGrant":true}}`,
		`"createResult":{"instance":{"format":3,"envdObservation":{"version":"bad"}}}`,
		`"snapshot":{"storageMode":"none","bucket":"unexpected"}`,
	} {
		if json.Unmarshal([]byte(`{"format":3,"code":"node_capacity",`+invalid+`}`), &out) == nil {
			t.Fatalf("accepted malformed error payload: %s", invalid)
		}
	}
}

func TestClientRemoteHibernateWorkspaceEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		want checkpointstore.WorkspaceLeases
	}{
		{"disabled", checkpointstore.WorkspaceFree},
		{"empty", checkpointstore.WorkspaceFree},
		{"read-only", checkpointstore.WorkspaceLeased},
		{"suspended-bound", checkpointstore.WorkspaceLeased},
		{"unavailable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, engine *remoteSuspensionEngine, _ *remoteSuspensionStore, service Service, local bool) {
				ctx := t.Context()
				if tc.name == "read-only" {
					h.stop()
					service = startRemoteSuspensionHarness(t, h, &rangeSuspensionEngine{remoteSuspensionEngine: engine}, local)
				}
				var catalog *volumes.SQLiteStore
				if tc.name != "disabled" {
					catalog = installTestVolumes(t, h.agent, "work")
				}
				q := h.request()
				if tc.name == "read-only" {
					q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work", MountPath: "/mnt/work", ReadOnly: true}}
				}
				instance, err := service.Create(ctx, q)
				mustOK(t, err)
				switch tc.name {
				case "suspended-bound":
					// A lease in the source catalog need not have a live drive.
					manager := h.agent.volumeMgr
					_, lease, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: instance.ID, NodeID: h.cfg.ID})
					mustOK(t, err)
					_, _, err = manager.PrepareSuspend(ctx, "work", instance.ID, lease.FenceToken)
					mustOK(t, err)
				case "unavailable":
					mustOK(t, catalog.Close())
				}
				_, err = service.(SuspensionService).Suspend(ctx, instance.ID, "remote", "workspace")
				mustOK(t, err)
				r, err := h.agent.suspension(instance.ID)
				mustOK(t, err)
				_, spec, err := h.agent.checkpoints.InspectFork(ctx, r.Remote.Receipt)
				mustOK(t, err)
				if spec.SourceID != instance.ID || spec.WorkspaceLeases != tc.want {
					t.Fatalf("published workspace leases = %q, want %q", spec.WorkspaceLeases, tc.want)
				}
				mustOK(t, service.Remove(ctx, instance.ID))
			})
		})
	}
}

func TestClientRejectsInvalidPeerResponse(t *testing.T) {
	h := protocolHarness(t)
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"malformed", func(b []byte) []byte { return bytes.TrimSpace(b)[:len(bytes.TrimSpace(b))-1] }},
		{"trailing object", func(b []byte) []byte { return append(b, []byte(` {}`)...) }},
		{"trailing null", func(b []byte) []byte { return append(b, []byte(` null`)...) }},
		{"trailing junk", func(b []byte) []byte { return append(b, '!') }},
		{"duplicate", func(b []byte) []byte { return bytes.Replace(b, []byte(`"info":`), []byte(`"info":null,"info":`), 1) }},
		{"wrong format", func(b []byte) []byte { return bytes.Replace(b, []byte(`"format":3`), []byte(`"format":4`), 1) }},
		{"unknown owner field", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"owner":{`), []byte(`"owner":{"futureRole":"controller",`), 1)
		}},
		{"null disposition", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`{`), []byte(`{"cleanupComplete":null,`), 1)
		}},
		{"null custody", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`{`), []byte(`{"custodyUnknown":null,`), 1)
		}},
		{"successful unknown custody", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`{`), []byte(`{"custodyUnknown":true,`), 1)
		}},
		{"known field type", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"heartbeat":`), []byte(`"heartbeat":false,"unknown":`), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := placementCorruptingClient(t, h, tc.change)
			_, err := client.Info(t.Context())
			var remote *Error
			if !errors.As(err, &remote) || remote.Code != "response_uncertain" || remote.AuthenticatedDisposition() {
				t.Fatalf("invalid reply was trusted: %v", err)
			}
		})
	}
}

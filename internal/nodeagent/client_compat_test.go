package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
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

package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The dynamic assertion keeps this regression compiling before the read-only
// provenance API exists. A matching public tuple is not proof of a received reply.
func requireAuthenticatedDisposition(t *testing.T, err error, want bool) {
	t.Helper()
	var remote *Error
	if !errors.As(err, &remote) {
		t.Fatal("expected a node disposition")
	}
	provenance, ok := any(remote).(interface{ AuthenticatedDisposition() bool })
	if !ok {
		t.Fatal("node disposition does not expose authenticated reply provenance")
	}
	if provenance.AuthenticatedDisposition() != want {
		t.Fatalf("authenticated disposition = %v, want %v", provenance.AuthenticatedDisposition(), want)
	}
}

func TestClientAuthenticatedDispositionRequiresCompleteReplyChecks(t *testing.T) {
	for _, failure := range []string{"none", "status", "node", "incarnation", "generation", "unknown-field", "trailing-body", "wire-marker", "peer-cn"} {
		t.Run(failure, func(t *testing.T) {
			h := protocolHarness(t)
			serverTLS, err := ServerTLS(h.cfg.TLS)
			mustOK(t, err)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Exercise real request authorization and ownership before injecting
				// an adversarial response at the actual wire boundary. This fixture
				// performs no lifecycle operation and establishes no native proof.
				recorded := &managementDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}
				h.agent.Handler().ServeHTTP(recorded, r)
				var original response
				if recorded.Code != http.StatusOK || json.Unmarshal(recorded.Body.Bytes(), &original) != nil || original.Owner != h.agent.owner(1) {
					t.Error("fault injection did not reach the authenticated Handler")
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				out := pending()
				out.Owner = original.Owner
				switch failure {
				case "node":
					out.Owner.NodeID = "foreign-node"
				case "incarnation":
					out.Owner.Incarnation = "foreign-incarnation"
				case "generation":
					out.Owner.Generation++
				}
				body, marshalErr := json.Marshal(out)
				if marshalErr != nil {
					t.Error(marshalErr)
					return
				}
				switch failure {
				case "status":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "unknown-field":
					body = append(body[:len(body)-1], []byte(`,"unexpected":true}`)...)
				case "wire-marker":
					body = append(body[:len(body)-1], []byte(`,"authenticatedDisposition":true}`)...)
				case "trailing-body":
					body = append(body, []byte(` {}`)...)
				}
				w.Write(body)
			}))
			server.TLS = serverTLS
			server.StartTLS()
			defer server.Close()
			config := h.client.cfg
			config.Address = server.URL
			if failure == "peer-cn" {
				config.NodeID = "foreign-node"
			}
			client, err := NewClient(config)
			mustOK(t, err)
			defer client.Close()
			id, err := h.agent.newID(false)
			mustOK(t, err)
			_, err = client.Instance(context.Background(), id)
			requireAuthenticatedDisposition(t, err, failure == "none")
			if failure == "none" {
				requirePending(t, err)
			}
		})
	}
}

func TestLocalAndConstructedDispositionsAreNotAuthenticatedReplies(t *testing.T) {
	h := protocolHarness(t)
	id, err := h.agent.newID(false)
	mustOK(t, err)
	_, err = h.agent.Instance(context.Background(), id)
	requireAuthenticatedDisposition(t, err, false)
	requireAuthenticatedDisposition(t, &Error{Code: "operation_pending", Pending: true, Started: true}, false)
	var decoded Error
	mustOK(t, json.Unmarshal([]byte(`{"Code":"operation_pending","Pending":true,"Started":true,"authenticatedDisposition":true,"authenticatedReply":true}`), &decoded))
	requireAuthenticatedDisposition(t, &decoded, false)
}

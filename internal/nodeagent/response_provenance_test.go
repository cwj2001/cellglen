package nodeagent

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
	for _, test := range []struct{ failure, code string }{
		{"none", "operation_pending"},
		{"status", "response_uncertain"},
		{"node", "response_fence"},
		{"incarnation", "response_fence"},
		{"generation", "response_fence"},
		{"unknown-field", "response_uncertain"},
		{"trailing-body", "response_uncertain"},
		{"wire-marker", "response_uncertain"},
		{"peer-cn", "response_fence"},
		{"peer-ca", "response_fence"},
		{"peer-expired", "response_fence"},
		{"peer-hostname", "response_fence"},
		{"peer-critical-extension", "response_fence"},
		{"client-expired", "response_fence"},
	} {
		failure := test.failure
		t.Run(failure, func(t *testing.T) {
			h := protocolHarness(t)
			files := h.cfg.TLS
			switch failure {
			case "peer-ca":
				files = newCA(t).identity(t, h.cfg.ID)
			case "peer-hostname":
				files = h.ca.identity(t, h.cfg.ID, "wrong-host.example")
			}
			serverTLS, err := ServerTLS(files)
			mustOK(t, err)
			switch failure {
			case "client-expired":
				// Only the worker sees an expired certificate. The controller
				// trusts the server and receives its rejection on the wire.
				serverTLS.Time = func() time.Time { return time.Now().Add(2 * time.Hour) }
			case "peer-critical-extension":
				cert := &serverTLS.Certificates[0]
				leaf, err := x509.ParseCertificate(cert.Certificate[0])
				mustOK(t, err)
				leaf.ExtraExtensions = []pkix.Extension{{
					Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1},
					Critical: true,
					Value:    []byte{5, 0}, // DER NULL
				}}
				der, err := x509.CreateCertificate(rand.Reader, leaf, h.ca.cert, leaf.PublicKey, h.ca.key)
				mustOK(t, err)
				cert.Certificate[0], cert.Leaf = der, nil
			}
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
			if failure == "peer-expired" {
				client.transport.TLSClientConfig.Time = func() time.Time { return time.Now().Add(2 * time.Hour) }
			}
			id, err := h.agent.newID(false)
			mustOK(t, err)
			_, err = client.Instance(context.Background(), id)
			var disposition *Error
			if !errors.As(err, &disposition) || disposition.Code != test.code {
				t.Fatalf("expected node disposition %s, got %v", test.code, err)
			}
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

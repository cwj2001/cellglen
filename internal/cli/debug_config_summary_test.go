package cli

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDebugBundleEffectiveConfigurationRedaction(t *testing.T) {
	const report = `[
 		{"id":"node-private","incarnation":"incarnation-private","address":"address-private",
 		 "state":"draining","policyApplied":true,"leaseFresh":true,"activeInstances":0,"fenced":true,
 		 "maxInstances":23,"cpuCapacityMilli":12000,"memoryPoolBytes":2147483648,
 		 "appliedPolicy":{"revision":3,"maxInstances":23,"maxSnapshots":17,"token":"policy-private"},
 		 "stream1":{"revision":8,"lkgRevision":8,"lkgStatus":"applied","signature":"signature-private"},"stream2":{"lkgStatus":"lkg-private"},
 		 "conditions":[{"type":"DiskPressure","status":"True","reason":"DiskLimitShrank","message":"message-private"},
 		               {"type":"HelperDegraded","status":"True","reason":"reasonPrivate"},{"type":"conditionPrivate","status":"True"}],
 		 "labels":{"team":"label-private"},"env":{"TOKEN":"env-private"}},
 		{"id":"zz-other-private","state":"ready","leaseFresh":true,"activeInstances":1,"fenced":false}
 	]`
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/nodes" {
			if len(r.TLS.PeerCertificates) != 0 {
				t.Error("role credentials sent to a public endpoint")
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(r.TLS.PeerCertificates) != 1 || r.Method != http.MethodGet || r.Header.Get("X-API-KEY") != "" {
			t.Error("observation must use only operator mTLS")
		}
		_, _ = io.WriteString(w, report)
	})

	// Do not prefer the explicit override over the selected profile's trusted
	// credential origin, even when it presents a certificate from the same CA.
	alternate := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 0 || r.Header.Get("X-API-KEY") != "" || strings.HasPrefix(r.URL.Path, "/internal/") {
			t.Error("alternate origin received an authenticated diagnostic request")
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	alternate.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	alternate.StartTLS()
	t.Cleanup(alternate.Close)

	gf := globalFlags{config: h.config, profile: "ops"}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "configured"},
		{name: "alternate", args: []string{"--url", alternate.URL}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle.tar.gz")
			out, diag, code := debugTestRun(t, gf, append([]string{"--out", path}, tc.args...)...)
			if code != 0 || diag != "" {
				t.Fatalf("bundle: code=%d out=%q diag=%q", code, out, diag)
			}
			files := debugTestArchive(t, path)
			contents := files["effective-config-summary.json"]
			var summary debugConfigSummary
			if json.Unmarshal([]byte(contents), &summary) != nil {
				t.Fatalf("missing configuration summary: %s", contents)
			}
			if tc.name == "alternate" {
				if summary.NodeObservations != "not-reported" || len(summary.Nodes) != 0 {
					t.Fatalf("alternate origin supplied node observations: %s", contents)
				}
				return
			}
			if summary.NodeObservations != "reported" || len(summary.Nodes) != 2 {
				t.Fatalf("missing observations: %s", contents)
			}
			n := summary.Nodes[0]
			if n.NodeRef == "" || summary.Nodes[1].NodeRef == "" || n.NodeRef == summary.Nodes[1].NodeRef ||
				n.AppliedPolicy == nil || n.AppliedPolicy.Revision != 3 || n.AppliedPolicy.MaxInstances != 23 || n.AppliedPolicy.MaxSnapshots != 17 ||
				n.CPUCapacityMilli == nil || *n.CPUCapacityMilli != 12000 || n.MemoryPoolBytes == nil || *n.MemoryPoolBytes != 2147483648 ||
				n.MaxInstances == nil || *n.MaxInstances != 23 ||
				n.Stream1.Revision != 8 || n.Stream1.LKGRevision != 8 || n.Stream1.LKGStatus != "applied" ||
				n.Stream2.RevisionStatus != "not-reported" || n.Stream2.LKGStatus != "not-reported" ||
				reportBool(n.CustodyBlockers.Fenced) != "true" || reportBool(n.CustodyBlockers.DiskLimitShrank) != "true" {
				t.Fatalf("incomplete redacted observation: %s", contents)
			}
			for _, secret := range []string{"node-private", "zz-other-private", "incarnation-private", "address-private", "signature-private", "lkg-private", "policy-private", "message-private", "reasonPrivate", "conditionPrivate", "label-private", "env-private", "ops-management-secret"} {
				if strings.Contains(contents+out+diag, secret) {
					t.Fatalf("diagnostics leaked %q", secret)
				}
			}
		})
	}
}

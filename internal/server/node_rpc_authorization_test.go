package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestNodeRPCsRejectOtherMembershipRoles(t *testing.T) {
	const cluster, incarnation = "test", "boot-1"
	controllerURI := &url.URL{Scheme: "spiffe", Host: cluster, Path: "/controller"}
	gatewayURI := &url.URL{Scheme: "spiffe", Host: cluster, Path: "/gateway"}
	metricsURI := &url.URL{Scheme: "spiffe", Host: cluster, Path: "/metrics"}
	workerURI := &url.URL{Scheme: "spiffe", Host: cluster, Path: "/worker"}
	config := core.NodeConfig{ID: "worker"}
	app := &Server{
		sandboxGateway: &sandboxGateway{
			cfg: Config{ClusterID: cluster, ControllerIdentity: "controller", Nodes: []core.NodeConfig{config}},
			router: &executionRouter{byID: map[string]*executionNode{
				config.ID: {
					config: config, capabilityObserved: true, slot: -1,
					info: nodeagent.NodeInfo{Owner: core.ExecutionOwner{NodeID: config.ID, Incarnation: incarnation, Generation: 1}},
				},
			}},
		},
		volumes: &volumeAPI{},
	}
	app.identityStream.current.Store(&signedMembership{full: controlstreams.IdentityTopologySnapshot{
		ControllerIdentities:  []controlstreams.RoleIdentity{{CommonName: "controller-next"}, {SPIFFESAN: controllerURI.String()}},
		DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: "gateway-next"}, {SPIFFESAN: gatewayURI.String()}},
		MetricsIdentity:       &controlstreams.RoleIdentity{CommonName: "metrics-next", SPIFFESAN: metricsURI.String()},
		RevokedSerials:        []string{"11"},
	}})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/nodes/heartbeat", app.managementInput(app.heartbeat))
	app.registerInternalVolumeRoutes(mux)

	for _, tc := range []struct {
		name       string
		claim      string
		cn         string
		uri        *url.URL
		unverified bool
		revoked    bool
	}{
		{name: "node", uri: workerURI},
		{name: "wrong CN", cn: "other"},
		{name: "unverified", unverified: true},
		{name: "revoked", revoked: true},
		{name: "legacy controller CN", claim: "controller"},
		{name: "alternate controller CN", claim: "controller-next"},
		{name: "gateway CN", claim: "gateway-next"},
		{name: "metrics CN", claim: "metrics-next"},
		{name: "controller SPIFFE overlap", uri: controllerURI},
		{name: "gateway SPIFFE overlap", uri: gatewayURI},
		{name: "metrics SPIFFE overlap", uri: metricsURI},
	} {
		for _, endpoint := range []struct {
			path string
			id   string
			body string
		}{
			{path: "/internal/nodes/heartbeat", id: config.ID, body: `{"id":%q,"incarnation":"boot-1"}`},
			{path: "/internal/volumes/list-node-attachments", id: "new-worker", body: `{"nodeID":%q}`},
		} {
			t.Run(tc.name+endpoint.path, func(t *testing.T) {
				id := endpoint.id
				if tc.claim != "" {
					id = tc.claim
				}
				cn := id
				if tc.cn != "" {
					cn = tc.cn
				}
				cert := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, SerialNumber: big.NewInt(10)}
				if tc.uri != nil {
					cert.URIs = []*url.URL{tc.uri}
				}
				if tc.revoked {
					cert.SerialNumber.SetInt64(11)
				}
				r := httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(fmt.Sprintf(endpoint.body, id)))
				r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
				if !tc.unverified {
					r.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
				}
				r.Header.Set(nodeagent.HeaderNodeID, id)
				r.Header.Set(nodeagent.HeaderIncarnation, incarnation)
				r.Header.Set(nodeagent.HeaderClusterID, cluster)
				r.Header.Set(nodeagent.HeaderGeneration, "0")
				w := day2Recorder{httptest.NewRecorder()}
				mux.ServeHTTP(w, r)
				want := http.StatusForbidden
				if tc.name == "node" {
					want = http.StatusOK
				}
				if w.Code != want {
					t.Fatalf("status %d, want %d: %s", w.Code, want, w.Body.String())
				}
			})
		}
	}
}

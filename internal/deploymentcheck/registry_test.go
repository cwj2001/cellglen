package deploymentcheck_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
)

func TestDeploymentCheckLargeInventory(t *testing.T) {
	for _, registry := range []bool{false, true} {
		t.Run(fmt.Sprintf("registry_%t", registry), func(t *testing.T) {
			f := fixture(t)
			f.gateway = nil
			for i := 1; i < 65; i++ {
				node := f.nodes[0]
				node.ID = fmt.Sprintf("worker-%d", i)
				entry := f.controller.Nodes[0]
				entry.ID, entry.Address = node.ID, fmt.Sprintf("https://worker-%d.example:9443", i)
				f.nodes = append(f.nodes, node)
				f.controller.Nodes = append(f.controller.Nodes, entry)
			}
			if registry {
				f.controller.NodeRegistry = &server.NodeRegistryConfig{Enabled: true}
				f.controller.Nodes = nil
			}
			if result := checkFixture(t, f); !result.OK {
				t.Fatalf("65-node deployment rejected: %+v", result)
			}
		})
	}
}

func TestDeploymentCheckRegistryAndSignedGatewayWithNoStaticPins(t *testing.T) {
	public := func() string {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		clear(priv)
		return base64.StdEncoding.EncodeToString(pub)
	}
	k1, k2 := public(), public()
	for _, tc := range []struct {
		name   string
		change func(*deploymentFixture)
		ok     bool
	}{
		{"with supplied dynamic node", func(*deploymentFixture) {}, true},
		{"directory not enumerated", func(f *deploymentFixture) { f.nodes = nil }, true},
		{"legacy postgres discovery", func(f *deploymentFixture) {
			f.gateway.DirectoryMode = ""
			f.gateway.NodeRegistry = &datagateway.NodeRegistryConfig{Enabled: true}
			f.gateway.PostgresDSNFile = "/private/catalog-dsn"
			f.gateway.ControlPlaneURLs, f.gateway.ControllerIdentities, f.gateway.StreamVerifyKeys = nil, nil, nil
		}, true},
		{"wrong controller role", func(f *deploymentFixture) {
			f.nodes[0].ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "foreign"}}
		}, false},
		{"conflicting legacy origin", func(f *deploymentFixture) { f.nodes[0].ControlPlaneURL = "https://another.example:8443" }, false},
		{"untrusted gateway", func(f *deploymentFixture) { f.controller.DataGatewayIdentities = nil }, false},
		{"missing signing key", func(f *deploymentFixture) { f.controller.StreamSigningKeyFile = "" }, false},
		{"missing verification keys", func(f *deploymentFixture) { f.gateway.StreamVerifyKeys = nil }, false},
		{"dual trust during signing rollover", func(f *deploymentFixture) {
			f.controller.StreamSigningKeyID = "next"
			f.controller.PreviousStreamVerifyKeys = map[string]string{"default": k1}
			f.gateway.StreamVerifyKeys["next"] = k2
			f.nodes[0].StreamVerifyKeys = f.gateway.StreamVerifyKeys
		}, true},
		{"gateway lacks active signer", func(f *deploymentFixture) { f.controller.StreamSigningKeyID = "next" }, false},
		{"node lacks active signer", func(f *deploymentFixture) {
			f.nodes[0].StreamVerifyKeys = map[string]string{"next": k2}
		}, false},
		{"postgres not mounted", func(f *deploymentFixture) { f.gateway.DirectoryMode = "postgres" }, false},
		{"controller directory rejects postgres", func(f *deploymentFixture) { f.gateway.PostgresDSNFile = "/private/catalog-dsn" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture(t)
			f.controller.Nodes = nil
			f.controller.NodeRegistry = &server.NodeRegistryConfig{Enabled: true}
			f.controller.ControlPlaneURLs = []string{f.nodes[0].ControlPlaneURL, "https://backup.example:8443"}
			f.controller.StreamSigningKeyFile = "/not-read/stream-signing.key"
			f.controller.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: f.gateway.GatewayIdentity}}
			f.nodes[0].ControlPlaneURL = ""
			f.nodes[0].ControlPlaneURLs = f.controller.ControlPlaneURLs
			f.nodes[0].ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "secondary"}, {CommonName: f.controller.ControllerIdentity}}
			f.nodes[0].ControllerIdentity = ""
			f.gateway.Nodes = nil
			f.gateway.DirectoryMode = "controller"
			f.gateway.ControlPlaneURLs = f.controller.ControlPlaneURLs
			f.gateway.ControllerIdentities = f.nodes[0].ControllerIdentities
			f.gateway.StreamVerifyKeys = map[string]string{"default": k1}
			tc.change(&f)
			if result := checkFixture(t, f); result.OK != tc.ok {
				t.Fatalf("want acceptance %t, got %+v", tc.ok, result)
			}
		})
	}
}

func TestDeploymentCheckRegistryDoesNotIgnoreOmittedStaticNode(t *testing.T) {
	f := fixture(t)
	f.controller.NodeRegistry = &server.NodeRegistryConfig{Enabled: true}
	f.nodes = []nodeagent.Config{f.nodes[0]}
	f.nodes[0].ID = "unlisted-dynamic-node"
	if result := checkFixture(t, f); result.OK {
		t.Fatal("registry mode hid a missing static node configuration")
	}
}

package deploymentcheck_test

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/egressbroker"
)

func TestDeploymentCheckEgressBrokerValidation(t *testing.T) {
	// 1. Valid node-level transparent egressBroker (with EnvVar + custom port)
	//    passes offline check WITHOUT opening or requiring secretFile/caFile to exist.
	f := fixture(t)
	f.nodes[0].EgressBroker = &egressbroker.Config{
		MaxInFlightPerSlot:     16,
		MaxRequestBodyBytes:    4 << 20,
		UpstreamTimeoutSeconds: 30,
		Routes: []egressbroker.CredentialRouteConfig{
			{
				Name:                "openai",
				Origin:              "https://api.openai.com",
				HeaderName:          "Authorization",
				HeaderPrefix:        "Bearer ",
				SecretFile:          "/etc/cellglen/secrets/nonexistent-openai.secret",
				EnvVar:              "OPENAI_API_KEY",
				AllowedMethods:      []string{"POST"},
				AllowedPathPrefixes: []string{"/v1/chat/completions"},
			},
			{
				Name:                "internal-llm",
				Origin:              "https://llm.internal.example:8443",
				HeaderName:          "x-api-key",
				SecretFile:          "/etc/cellglen/secrets/nonexistent-internal.secret",
				CAFile:              "/etc/cellglen/secrets/nonexistent-ca.pem",
				RequirePlaceholder:  "cg_ph_static_internal",
				AllowedMethods:      []string{"POST"},
				AllowedPathPrefixes: []string{"/v1/"},
			},
		},
	}
	result := checkFixture(t, f)
	if !result.OK {
		t.Fatalf("valid node egressBroker rejected: result=%+v", result)
	}

	// 2. Valid local single-host sandboxd egressBroker passes offline check.
	localCfg := localFixture()
	localCfg.EgressBroker = f.nodes[0].EgressBroker
	localRes := runLocalCheck(t, localCfg)
	if !localRes.OK {
		t.Fatalf("valid local sandboxd egressBroker rejected: result=%+v", localRes)
	}

	// 3. Invalid local single-host sandboxd egressBroker (secretFile aliasing dataDir) fails cleanly.
	localBad := localFixture()
	localBad.EgressBroker = &egressbroker.Config{
		Routes: []egressbroker.CredentialRouteConfig{{
			Name:       "openai",
			Origin:     "https://api.openai.com",
			HeaderName: "Authorization",
			SecretFile: localBad.DataDir,
		}},
	}
	localBadRes := runLocalCheck(t, localBad)
	if localBadRes.OK || len(localBadRes.Problems) == 0 {
		t.Fatalf("local secretFile aliasing dataDir accepted: %+v", localBadRes)
	}

	// 4. Invalid node-level and remote-controller egressBroker configs fail cleanly with zero path/secret leaks.
	for _, tc := range []struct {
		name     string
		wantRole string
		mutate   func(*deploymentFixture)
	}{
		{
			name:     "http origin",
			wantRole: "node",
			mutate: func(df *deploymentFixture) {
				df.nodes[0].EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{{
						Name:       "openai",
						Origin:     "http://api.openai.com",
						HeaderName: "Authorization",
						SecretFile: "/etc/cellglen/secrets/secret-marker-xyz",
					}},
				}
			},
		},
		{
			name:     "raw IP origin rejected for transparent SNI",
			wantRole: "node",
			mutate: func(df *deploymentFixture) {
				df.nodes[0].EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{{
						Name:       "raw-ip",
						Origin:     "https://127.0.0.1:8443",
						HeaderName: "Authorization",
						SecretFile: "/etc/cellglen/secrets/secret-marker-xyz",
					}},
				}
			},
		},
		{
			name:     "duplicate origin host and port",
			wantRole: "node",
			mutate: func(df *deploymentFixture) {
				df.nodes[0].EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{
						{
							Name:       "openai-a",
							Origin:     "https://api.openai.com",
							HeaderName: "Authorization",
							SecretFile: "/etc/cellglen/secrets/secret-marker-a",
						},
						{
							Name:       "openai-b",
							Origin:     "https://API.OPENAI.COM:443",
							HeaderName: "Authorization",
							SecretFile: "/etc/cellglen/secrets/secret-marker-b",
						},
					},
				}
			},
		},
		{
			name:     "relative secretFile",
			wantRole: "node",
			mutate: func(df *deploymentFixture) {
				df.nodes[0].EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{{
						Name:       "openai",
						Origin:     "https://api.openai.com",
						HeaderName: "Authorization",
						SecretFile: "relative/secret-marker-xyz",
					}},
				}
			},
		},
		{
			name:     "metadata allowedPrivateCIDRs",
			wantRole: "node",
			mutate: func(df *deploymentFixture) {
				df.nodes[0].EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{{
						Name:                 "meta",
						Origin:               "https://api.example.com",
						HeaderName:           "Authorization",
						SecretFile:           "/etc/cellglen/secrets/secret-marker-xyz",
						AllowPrivateUpstream: true,
						AllowedPrivateCIDRs:  []netip.Prefix{netip.MustParsePrefix("169.254.169.254/32")},
					}},
				}
			},
		},
		{
			name:     "remote controller top-level egressBroker",
			wantRole: "controller",
			mutate: func(df *deploymentFixture) {
				df.controller.EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{{
						Name:       "openai",
						Origin:     "https://api.openai.com",
						HeaderName: "Authorization",
						SecretFile: "/etc/cellglen/secrets/secret-marker-xyz",
					}},
				}
			},
		},
		{
			name:     "secretFile aliases node stateDir",
			wantRole: "node",
			mutate: func(df *deploymentFixture) {
				df.nodes[0].EgressBroker = &egressbroker.Config{
					Routes: []egressbroker.CredentialRouteConfig{{
						Name:       "openai",
						Origin:     "https://api.openai.com",
						HeaderName: "Authorization",
						SecretFile: df.nodes[0].StateDir,
					}},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			df := fixture(t)
			tc.mutate(&df)
			res := checkFixture(t, df)
			out, _ := json.Marshal(res)
			if res.OK || len(res.Problems) == 0 {
				t.Fatalf("invalid egressBroker accepted: %+v", res)
			}
			if res.Problems[0].Role != tc.wantRole {
				t.Fatalf("expected problem role %q, got %+v", tc.wantRole, res.Problems)
			}
			if strings.Contains(string(out), "secret-marker-xyz") || strings.Contains(string(out), df.nodes[0].StateDir) {
				t.Fatalf("deploymentcheck output leaked private path: %s", out)
			}
		})
	}
	var _ deploymentcheck.Result = result
}

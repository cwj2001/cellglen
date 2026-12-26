package server

import (
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/egressbroker"
)

func TestNetworkRulesTrackWinningCredentialHeaders(t *testing.T) {
	ctx := t.Context()
	vault, err := openSecretVault(ctx, Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	if _, err := vault.Create(ctx, "key", []byte("example-value"), nil); err != nil {
		t.Fatal(err)
	}
	s := sandboxGateway{secrets: vault}
	rules, err := parseNetworkRulesObject([]byte(`{
		"api.example.com":[
			{"transform":{"headers":{"X-From-Vault":"${e2b.secrets.key}","X-Overwritten":"${e2b.secrets.key}","X-Next":"true","Accept":"application/json","X-Flag":"1","Authorization":"Bearer literal-example","X-Api-Key":"example-one","X-Auth-Token":"example-two","Proxy-Authorization":"Basic example","Cookie":"id=example","Api-Key":"example-three"}}},
			{"transform":{"headers":{"x-overwritten":"json","x-next":"Value ${e2b.secrets.key}"}}}
		],
		"plain.example.com":[{"transform":{"headers":{"X-Flag":"true"}}}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	routes, err := s.resolveNetworkRules(ctx, rules)
	if err != nil {
		t.Fatal(err)
	}
	defer egressbroker.ClearDynamicRoutes(routes)
	want := []string{"api-key", "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "x-from-vault", "x-next"}
	if len(routes) != 2 || !slices.Equal(routes[0].SecretHeaders, want) || string(routes[0].Headers["x-next"]) != "Value example-value" || string(routes[0].Headers["x-overwritten"]) != "json" {
		t.Fatal("vault and literal credential metadata did not follow last-rule-wins semantics")
	}
	if routes[1].SecretHeaders == nil || len(routes[1].SecretHeaders) != 0 {
		t.Fatal("literal application headers mistaken for legacy credentials")
	}
}

package nodeagent

import (
	"bytes"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"slices"
	"testing"
	"time"
)

func sameTestPorts(a, b core.Instance) bool { return slices.Equal(a.Ports, b.Ports) }
func testEnvdPort(i core.Instance) int      { port, _ := i.HostPort(core.EnvdPort); return port }
func fixtureJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	mustOK(t, err)
	return raw
}

func TestCurrentCodecCanonicalAuthenticationAndHistoricalRejection(t *testing.T) {
	i := core.Instance{ID: "current", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 12345}}, AccessToken: "private", CreatedAt: time.Unix(1, 0).UTC(), Owner: core.ExecutionOwner{NodeID: "node", Incarnation: "inc", Generation: 1}}
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	mustOK(t, err)
	i.Egress = policy
	raw := fixtureJSON(t, instanceWire(i))
	var decoded instanceDTO
	mustOK(t, json.Unmarshal(raw, &decoded))
	if !sameTestPorts(i, decoded.core()) || !bytes.Equal(raw, fixtureJSON(t, decoded)) {
		t.Fatal("current instance bytes or allocation changed")
	}
	q := command{Key: "create:current", Operation: "create", Create: &CreateRequest{ID: i.ID, TimeoutSeconds: 10}}
	intent := fixtureJSON(t, q)
	accepted, ok := acceptedCommand(intent, digestPayload(intent), q)
	if !ok || digest(accepted) != digestPayload(intent) {
		t.Fatal("current accepted intent did not authenticate")
	}
	noncanonical := append([]byte(" "), intent...)
	if _, ok := acceptedCommand(noncanonical, digestPayload(noncanonical), q); ok {
		t.Fatal("noncanonical accepted intent authenticated")
	}
	for _, format := range []string{"", `"format":0`, `"format":1`, `"format":2`, `"format":4`} {
		for _, value := range []any{&instanceDTO{}, &command{}, &response{}, &forkDTO{}} {
			if json.Unmarshal([]byte("{"+format+"}"), value) == nil {
				t.Fatalf("historical or future codec accepted: %s %T", format, value)
			}
		}
	}
	if json.Unmarshal([]byte(`{"format":3,"operation":"create","unknown":true}`), &q) == nil {
		t.Fatal("unknown command field accepted")
	}
}

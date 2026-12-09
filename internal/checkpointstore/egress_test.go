package checkpointstore

import (
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"testing"
)

func TestForkSpecEgressVersionFence(t *testing.T) {
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	spec := forkSpec()
	spec.Version, spec.GuestPorts, spec.Egress = 4, []int{core.EnvdPort}, &policy
	encoded, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ForkSpec
	if err := json.Unmarshal(encoded, &decoded); err != nil || decoded.Egress == nil || decoded.Egress.Digest != policy.Digest {
		t.Fatalf("capture round trip: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"2", "3"} {
		fields["version"] = json.RawMessage(version)
		invalid, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(invalid, &decoded) == nil {
			t.Fatal("historical schema accepted an invented egress grant")
		}
	}
	fields["version"] = json.RawMessage("4")
	delete(fields, "egress")
	invalid, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(invalid, &decoded) == nil {
		t.Fatal("v4 without captured policy accepted")
	}
}

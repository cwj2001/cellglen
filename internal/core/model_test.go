package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/qos"
)

func TestPublicRecordsNeverSerializeExecutionOwner(t *testing.T) {
	owner := ExecutionOwner{NodeID: "private-node", Incarnation: "private-incarnation", Generation: 7}
	for _, record := range []any{
		Instance{ID: "sandbox", StorageBindingID: "private-binding", Owner: owner, Ports: []PortMapping{{GuestPort: EnvdPort, HostPort: 55123}}, AccessToken: "private-token", EnvVars: map[string]string{"PRIVATE": "private-value"}, QoS: &qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{OpsPerSec: 55123}}},
		Snapshot{ID: "snapshot", StorageBindingID: "private-binding", Owner: owner, EngineRef: "private-ref", AccessToken: "private-token", Endpoint: "private-endpoint", Bucket: "private-bucket"},
	} {
		data, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "private-") || strings.Contains(string(data), "55123") || strings.Contains(string(data), "owner") {
			t.Fatalf("public record disclosed private routing or runtime state: %s", data)
		}
	}
	data, err := json.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ExecutionOwner
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded != owner {
		t.Fatalf("explicit internal owner DTO lost fence: %+v", decoded)
	}
}

func TestRawURLRemainsNodeLocalForRemoteOwner(t *testing.T) {
	instance := Instance{Ports: []PortMapping{{GuestPort: EnvdPort, HostPort: 55123}}, Owner: ExecutionOwner{NodeID: "remote", Incarnation: "inc", Generation: 1}}
	if got := instance.RawURL(); got != "http://127.0.0.1:55123" {
		t.Fatalf("raw guest endpoint is not node local: %q", got)
	}
}

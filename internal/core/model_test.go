package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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

func TestTerminalExitEvidence(t *testing.T) {
	at := time.Unix(1, 0).UTC()
	for _, tc := range []struct {
		exit  VMExit
		valid bool
	}{
		{VMExit{Timestamp: at, Reason: "oom_killed", OOMKilled: true, Signal: 9}, true},
		{VMExit{Timestamp: at, Reason: "oom_killed", Signal: 9}, false},
		{VMExit{Timestamp: at, Reason: "exited", ExitCode: new(0)}, true},
		{VMExit{Timestamp: at, Reason: "exited", ExitCode: new(256)}, false},
		{VMExit{Timestamp: at, Reason: "signaled", Signal: 9, ExitCode: new(0)}, false},
		{VMExit{Timestamp: at, Reason: "signaled", Signal: 64}, true},
		{VMExit{Timestamp: at, Reason: "stopped"}, true},
		{VMExit{Timestamp: at, Reason: "process_missing"}, false},
		{VMExit{Reason: "stopped"}, false},
	} {
		if tc.exit.Valid() != tc.valid {
			t.Errorf("exit %+v: want valid=%t", tc.exit, tc.valid)
		}
	}
}

func TestRawURLRemainsNodeLocalForRemoteOwner(t *testing.T) {
	instance := Instance{Ports: []PortMapping{{GuestPort: EnvdPort, HostPort: 55123}}, Owner: ExecutionOwner{NodeID: "remote", Incarnation: "inc", Generation: 1}}
	if got := instance.RawURL(); got != "http://127.0.0.1:55123" {
		t.Fatalf("raw guest endpoint is not node local: %q", got)
	}
}

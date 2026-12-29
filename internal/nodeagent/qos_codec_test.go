package nodeagent

import (
	"encoding/json"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestQoSLegacyNilOverrideWitnesses(t *testing.T) {
	const owner = `{"nodeId":"","incarnation":"","generation":0}`
	const egress = `{"version":0,"protectionVersion":0,"compilerVersion":0,"request":{},"effective":null,"dns":null,"infrastructure":null,"protectedAllow":null,"ipv6":false,"ceilingDigest":"","digest":""}`
	const binding = `{"format":3,"egress":` + egress + `,"id":"legacy","storageBindingId":"","templateId":"","ports":null,"accessToken":"","cpuCount":0,"memoryMB":0,"diskSizeMB":0,"createdAt":"0001-01-01T00:00:00Z","expiresAt":"0001-01-01T00:00:00Z","metadata":null,"envVars":null,"owner":` + owner + `,"state":""}`
	const intent = `{"format":3,"key":"create:legacy","operation":"create","create":{"egress":{},"id":"legacy","storageBindingId":"","templateId":"","timeoutSeconds":60}}`
	const fork = `{"format":3,"source":` + binding + `,"guestPorts":[49983]}`
	const result = `{"format":3,"owner":` + owner + `,"instance":` + binding + `}`
	instance := instanceWire(core.Instance{ID: "legacy"})
	request := command{Key: "create:legacy", Operation: "create", Create: &CreateRequest{ID: "legacy", TimeoutSeconds: 60}}
	for _, record := range []struct {
		name, old      string
		fresh, decoded any
	}{
		{"binding", binding, instance, &instanceDTO{}},
		{"intent", intent, request, &command{}},
		{"fork", fork, forkWire(instance.core(), []int{core.EnvdPort}), &forkDTO{}},
		{"result", result, response{Instance: &instance}, &response{}},
	} {
		t.Run(record.name, func(t *testing.T) {
			if got := string(fixtureJSON(t, record.fresh)); got != record.old {
				t.Fatalf("nil override changed prior wire bytes:\n got %s\nwant %s", got, record.old)
			}
			mustOK(t, json.Unmarshal([]byte(record.old), record.decoded))
			if got := string(fixtureJSON(t, record.decoded)); got != record.old {
				t.Fatalf("legacy witness changed on decode/re-encode: %s", got)
			}
		})
	}
	if _, ok := acceptedCommand([]byte(intent), digestPayload([]byte(intent)), request); !ok {
		t.Fatal("legacy create intent no longer authenticates")
	}
}

func TestQoSPrivateObjectsRejectMalformedOverrides(t *testing.T) {
	for _, tc := range []struct{ name, field string }{
		{"null", `"qos":null`},
		{"alias", `"QoS":{"driveRateLimit":{"bytesPerSec":1048576}}`},
		{"duplicate", `"qos":{"driveRateLimit":{"bytesPerSec":1048576}},"qos":{"driveRateLimit":{"bytesPerSec":2097152}}`},
		{"nested null", `"qos":{"driveRateLimit":null}`},
		{"scalar null", `"qos":{"driveRateLimit":{"bytesPerSec":null}}`},
		{"nested duplicate", `"qos":{"driveRateLimit":{"bytesPerSec":1048576,"bytesPerSec":2097152}}`},
		{"nested unknown", `"qos":{"driveRateLimit":{"bytsPerSec":1}}`},
		{"unknown", `"qos":{"driveLimit":{"bytesPerSec":1}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := `{"format":3,"id":"example",` + tc.field + `}`
			for _, record := range []struct {
				wire string
				out  any
			}{
				{`{"format":3,"operation":"create","create":{` + tc.field + `}}`, &command{}},
				{`{"format":3,"operation":"createResult","createResult":{"expected":{` + tc.field + `}}}`, &command{}},
				{binding, &instanceDTO{}},
				{`{"format":3,"source":` + binding + `,"guestPorts":[49983]}`, &forkDTO{}},
				{`{"format":3,"instance":` + binding + `}`, &response{}},
				{`{"format":3,"instance":` + binding + `}`, &peerResponse{}},
			} {
				if err := json.Unmarshal([]byte(record.wire), record.out); err == nil {
					t.Fatalf("%T accepted %s", record.out, record.wire)
				}
			}
		})
	}
	var explicitZero instanceDTO
	mustOK(t, json.Unmarshal([]byte(`{"format":3,"id":"example","qos":{"driveRateLimit":{"bytesPerSec":0}}}`), &explicitZero))
	requireRawQoS(t, explicitZero.QoS, 0)
	noOverride := explicitZero.core()
	noOverride.QoS = nil
	if sameInstanceIdentity(noOverride, explicitZero.core()) {
		t.Fatal("explicit zero was collapsed into the historical nil override")
	}
}

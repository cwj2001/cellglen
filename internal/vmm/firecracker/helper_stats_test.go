package firecracker

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestReadHelperStatsProtocol(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, tc := range []struct {
		name, output, rpcError string
		want                   HelperStats
	}{
		{
			name:   "aggregate payload",
			output: `{"warmPoolDepth":2,"warmPoolHits":10,"warmPoolMisses":3,"prepare":13,"prepareErrors":1,"teardown":6,"teardownErrors":2,"netUpdate":9,"activeSlots":7}`,
			want:   HelperStats{WarmPoolDepth: 2, WarmPoolHits: 10, WarmPoolMisses: 3, Prepare: 13, PrepareErrors: 1, Teardown: 6, TeardownErrors: 2, NetUpdate: 9, ActiveSlots: 7},
		},
		{name: "old daemon", rpcError: `unknown verb "stats"`},
		{name: "extra field", output: `{"activeSlots":2,"sandboxID":"private"}`},
		{name: "not an object", output: `null`},
		{name: "extra document", output: `{"activeSlots":2}{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock, _ := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				if req.Verb != "stats" || len(req.Args) != 0 || len(input) != 0 {
					t.Errorf("stats request = %+v, payload = %q", req, input)
				}
				return mockRPCResult{resp: HelperRPCResponse{OK: tc.rpcError == "", Error: tc.rpcError}, output: []byte(tc.output)}
			})
			t.Setenv(HelperDaemonSocketEnv, sock)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			got, ok, err := ReadHelperStats(ctx, "/usr/local/bin/vmm-helper")
			wantOK := tc.want != (HelperStats{})
			if ok != wantOK || (err == nil) != wantOK || got != tc.want {
				t.Fatalf("stats = %+v, ok=%t, err=%v; want %+v, ok=%t", got, ok, err, tc.want, wantOK)
			}
		})
	}
}

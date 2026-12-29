package egress

import (
	"reflect"
	"testing"
)

func TestClampConnLimit(t *testing.T) {
	parent := &ConnLimit{MaxConcurrentConns: 80, NewConnsPerSecond: 200, NewConnsBurst: 4}
	for _, tc := range []struct {
		name               string
		ceiling, req, want *ConnLimit
	}{
		{"uncapped", nil, nil, nil},
		{"inherit", parent, &ConnLimit{}, parent},
		{"independent count", parent, &ConnLimit{MaxConcurrentConns: 16}, &ConnLimit{16, 200, 4}},
		{"derived below 32 ceiling", parent, &ConnLimit{NewConnsPerSecond: 1}, &ConnLimit{80, 1, 4}},
		{"explicit tighter burst", parent, &ConnLimit{NewConnsPerSecond: 100, NewConnsBurst: 1}, &ConnLimit{80, 100, 1}},
		{"tightened after admission", parent, &ConnLimit{100, 201, 20}, parent},
		{"normalized parent", &ConnLimit{NewConnsPerSecond: 50}, &ConnLimit{0, 20, 150}, &ConnLimit{0, 20, 100}},
		{"derived child", &ConnLimit{NewConnsPerSecond: 50}, &ConnLimit{NewConnsPerSecond: 20}, &ConnLimit{0, 20, 40}},
		{"rate only", nil, &ConnLimit{NewConnsPerSecond: 1}, &ConnLimit{0, 1, 32}},
		{"max rate", nil, &ConnLimit{NewConnsPerSecond: 10000}, &ConnLimit{0, 10000, 20000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ClampConnLimit(tc.ceiling, tc.req)
			if !reflect.DeepEqual(got, tc.want) || got != nil && (got == tc.ceiling || got == tc.req) {
				t.Fatalf("clamp = %+v, want independent %+v", got, tc.want)
			}
		})
	}
}

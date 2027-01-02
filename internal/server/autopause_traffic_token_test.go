package server

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestAutoPausePreWakeAuthenticatesTrafficToken(t *testing.T) {
	const id, app = "sandbox", 49999
	master := strings.Repeat("k", 48)
	traffic := guestproxy.DeriveTrafficAccessToken(master, id)
	wrongTraffic := guestproxy.DeriveTrafficAccessToken(master, "different-sandbox")
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	for _, tc := range []struct {
		name, token, traffic string
		port, want           int
	}{
		{"traffic alone", "", traffic, app, 0},
		{"both valid", master, traffic, app, 0},
		{"both present but wrong traffic", master, wrongTraffic, app, 401},
		{"both present but wrong master", strings.Repeat("z", len(master)), traffic, app, 401},
		{"bad traffic cannot wake public app", "", wrongTraffic, app, 401},
		{"traffic cannot wake via envd", master, traffic, core.EnvdPort, 401},
		{"traffic cannot wake via unexposed port", "", traffic, app + 1, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := core.Instance{ID: id, AccessToken: master, Owner: owner, State: "paused", AutoPause: true, AutoPauseTimeoutSeconds: 30,
				Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 18081}, {GuestPort: app, HostPort: 18080}}}
			p := &wakeProbeService{instance: i, status: http.StatusGone, started: make(chan struct{}), release: make(chan struct{})}
			close(p.release)
			node := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")}}
			gateway := &sandboxGateway{cfg: Config{PublicAppPorts: []int{app}}, wakeBaseCtx: t.Context()}
			ctx := guestproxy.WithTrafficTokenAuth(t.Context(), tc.traffic)
			target, _, err := gateway.wakeableDataTarget(node).DataTarget(ctx, id, tc.token, tc.port)
			if tc.want == 0 {
				if err != nil || target.Host != "guest" || p.resumes != 1 {
					t.Fatalf("authorized request did not resume exactly once: resumes = %d, err = %v", p.resumes, err)
				}
				return
			}
			var problem *guestproxy.Error
			if !errors.As(err, &problem) || problem.Status != tc.want || p.resumes != 0 {
				t.Fatalf("unauthorized request: err = %v, want %d; resumes = %d", err, tc.want, p.resumes)
			}
		})
	}
}

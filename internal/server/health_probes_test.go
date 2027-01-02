package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestHealthProbePostgresAndStaticStability(t *testing.T) {
	d := newExecutionRouter(time.Minute)
	n := &executionNode{seen: time.Now(), draining: true}
	d.byID["a"] = n
	var calls int
	pgErr := errors.New("postgres://private:password@db/internal")
	p := healthProbes{nodes: d.readiness, pg: func(ctx context.Context) error {
		calls++
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("unbounded database ping")
		}
		return pgErr
	}}
	check := func(query string, code int, reason string, checks map[string]bool, pings int) {
		t.Helper()
		w := httptest.NewRecorder()
		p.ready(w, httptest.NewRequest(http.MethodGet, "/readyz"+query, nil))
		var status struct {
			readinessStatus
			Checks map[string]bool `json:"checks"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if w.Code != code || status.Ready != (code == 200) || status.Admitting || status.Reason != reason ||
			!maps.Equal(status.Checks, checks) || calls != pings || strings.Contains(w.Body.String(), "password") {
			t.Fatalf("%s: status %d %s (pings=%d)", query, w.Code, w.Body, calls)
		}
	}
	check("?verbose", 503, "pg_unavailable", map[string]bool{"nodes": true, "pg": false}, 1)
	check("?exclude=pg", 200, "", nil, 1)
	check("?verbose&exclude=pg", 200, "", map[string]bool{"nodes": true}, 1)
	pgErr = nil
	check("?verbose", 200, "", map[string]bool{"nodes": true, "pg": true}, 2)
	n.seen = time.Now().Add(-2 * d.lease)
	check("?exclude=nodes&exclude=pg&verbose", 503, "no_eligible_nodes", map[string]bool{"nodes": false}, 2)
	n.policyDirectoryInvalid = true
	check("", 503, "configuration_superseded", nil, 3)
}

func TestShutdownWithdrawsOnlyReadiness(t *testing.T) {
	s := &Server{sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)}}
	s.router.byID["a"] = &executionNode{seen: time.Now()}
	routes := s.routes()
	probes := s.WithHealthProbes(routes)
	check := func(h http.Handler, path string, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != code {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body)
		}
		if code == 503 {
			var status readinessStatus
			if json.Unmarshal(w.Body.Bytes(), &status) != nil || status.Ready || status.Admitting || status.Reason != "shutting_down" {
				t.Fatalf("incorrect shutdown readiness: %s", w.Body)
			}
		}
	}
	check(probes, "/readyz", 200)
	s.BeginShutdown()
	check(routes, "/readyz", 503)
	check(probes, "/readyz?verbose&exclude=pg", 503)
	check(probes, "/healthz", 204)
	check(probes, "/livez", 200)
}

type shutdownTestService struct {
	nodeagent.Service
	close func() error
}

func (s shutdownTestService) Close() error { return s.close() }

type shutdownTestResources func() error

func (f shutdownTestResources) Close() error { return f() }

func TestControllerShutdownSurfacesEmbeddedStandbyDrainError(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := openClusterPolicy(ctx, Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	router := newExecutionRouter(time.Minute)
	routeCtx, revokeRoute := context.WithCancel(t.Context())
	defer revokeRoute()
	var drains, releases int
	router.byID["local"] = &executionNode{
		config:      core.NodeConfig{ID: "local"},
		revokeRoute: revokeRoute,
		service: shutdownTestService{close: func() error {
			drains++
			if routeCtx.Err() == nil {
				t.Error("execution route remained live during the drain")
			}
			return worker.ErrStandbyRetirementRetry
		}},
	}
	done := make(chan struct{})
	close(done)
	app := &Server{
		sandboxGateway: &sandboxGateway{router: router},
		policy:         policy,
		cancel:         cancel,
		observeDone:    done,
		localResources: shutdownTestResources(func() error {
			releases++
			if drains != 1 {
				t.Error("physical resource authority closed before the node drain")
			}
			return nil
		}),
	}
	for range 2 {
		if err := app.Close(); !errors.Is(err, worker.ErrStandbyRetirementRetry) {
			t.Fatalf("controller lost the node's standby drain failure: %v", err)
		}
	}
	if drains != 1 || releases != 1 {
		t.Fatalf("shutdown ran more than once: drains=%d releases=%d", drains, releases)
	}
}

type startupTestService struct {
	shutdownTestService
	info nodeagent.NodeInfo
	err  error
}

func (s startupTestService) Info(context.Context) (nodeagent.NodeInfo, error) { return s.info, s.err }
func (startupTestService) ApplyPolicy(context.Context, nodeagent.NodePolicy) error {
	return nil
}

func TestControllerStartupRollbackPreservesInitializationAndCloseFailures(t *testing.T) {
	for _, installed := range []bool{false, true} {
		name := "before_install"
		if installed {
			name = "after_install"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			cfg := Config{DataDir: dir, ClusterID: "startup-test", TemplateID: "base",
				PortMin: 41000, PortMax: 41000, MaxInstances: 1, MaxSnapshots: 1,
				Worker: worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1}}
			policy, err := openClusterPolicy(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			nodeCloseErr := errors.New("sensitive native retirement details")
			resourcesCloseErr := errors.New("sensitive resource release details")
			var nodeCloses, resourceCloses int
			s := &Server{
				sandboxGateway: &sandboxGateway{cfg: cfg},
				policy:         policy,
				localResources: shutdownTestResources(func() error {
					resourceCloses++
					if nodeCloses != 1 {
						t.Errorf("released physical resources after %d service closes, want 1", nodeCloses)
					}
					return resourcesCloseErr
				}),
			}
			if err := s.configureLocalDirectory(t.Context()); err != nil {
				_ = policy.Close()
				t.Fatal(err)
			}
			node, err := policy.db.Node(t.Context(), "local")
			if err != nil {
				_ = policy.Close()
				t.Fatal(err)
			}
			const incarnation = "boot-1"
			service := startupTestService{
				shutdownTestService: shutdownTestService{close: func() error {
					nodeCloses++
					return nodeCloseErr
				}},
				info: nodeagent.NodeInfo{
					Owner:        core.ExecutionOwner{NodeID: node.ID, Incarnation: incarnation, Generation: 1},
					RouteTag:     core.ExecutionRouteTag(node.ID, incarnation, cfg.ClusterID),
					PoolIdentity: "pool", NativeHomeIdentity: "home", PortMin: node.PortMin, PortMax: node.PortMax,
					Heartbeat: core.NodeHeartbeat{ID: node.ID, Incarnation: incarnation, TemplateID: node.TemplateID,
						CPUCount: node.CPUCount, MemoryMB: node.MemoryMB, DiskSizeMB: node.DiskSizeMB},
				},
			}
			startupErr := errors.New("start checkpoint GC: lease store unavailable")
			if !installed {
				service.err = errors.New("sensitive node probe details")
			}
			err = withStartupQueryTimeout(t.Context(), func(ctx context.Context) error {
				return s.installStartupExecution(ctx, node.NodeConfig, node.Incarnation, service)
			})
			if installed {
				if err != nil || nodeCloses != 0 {
					_ = s.rollbackStartup(startupErr, nil)
					t.Fatalf("installation failed or closed the service prematurely: %v; closes=%d", err, nodeCloses)
				}
				err = startupErr
			} else if !errors.Is(err, nodeCloseErr) {
				_ = s.rollbackStartup(startupErr, nil)
				t.Fatalf("startup query lost the uninstalled service's close failure: %v", err)
			}

			err = s.rollbackStartup(err, nil)
			if !errors.Is(err, nodeCloseErr) || !errors.Is(err, resourcesCloseErr) || installed && !errors.Is(err, startupErr) {
				t.Fatalf("startup rollback lost an error cause: %v", err)
			}
			startupMessage := startupErr.Error()
			if !installed {
				startupMessage = "uninitialized node identity unavailable"
			}
			if got, want := err.Error(), startupMessage+"\ncontroller startup rollback did not complete cleanly"; got != want {
				t.Fatalf("wrong startup diagnostic:\ngot  %q\nwant %q", got, want)
			}
			if nodeCloses != 1 || resourceCloses != 1 {
				t.Fatalf("startup rollback: service closed %d times, physical resources closed %d times", nodeCloses, resourceCloses)
			}
		})
	}
}

func TestHealthProbeRechecksReadinessAfterPing(t *testing.T) {
	for _, tc := range []struct {
		reason   string
		withdraw func(*Server)
	}{
		{"shutting_down", (*Server).BeginShutdown},
		{"tcp_listener_failed", func(s *Server) { s.reportFatalTCPListener(errors.New("accept failure")) }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &Server{sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)}}
				s.router.byID["a"] = &executionNode{seen: time.Now()}
				resume := make(chan struct{})
				release := sync.OnceFunc(func() { close(resume) })
				defer release()
				var pings atomic.Int32
				p := healthProbes{nodes: s.readiness, pg: func(context.Context) error {
					if pings.Add(1) == 1 {
						<-resume
					}
					return nil
				}}
				check := func(w *httptest.ResponseRecorder) {
					t.Helper()
					var status readinessStatus
					if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil ||
						w.Code != http.StatusServiceUnavailable || status.Ready || status.Admitting || status.Reason != tc.reason {
						t.Fatalf("withdrawn readiness = %d %s, want %s", w.Code, w.Body, tc.reason)
					}
				}
				probe := func(w *httptest.ResponseRecorder) {
					p.ready(w, httptest.NewRequest(http.MethodGet, "/readyz?verbose", nil))
				}
				inFlight := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					probe(inFlight)
				}()
				synctest.Wait()
				if pings.Load() != 1 {
					t.Fatal("healthy probe did not enter the database ping")
				}
				tc.withdraw(s)
				next := httptest.NewRecorder()
				probe(next)
				check(next)
				if got := pings.Load(); got != 1 {
					t.Fatalf("withdrawn readiness pinged the database: %d pings", got)
				}
				release()
				<-done
				check(inFlight)
			})
		})
	}
}

// Let TLS cancellation close the socket, but hold the read open to model a
// client goroutine that has not finished unwinding yet.
type pendingTLSRead struct {
	net.Conn
	release <-chan struct{}
	entered chan<- struct{}
}

func (c pendingTLSRead) Read([]byte) (int, error) {
	close(c.entered)
	<-c.release
	return 0, io.EOF
}

type tcpFailureListener func() (net.Conn, error)

func (l tcpFailureListener) Accept() (net.Conn, error) { return l() }
func (tcpFailureListener) Close() error                { return nil }
func (tcpFailureListener) Addr() net.Addr              { return &net.TCPAddr{} }

func TestTCPTLSListenerReportsFailureBeforeClientsExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{
			sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)},
			fatalErr:       make(chan error, 1),
		}
		s.router.byID["a"] = &executionNode{seen: time.Now()}
		server, peer := net.Pipe()
		defer peer.Close()
		defer server.Close()
		reading, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		accepts := 0
		l := tcpFailureListener(func() (net.Conn, error) {
			accepts++
			if accepts == 1 {
				return pendingTLSRead{Conn: server, entered: reading, release: resume}, nil
			}
			<-reading
			return nil, net.ErrClosed
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.runTCPTLSListener(t.Context(), l, tcpTLSConfig{domain: "tcp.example", cert: new(core.CertReloader)})
		}()
		synctest.Wait()
		select {
		case err := <-s.FatalErr():
			if err == nil || err.Error() != "gateway TCP TLS listener stopped" {
				t.Fatalf("unexpected terminal error: %v", err)
			}
		default:
			t.Fatal("listener did not report the fatal error with an outstanding client")
		}
		select {
		case <-done:
			t.Fatal("listener returned before its accepted client exited")
		default:
		}

		w := httptest.NewRecorder()
		s.readyz(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		var status readinessStatus
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil ||
			w.Code != http.StatusServiceUnavailable || status.Ready || status.Admitting || status.Reason != "tcp_listener_failed" {
			t.Fatalf("failed listener readiness = %d %s", w.Code, w.Body)
		}
		s.BeginShutdown()
		if status := s.readiness(); status.Reason != "shutting_down" {
			t.Fatalf("shutdown must take priority over listener failure: %+v", status)
		}

		release()
		<-done
		select {
		case err := <-s.FatalErr():
			t.Fatalf("listener returned a duplicate fatal error: %v", err)
		default:
		}
	})
}

func TestTCPTLSListenerReportsReturnErrorUnlessCanceled(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		s := &Server{sandboxGateway: &sandboxGateway{}, fatalErr: make(chan error, 1)}
		ctx, cancel := context.WithCancel(t.Context())
		if canceled {
			cancel()
		}
		l := tcpFailureListener(func() (net.Conn, error) {
			t.Fatal("listener accepted before validating its configuration")
			return nil, net.ErrClosed
		})
		s.runTCPTLSListener(ctx, l, tcpTLSConfig{domain: "tcp.example"})
		cancel()
		select {
		case err := <-s.FatalErr():
			if canceled || err == nil || err.Error() != "invalid TCP TLS listener configuration" {
				t.Fatalf("canceled=%v: unexpected listener error: %v", canceled, err)
			}
		default:
			if !canceled {
				t.Fatal("configuration failure was not reported")
			}
		}
	}
}

func TestHealthProbeLivenessAndGuestRouting(t *testing.T) {
	s := &Server{sandboxGateway: &sandboxGateway{router: newExecutionRouter(time.Minute)}}
	h := s.WithHealthProbes(http.NotFoundHandler())
	for _, test := range []struct {
		method, path string
		guest        bool
		code         int
		want         string
	}{
		{"GET", "/livez", false, 200, "ok\n"},
		{"GET", "/livez?verbose", false, 200, `"process":true`},
		{"GET", "/readyz?verbose", false, 503, `"checks":{"nodes":false}`},
		{"GET", "/readyz?exclude=pg", true, 404, ""},
		{"GET", "/livez", true, 404, ""},
		{"POST", "/livez", false, 404, ""},
		{"GET", "/%6civez", false, 404, ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(test.method, test.path, nil)
		if test.guest {
			r.Header.Set("E2b-Sandbox-Id", "sandbox")
		}
		h.ServeHTTP(w, r)
		if w.Code != test.code || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("%+v: %d %s", test, w.Code, w.Body)
		}
	}
}

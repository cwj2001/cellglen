package datagateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var gatewayMethods = [...]string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
	http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace, "OTHER",
}

var gatewayStatusClasses = [...]string{"other", "1xx", "2xx", "3xx", "4xx", "5xx"}
var gatewayDurationBuckets = [...]float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

const (
	forwardHTTP = iota
	forwardHTTPUpgrade
	forwardTLSSNI
)

var gatewayForwardTransports = [...]string{forwardHTTP: "http", forwardHTTPUpgrade: "http_upgrade", forwardTLSSNI: "tls_sni"}

// GatewayMetrics records data-plane traffic with fixed label sets. Its zero
// value is ready for concurrent use. Do not copy it after first use.
type GatewayMetrics struct {
	requests    [len(gatewayMethods)][len(gatewayStatusClasses)]atomic.Uint64
	durations   [len(gatewayDurationBuckets) + 1]atomic.Uint64
	sumNanos    atomic.Uint64
	webSockets  atomic.Int64
	httpTunnels atomic.Int64
	tlsTunnels  atomic.Int64
	tlsOK       atomic.Uint64
	tlsRejected atomic.Uint64
	forward     [len(gatewayForwardTransports)]atomic.Uint64
}

func (m *GatewayMetrics) observeHTTP(method string, status int, elapsed time.Duration) {
	i := slices.Index(gatewayMethods[:], method)
	if i < 0 {
		i = len(gatewayMethods) - 1
	}
	class := status / 100
	if class < 0 || class >= len(gatewayStatusClasses) {
		class = 0
	}
	m.requests[i][class].Add(1)
	bucket, _ := slices.BinarySearch(gatewayDurationBuckets[:], elapsed.Seconds())
	m.durations[bucket].Add(1)
	m.sumNanos.Add(uint64(elapsed))
}

// WritePrometheus emits a Prometheus text format 0.0.4 scrape in one write.
func (m *GatewayMetrics) WritePrometheus(w io.Writer) error {
	var b bytes.Buffer
	b.Grow(6 << 10)
	write := func(parts ...string) {
		for _, part := range parts {
			b.WriteString(part)
		}
	}
	family := func(name, kind, help string) {
		write("# HELP ", name, " ", help, "\n# TYPE ", name, " ", kind, "\n")
	}
	writeUint := func(value uint64) {
		b.Write(strconv.AppendUint(b.AvailableBuffer(), value, 10))
		b.WriteByte('\n')
	}

	const requests = "cellglen_gateway_http_requests_total"
	family(requests, "counter", "Completed HTTP data requests, including refusals.")
	for i, method := range gatewayMethods {
		for j, class := range gatewayStatusClasses {
			write(requests+`{method="`, method, `",status_class="`, class, `"} `)
			writeUint(m.requests[i][j].Load())
		}
	}

	const duration = "cellglen_gateway_http_request_duration_seconds"
	family(duration, "histogram", "HTTP data request lifetime in seconds, including upgraded streams.")
	var count uint64
	for i, bound := range gatewayDurationBuckets {
		count += m.durations[i].Load()
		write(duration+`_bucket{le="`, strconv.FormatFloat(bound, 'g', -1, 64), `"} `)
		writeUint(count)
	}
	count += m.durations[len(gatewayDurationBuckets)].Load()
	write(duration + `_bucket{le="+Inf"} `)
	writeUint(count)
	write(duration+"_sum ", strconv.FormatFloat(float64(m.sumNanos.Load())/1e9, 'g', -1, 64), "\n", duration+"_count ")
	writeUint(count)

	const websockets = "cellglen_gateway_active_websocket_connections"
	family(websockets, "gauge", "Active proxied WebSocket connections.")
	write(websockets + " ")
	writeUint(uint64(m.webSockets.Load()))

	const tcp = "cellglen_gateway_active_tcp_tunnels"
	family(tcp, "gauge", "Active proxied TCP tunnels by ingress transport.")
	write(tcp + `{transport="http_upgrade"} `)
	writeUint(uint64(m.httpTunnels.Load()))
	write(tcp + `{transport="tls_sni"} `)
	writeUint(uint64(m.tlsTunnels.Load()))

	const handshakes = "cellglen_gateway_tls_tcp_handshakes_total"
	family(handshakes, "counter", "TLS-SNI TCP handshakes by result.")
	write(handshakes + `{result="ok"} `)
	writeUint(m.tlsOK.Load())
	write(handshakes + `{result="rejected"} `)
	writeUint(m.tlsRejected.Load())

	const failures = "cellglen_gateway_upstream_forward_errors_total"
	family(failures, "counter", "Upstream HTTP proxy errors and TLS-SNI upstream tunnel setup failures.")
	for i, transport := range gatewayForwardTransports {
		write(failures+`{transport="`, transport, `"} `)
		writeUint(m.forward[i].Load())
	}

	_, err := w.Write(b.Bytes())
	return err
}

func parseMetricsAPIKey(value string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if value == "" {
		return digest, nil
	}
	if len(value) == hex.EncodedLen(len(digest)) {
		if _, err := hex.Decode(digest[:], []byte(value)); err == nil {
			return digest, nil
		}
	}
	return [sha256.Size]byte{}, errors.New("metricsApiKeySha256 must be a SHA256 hex digest")
}

func (m *GatewayMetrics) serveMetrics(w http.ResponseWriter, r *http.Request, key *[sha256.Size]byte) {
	w.Header().Set("Cache-Control", "no-store")
	values := r.Header.Values("X-API-KEY")
	if len(values) == 1 && values[0] != "" {
		digest := sha256.Sum256([]byte(values[0]))
		if subtle.ConstantTimeCompare(digest[:], key[:]) == 1 {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			_ = m.WritePrometheus(w)
			return
		}
	}
	reject(w, http.StatusUnauthorized, "invalid API key")
}

// Keep the original server controls reachable for deadlines, full duplex and
// flushing. Informational headers do not commit the final request status.
type gatewayStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *gatewayStatusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *gatewayStatusWriter) WriteHeader(status int) {
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *gatewayStatusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// ReverseProxy writes the 101 through the hijacked buffer. Observe acquisition
// only after the existing upgrade/revocation wrapper successfully hijacks it.
type gatewayUpgradeWriter struct {
	http.ResponseWriter
	status   *gatewayStatusWriter
	active   *atomic.Int64
	hijacked bool
}

func (w *gatewayUpgradeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *gatewayUpgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.status.status = http.StatusSwitchingProtocols
		w.active.Add(1)
		w.hijacked = true
	}
	return conn, rw, err
}

func (w *gatewayUpgradeWriter) finish() {
	if w.hijacked {
		w.active.Add(-1)
	}
}

type gatewayUpstreamBody struct {
	io.ReadCloser
	ctx    context.Context
	errors *atomic.Uint64
}

func (b *gatewayUpstreamBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && b.ctx.Err() == nil {
		b.errors.Add(1)
	}
	return n, err
}

const maxMetricsTokenBytes = 4 << 10

var errMetricsTokenFile = errors.New("metricsTokenFile must be a readable, owned, regular 0600 single-link file containing one bearer token")

func metricsTokenHash(path string) ([sha256.Size]byte, error) {
	f, err := privateFile(path, maxMetricsTokenBytes)
	if err != nil {
		return [sha256.Size]byte{}, errMetricsTokenFile
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxMetricsTokenBytes+1))
	defer clear(raw)
	token := bytes.TrimSpace(raw)
	if err != nil || len(raw) > maxMetricsTokenBytes || !validMetricsToken(token) {
		return [sha256.Size]byte{}, errMetricsTokenFile
	}
	return sha256.Sum256(token), nil
}

// The bearer grammar allows optional trailing padding, not separators or a
// list of credentials.
func validMetricsToken(token []byte) bool {
	token = bytes.TrimRight(token, "=")
	if len(token) == 0 {
		return false
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func authorizeMetrics(r *http.Request, path string) bool {
	authorization := r.Header.Values("Authorization")
	if _, hasAPIKey := r.Header["X-Api-Key"]; hasAPIKey || len(authorization) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(authorization[0], " ")
	token = strings.TrimLeft(token, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(token) > maxMetricsTokenBytes || !validMetricsToken([]byte(token)) {
		return false
	}
	// Check the live file only at this endpoint. A missing or invalid
	// replacement denies authentication rather than retaining stale authority.
	expected, err := metricsTokenHash(path)
	if err != nil {
		return false
	}
	actual := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(actual[:], expected[:]) == 1
}

func (g *Gateway) serveMetrics(w http.ResponseWriter, r *http.Request, tokenFile string) {
	if !authorizeMetrics(r, tokenFile) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, http.StatusUnauthorized, "invalid metrics credentials")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := g.data.metrics.WritePrometheus(w); err != nil {
		return
	}
	fmt.Fprintf(w, "# HELP cellglen_gateway_routing_nodes Number of nodes in the current gateway routing directory.\n"+
		"# TYPE cellglen_gateway_routing_nodes gauge\ncellglen_gateway_routing_nodes %d\n"+
		"# HELP cellglen_gateway_data_requests_total Public HTTPS requests dispatched to sandbox data routing.\n"+
		"# TYPE cellglen_gateway_data_requests_total counter\ncellglen_gateway_data_requests_total %d\n",
		len(g.currentNodes()), g.dataRequests.Load())
}

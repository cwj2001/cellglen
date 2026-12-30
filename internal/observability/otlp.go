package observability

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	SpanKindInternal = 1
	SpanKindServer   = 2
	StatusOK         = 1
	StatusError      = 2

	defaultOTLPQueueSize     = 4096
	defaultOTLPBatchSize     = 128
	defaultOTLPFlushInterval = 2 * time.Second
	otlpRequestTimeout       = 5 * time.Second
	maxOTLPQueueSize         = 16384
	maxOTLPBatchSize         = 512
	maxOTLPFlushIntervalMs   = 60000

	maxOTLPConfigBytes    = 128 << 10
	maxOTLPCABytes        = 1 << 20
	maxOTLPResponseBytes  = 64 << 10
	maxOTLPHeaderBytes    = 16 << 10
	maxOTLPHeaders        = 32
	maxOTLPNameBytes      = 256
	maxOTLPAttributes     = 16
	maxOTLPAttrKeyBytes   = 64
	maxOTLPAttrValueBytes = 256
)

var (
	errOTLPConfig   = errors.New("invalid OTLP configuration object")
	errOTLPEndpoint = errors.New("invalid OTLP endpoint: expected an HTTP or HTTPS base URL without userinfo, query, or fragment")
	errOTLPHeaders  = errors.New("invalid OTLP headers: expected bounded, distinct, valid HTTP headers without protocol overrides")
	errOTLPResponse = errors.New("invalid OTLP collector response")
)

// OTLPHeaders holds collector request headers. Formatting and direct slog
// attributes redact the entire map, including keys. JSON encoding preserves
// headers for private configuration files.
type OTLPHeaders map[string]string

func (OTLPHeaders) String() string               { return "[REDACTED]" }
func (h OTLPHeaders) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, h.String()) }
func (h OTLPHeaders) LogValue() slog.Value       { return slog.StringValue(h.String()) }

// OTLPConfig enables OTLP/HTTP JSON trace export. Headers and HeadersFile are
// alternatives; HeadersFile contains a JSON object of strings, owned by the
// current user with 0600 or 0400 permissions. Zero limits select defaults.
type OTLPConfig struct {
	Enabled         bool        `json:"enabled,omitempty"`
	Endpoint        string      `json:"endpoint,omitempty"`
	ServiceName     string      `json:"serviceName,omitempty"`
	Headers         OTLPHeaders `json:"headers,omitempty"`
	HeadersFile     string      `json:"headersFile,omitempty"`
	CAFile          string      `json:"caFile,omitempty"`
	QueueSize       int         `json:"queueSize,omitempty"`
	BatchSize       int         `json:"batchSize,omitempty"`
	FlushIntervalMs int         `json:"flushIntervalMs,omitempty"`
}

func (OTLPConfig) String() string               { return "OTLPConfig{[REDACTED]}" }
func (c OTLPConfig) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }
func (c OTLPConfig) LogValue() slog.Value       { return slog.StringValue(c.String()) }

// Telemetry configuration must not echo potential secrets in decoder errors.
// The caller also owns exact key matching, including for custom JSON codecs.
func decodeTelemetryObject(data []byte, errInvalid error, field func(string, *json.Decoder) bool) error {
	if len(data) > maxOTLPConfigBytes {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return errInvalid
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || !field(name, d) {
			return errInvalid
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	return nil
}

// Consume each field at most once. A null scalar is not a request to fall
// back to a default: unbounded retention must be explicitly rejected.
func decodeTelemetryFields(data []byte, invalid error, fields map[string]any) error {
	return decodeTelemetryObject(data, invalid, func(key string, d *json.Decoder) bool {
		field, ok := fields[key]
		if !ok {
			return false
		}
		delete(fields, key)
		var raw json.RawMessage
		return d.Decode(&raw) == nil && !bytes.Equal(raw, []byte("null")) && json.Unmarshal(raw, field) == nil
	})
}

func (c *OTLPConfig) UnmarshalJSON(data []byte) error {
	next := *c
	err := decodeTelemetryFields(data, errOTLPConfig, map[string]any{
		"enabled": &next.Enabled, "endpoint": &next.Endpoint, "serviceName": &next.ServiceName,
		"headers": &next.Headers, "headersFile": &next.HeadersFile, "caFile": &next.CAFile,
		"queueSize": &next.QueueSize, "batchSize": &next.BatchSize, "flushIntervalMs": &next.FlushIntervalMs,
	})
	if err == nil {
		*c = next
	}
	return err
}

func decodeHTTPExportHeaders(data []byte) (OTLPHeaders, error) {
	next := make(OTLPHeaders)
	err := decodeTelemetryObject(data, errOTLPHeaders, func(key string, d *json.Decoder) bool {
		if len(next) == maxOTLPHeaders || !validOTLPHeaderName(key) {
			return false
		}
		if _, exists := next[key]; exists {
			return false
		}
		var value *string
		if d.Decode(&value) != nil || value == nil {
			return false
		}
		next[key] = *value
		return true
	})
	return next, err
}

func (h *OTLPHeaders) UnmarshalJSON(data []byte) error {
	next, err := decodeHTTPExportHeaders(data)
	if err != nil {
		return err
	}
	if _, err := otlpHTTPHeaders(next); err != nil {
		return err
	}
	*h = next
	return nil
}

func validOTLPHeaderName(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for i := range len(key) {
		b := key[i]
		if !('a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b))) {
			return false
		}
	}
	return true
}

func otlpHTTPHeaders(headers OTLPHeaders) (http.Header, error) {
	if len(headers) > maxOTLPHeaders {
		return nil, errOTLPHeaders
	}
	if len(headers) == 0 {
		return nil, nil
	}
	out := make(http.Header, len(headers))
	size := 0
	for key, value := range headers {
		if !validOTLPHeaderName(key) || len(value) > 4096 {
			return nil, errOTLPHeaders
		}
		size += len(key) + len(value)
		if size > maxOTLPHeaderBytes {
			return nil, errOTLPHeaders
		}
		for i := range len(value) {
			b := value[i]
			if b < ' ' && b != '\t' || b == 0x7f {
				return nil, errOTLPHeaders
			}
		}
		key = http.CanonicalHeaderKey(key)
		switch key {
		case "Accept", "Accept-Encoding", "Connection", "Content-Encoding", "Content-Length", "Content-Type", "Expect", "Host", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			return nil, errOTLPHeaders
		}
		if _, exists := out[key]; exists {
			return nil, errOTLPHeaders
		}
		out[key] = []string{value}
	}
	return out, nil
}

func validOTLPService(name string) bool {
	return len(name) <= maxOTLPNameBytes && utf8.ValidString(name) && strings.TrimSpace(name) == name && strings.IndexFunc(name, func(r rune) bool {
		return r < ' ' || r == '\u007f'
	}) == -1
}

func isHTTPExportEndpoint(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func httpExportEndpoint(endpoint, headersFile, caFile string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !isHTTPExportEndpoint(u) {
		return nil, errors.New("expected an HTTP(S) endpoint without userinfo or fragment")
	}
	return u, validateHTTPExportSecurity(u, headersFile != "", headersFile, caFile)
}

// ValidateHTTPExportSecurity validates the endpoint and credential file paths
// without opening files or contacting the endpoint.
func ValidateHTTPExportSecurity(endpoint, headersFile, caFile string) error {
	_, err := httpExportEndpoint(endpoint, headersFile, caFile)
	return err
}

func validateHTTPExportSecurity(endpoint *url.URL, hasHeaders bool, headersFile, caFile string) error {
	if endpoint != nil {
		if endpoint.Scheme == "http" && hasHeaders {
			host := endpoint.Hostname()
			addr, err := netip.ParseAddr(host)
			if !strings.EqualFold(host, "localhost") && (err != nil || !addr.IsLoopback()) {
				return errors.New("export headers require HTTPS or a loopback endpoint")
			}
		}
		if endpoint.Scheme != "https" && caFile != "" {
			return errors.New("export caFile requires an HTTPS endpoint")
		}
	}
	for _, path := range [...]string{headersFile, caFile} {
		if path != "" && (len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0)) {
			return errors.New("export headersFile and caFile must be canonical absolute file paths")
		}
	}
	return nil
}

func (c *OTLPConfig) fields() (*url.URL, http.Header, error) {
	if c == nil {
		return nil, nil, nil
	}
	var endpoint *url.URL
	if c.Enabled || c.Endpoint != "" {
		if len(c.Endpoint) > 2048 || strings.ContainsAny(c.Endpoint, "# \t\r\n") {
			return nil, nil, errOTLPEndpoint
		}
		u, err := url.Parse(c.Endpoint)
		if err != nil || !isHTTPExportEndpoint(u) || u.RawQuery != "" || u.ForceQuery || u.Opaque != "" || strings.HasSuffix(u.Host, ":") {
			return nil, nil, errOTLPEndpoint
		}
		if host := u.Hostname(); strings.ContainsRune(host, ':') || strings.HasPrefix(u.Host, "[") {
			if ip, err := netip.ParseAddr(host); !strings.HasPrefix(u.Host, "[") || err != nil || !ip.Is6() {
				return nil, nil, errOTLPEndpoint
			}
		}
		if port := u.Port(); port != "" {
			if value, err := strconv.ParseUint(port, 10, 16); err != nil || value == 0 {
				return nil, nil, errOTLPEndpoint
			}
		}
		endpoint = u
	}
	if !validOTLPService(c.ServiceName) {
		return nil, nil, errors.New("invalid OTLP serviceName")
	}
	if c.QueueSize < 0 || c.QueueSize > maxOTLPQueueSize || c.BatchSize < 0 || c.BatchSize > maxOTLPBatchSize || c.FlushIntervalMs < 0 || c.FlushIntervalMs > maxOTLPFlushIntervalMs {
		return nil, nil, errors.New("invalid OTLP queueSize, batchSize, or flushIntervalMs")
	}
	if err := validateHTTPExportSecurity(endpoint, c.HeadersFile != "" || len(c.Headers) != 0, c.HeadersFile, c.CAFile); err != nil {
		return nil, nil, err
	}
	if len(c.Headers) != 0 && c.HeadersFile != "" {
		return nil, nil, errors.New("OTLP headers and headersFile are mutually exclusive")
	}
	headers, err := otlpHTTPHeaders(c.Headers)
	return endpoint, headers, err
}

// Validate checks configuration fields without opening files or contacting a collector.
func (c *OTLPConfig) Validate() error {
	_, _, err := c.fields()
	return err
}

// readHTTPExportFile resolves each component without following symlinks and
// checks ownership and permissions on the held descriptors, not path lookups.
func readHTTPExportFile(path string, private bool, limit int64) ([]byte, bool) {
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	var stat syscall.Stat_t
	path = strings.TrimPrefix(path, "/")
	for {
		if syscall.Fstat(fd, &stat) != nil || stat.Uid != 0 && int(stat.Uid) != os.Geteuid() || stat.Mode&0022 != 0 && stat.Mode&syscall.S_ISVTX == 0 {
			syscall.Close(fd)
			return nil, false
		}
		part, rest, directory := strings.Cut(path, "/")
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		if directory {
			flags |= syscall.O_DIRECTORY
		}
		next, openErr := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if openErr != nil {
			return nil, false
		}
		fd = next
		if !directory {
			break
		}
		path = rest
	}
	f := os.NewFile(uintptr(fd), "http-export-config")
	defer f.Close()
	valid := func() bool {
		if syscall.Fstat(fd, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Nlink != 1 || stat.Size > limit {
			return false
		}
		if private {
			mode := stat.Mode & 07777
			return int(stat.Uid) == os.Geteuid() && (mode == 0600 || mode == 0400)
		}
		return (stat.Uid == 0 || int(stat.Uid) == os.Geteuid()) && stat.Mode&0022 == 0
	}
	if !valid() {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	return data, err == nil && int64(len(data)) <= limit && valid()
}

// LoadHTTPExportClient loads the pinned header and trust files and constructs
// a client that neither uses environment proxies nor follows redirects.
// The caller owns the client and should close its idle connections on retirement.
func LoadHTTPExportClient(endpoint, headersFile, caFile string, timeout time.Duration) (*http.Client, http.Header, error) {
	u, err := httpExportEndpoint(endpoint, headersFile, caFile)
	if err != nil {
		return nil, nil, err
	}
	return loadHTTPExportClient(u, headersFile, caFile, timeout)
}

func loadHTTPExportClient(endpoint *url.URL, headersFile, caFile string, timeout time.Duration) (*http.Client, http.Header, error) {
	var headers http.Header
	if headersFile != "" {
		data, ok := readHTTPExportFile(headersFile, true, maxOTLPConfigBytes)
		if !ok {
			return nil, nil, errors.New("export headersFile must be a bounded, owned 0600 or 0400 regular file with no links")
		}
		fromFile, err := decodeHTTPExportHeaders(data)
		clear(data)
		if err != nil {
			return nil, nil, err
		}
		if headers, err = otlpHTTPHeaders(fromFile); err != nil {
			return nil, nil, err
		}
	}
	transport := &http.Transport{
		// No environment proxy: collector credentials are for the configured endpoint.
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    timeout,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    2,
		MaxResponseHeaderBytes: maxOTLPResponseBytes,
	}
	if endpoint.Scheme == "https" {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if caFile != "" {
			data, ok := readHTTPExportFile(caFile, false, maxOTLPCABytes)
			if !ok {
				return nil, nil, errors.New("export caFile must be a bounded, trusted regular file with no links")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(data) {
				return nil, nil, errors.New("cannot load export CA trust")
			}
			transport.TLSClientConfig.RootCAs = pool
		}
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, headers, nil
}

// Open starts an exporter only when enabled. It does not probe the collector.
// The configured service name takes precedence over defaultService.
func (c *OTLPConfig) Open(defaultService string) (*OTLPExporter, error) {
	if c == nil || !c.Enabled {
		return nil, nil
	}
	endpoint, headers, err := c.fields()
	if err != nil {
		return nil, err
	}
	service := c.ServiceName
	if service == "" {
		service = defaultService
		if service == "" {
			service = "cellglen"
		}
		if !validOTLPService(service) {
			return nil, errors.New("invalid OTLP default service name")
		}
	}
	client, fileHeaders, err := loadHTTPExportClient(endpoint, c.HeadersFile, c.CAFile, otlpRequestTimeout)
	if err != nil {
		return nil, err
	}
	if c.HeadersFile != "" {
		headers = fileHeaders
	}
	queueSize, batchSize := c.QueueSize, c.BatchSize
	interval := time.Duration(c.FlushIntervalMs) * time.Millisecond
	if queueSize == 0 {
		queueSize = defaultOTLPQueueSize
	}
	if batchSize == 0 {
		batchSize = defaultOTLPBatchSize
	}
	if interval == 0 {
		interval = defaultOTLPFlushInterval
	}
	collector := strings.TrimRight(endpoint.String(), "/") + "/v1/traces"
	if headers == nil {
		headers = make(http.Header, 2)
	}
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	exporter := &OTLPExporter{}
	exporter.queue = newBatchQueue(queueSize, batchSize, interval, func(ctx context.Context, batch []otlpSpan) error {
		rejected, err := writeOTLPBatch(ctx, client, collector, service, headers, batch)
		if rejected != 0 {
			exporter.queue.dropped.Add(rejected)
		}
		return err
	}, func() error {
		client.CloseIdleConnections()
		return nil
	})
	return exporter, nil
}

// NewOTLPExporter opens an opt-in exporter with the default cellglen service name.
func NewOTLPExporter(config OTLPConfig) (*OTLPExporter, error) { return config.Open("cellglen") }

// OTLPExporter sends sampled spans through a bounded asynchronous queue.
type OTLPExporter struct {
	queue *batchQueue[otlpSpan]
}

type otlpTraceID TraceID
type otlpSpanID SpanID

func (id otlpTraceID) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, id[:]), nil }
func (id otlpSpanID) MarshalText() ([]byte, error)  { return hex.AppendEncode(nil, id[:]), nil }

type otlpStringValue struct {
	StringValue string `json:"stringValue"`
}

type otlpAttribute struct {
	Key   string          `json:"key"`
	Value otlpStringValue `json:"value"`
}

type otlpStatus struct {
	Code int `json:"code"`
}

type otlpSpan struct {
	TraceID      otlpTraceID     `json:"traceId"`
	SpanID       otlpSpanID      `json:"spanId"`
	ParentSpanID otlpSpanID      `json:"parentSpanId,omitzero"`
	Name         string          `json:"name"`
	Kind         int             `json:"kind"`
	Start        uint64          `json:"startTimeUnixNano,string"`
	End          uint64          `json:"endTimeUnixNano,string"`
	Flags        TraceFlags      `json:"flags"`
	Attributes   []otlpAttribute `json:"attributes,omitempty"`
	DroppedAttrs uint32          `json:"droppedAttributesCount,omitempty"`
	Status       otlpStatus      `json:"status"`
}

func otlpNanos(t time.Time) (uint64, bool) {
	sec, nanos := t.Unix(), uint64(t.Nanosecond())
	if sec < 0 || uint64(sec) > (math.MaxUint64-nanos)/uint64(time.Second) {
		return 0, false
	}
	return uint64(sec)*uint64(time.Second) + nanos, true
}

func clipOTLPString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// RecordSpan snapshots a completed span from the current trace context. It
// never waits for the collector. Missing and unsampled contexts are ignored.
func (e *OTLPExporter) RecordSpan(ctx context.Context, name string, kind int, start, end time.Time, statusCode int, attrs map[string]string) bool {
	if e == nil || e.queue == nil {
		return false
	}
	tc, ok := TraceContextFromContext(ctx)
	if !ok || !tc.IsSampled() {
		return false
	}
	startNano, startOK := otlpNanos(start)
	endNano, endOK := otlpNanos(end)
	name = clipOTLPString(name, maxOTLPNameBytes)
	if !startOK || !endOK || endNano < startNano || name == "" || !utf8.ValidString(name) || kind < 0 || kind > 5 || statusCode < 0 || statusCode > StatusError {
		e.queue.dropped.Add(1)
		return false
	}
	return e.queue.offerPrepared(func() otlpSpan {
		// Even small substrings could retain arbitrarily large caller buffers.
		span := otlpSpan{
			TraceID: otlpTraceID(tc.TraceID), SpanID: otlpSpanID(tc.SpanID), ParentSpanID: otlpSpanID(tc.ParentID),
			Name: strings.Clone(name), Kind: kind, Start: startNano, End: endNano, Flags: tc.Flags, Status: otlpStatus{Code: statusCode},
		}
		remaining := min(len(attrs), maxOTLPAttributes)
		for key, value := range attrs {
			value = clipOTLPString(value, maxOTLPAttrValueBytes)
			if key != "" && len(key) <= maxOTLPAttrKeyBytes && utf8.ValidString(key) && utf8.ValidString(value) {
				if span.Attributes == nil {
					span.Attributes = make([]otlpAttribute, 0, remaining)
				}
				span.Attributes = append(span.Attributes, otlpAttribute{strings.Clone(key), otlpStringValue{strings.Clone(value)}})
			}
			remaining--
			if remaining == 0 {
				break
			}
		}
		span.DroppedAttrs = uint32(min(uint64(len(attrs)-len(span.Attributes)), math.MaxUint32))
		return span
	})
}

type otlpResource struct {
	Attributes [1]otlpAttribute `json:"attributes"`
}

type otlpScopeSpans struct {
	Spans []otlpSpan `json:"spans"`
}

type otlpResourceSpans struct {
	Resource  otlpResource      `json:"resource"`
	ScopeSpan [1]otlpScopeSpans `json:"scopeSpans"`
}

type otlpTraceRequest struct {
	ResourceSpans [1]otlpResourceSpans `json:"resourceSpans"`
}

func writeOTLPBatch(ctx context.Context, client *http.Client, endpoint, service string, headers http.Header, batch []otlpSpan) (uint64, error) {
	payload := otlpTraceRequest{ResourceSpans: [1]otlpResourceSpans{{
		Resource:  otlpResource{Attributes: [1]otlpAttribute{{"service.name", otlpStringValue{service}}}},
		ScopeSpan: [1]otlpScopeSpans{{Spans: batch}},
	}}}
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, errors.New("cannot encode OTLP trace batch")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return 0, errOTLPEndpoint
	}
	// The exporter owns immutable headers and the transport does not mutate them.
	req.Header = headers
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("OTLP collector request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxOTLPResponseBytes))
		return 0, fmt.Errorf("OTLP collector returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxOTLPResponseBytes {
		return 0, errOTLPResponse
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOTLPResponseBytes+1))
	if err != nil || len(body) > maxOTLPResponseBytes {
		return 0, errOTLPResponse
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return 0, nil
	}
	var ack *struct {
		PartialSuccess struct {
			RejectedSpans json.Number `json:"rejectedSpans"`
		} `json:"partialSuccess"`
	}
	if json.Unmarshal(body, &ack) != nil || ack == nil {
		return 0, errOTLPResponse
	}
	if rejected := ack.PartialSuccess.RejectedSpans; rejected != "" {
		n, err := strconv.ParseUint(string(rejected), 10, 64)
		if err != nil || n > uint64(len(batch)) {
			return 0, errOTLPResponse
		}
		return n, nil
	}
	return 0, nil
}

// Close stops admission and drains the queue. If ctx expires it cancels writes.
func (e *OTLPExporter) Close(ctx context.Context) error {
	if e == nil || e.queue == nil {
		return nil
	}
	return e.queue.Close(ctx)
}

// DroppedCount counts sampled spans discarded before or during delivery.
func (e *OTLPExporter) DroppedCount() uint64 {
	if e == nil || e.queue == nil {
		return 0
	}
	return e.queue.DroppedCount()
}

// WritePrometheus exports the aggregate OTLP dropped-spans counter.
func (e *OTLPExporter) WritePrometheus(w io.Writer) error {
	if e == nil || e.queue == nil {
		return nil
	}
	_, err := fmt.Fprintf(w, "# HELP cellglen_otlp_spans_dropped_total Sampled spans dropped before or during OTLP export.\n# TYPE cellglen_otlp_spans_dropped_total counter\ncellglen_otlp_spans_dropped_total %d\n", e.DroppedCount())
	return err
}

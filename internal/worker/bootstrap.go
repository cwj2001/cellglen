package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// BrokerInitData carries ephemeral public CA PEM and per-sandbox placeholder
// env vars injected strictly into the guest /init or /broker/ca payload
// without mutating persisted Instance.EnvVars or leaking real host secrets.
type BrokerInitData struct {
	CAPEM   string
	EnvVars map[string]string
}

// BrokerProvider supplies per-sandbox transparent credential broker ports,
// ephemeral CA public PEM, and per-sandbox placeholder env vars from the node
// agent to the Firecracker worker.
type BrokerProvider interface {
	BrokerPortsFor(routes []string) ([]uint16, error)
	BrokerInitFor(sandboxID string, routes []string) (BrokerInitData, error)
	BrokerRestoreFor(sandboxID string, routes []string) (BrokerInitData, error)
}

// A slot address can be reused by another sandbox. Never share idle connections
// across starts, or change the transport used by the rest of the worker.
func (w *Worker) withStartupKeepAlive(ctx context.Context, directInit bool) (*Worker, func()) {
	if w == nil || w.client == nil {
		return w, func() {}
	}
	base, ok := w.client.Transport.(*http.Transport)
	if !ok {
		return w, func() {}
	}
	tr := base.Clone()
	tr.DisableKeepAlives = false
	tr.MaxIdleConns = 4
	tr.MaxIdleConnsPerHost = 2
	tr.IdleConnTimeout = 10 * time.Second
	if directInit {
		tr.DialContext = firstInitDial(ctx, tr.DialContext)
	}
	scoped := *w
	scoped.client = &http.Client{Transport: tr, Timeout: w.client.Timeout, CheckRedirect: w.client.CheckRedirect}
	return &scoped, tr.CloseIdleConnections
}

var (
	healthWaitBackoff = []time.Duration{
		2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 15 * time.Millisecond, 25 * time.Millisecond,
	}
	// The deadline includes the HTTP response. A connected file-backed
	// guest may still be faulting in snapshot.mem pages on the first probe.
	healthWaitAttemptTimeout = []time.Duration{
		350 * time.Millisecond, 500 * time.Millisecond, time.Second, time.Second, 2 * time.Second,
	}
	// Retry a lost TCP SYN quickly. A queued vsock CONNECT needs the longer health deadline.
	firstInitTCPDialTimeout = []time.Duration{
		120 * time.Millisecond, 200 * time.Millisecond, 350 * time.Millisecond,
		500 * time.Millisecond, time.Second,
	}
)

// Only the first connection on the fresh per-start transport gets a wakeup
// loop. No HTTP code runs inside the loop, even for a failed first write.
// Transport can detach dialCtx from the request, so also honor the operation.
func firstInitDial(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var started atomic.Bool
	return func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		if !started.CompareAndSwap(false, true) {
			return dial(dialCtx, network, addr)
		}
		timeouts := firstInitTCPDialTimeout
		if strings.HasSuffix(addr, vsockEnvdAddrSuffix) {
			timeouts = healthWaitAttemptTimeout
		}
		for attempt := 0; ; attempt++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := dialCtx.Err(); err != nil {
				return nil, err
			}
			timeout := timeouts[min(attempt, len(timeouts)-1)]
			try, cancel := context.WithTimeout(ctx, timeout)
			stop := context.AfterFunc(dialCtx, cancel)
			conn, err := dial(try, network, addr)
			stop()
			cancel()
			if err == nil {
				return conn, nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-dialCtx.Done():
				return nil, dialCtx.Err()
			case <-time.After(healthWaitBackoff[min(attempt, len(healthWaitBackoff)-1)]):
			}
		}
	}
}

// Keep the generic lifecycle response intact while retaining the additional
// handshake-only capability from the very same readiness probe.
type envdHealthResponse struct {
	envdResponse
	restoreBootstrapCap string
}

type healthProbeTransport struct {
	http.RoundTripper
	restoreBootstrapCap string
}

func (p *healthProbeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := p.RoundTripper.RoundTrip(r)
	p.restoreBootstrapCap = ""
	if err == nil && res.StatusCode == http.StatusNoContent && hasEnvdCapability(res.Header, restoreBootstrapHeader, "restore-v1") {
		p.restoreBootstrapCap = "restore-v1"
	}
	return res, err
}

// Bound each probe separately: a SYN lost during virtio-net wakeup shouldn't
// consume the whole operation deadline before we get another chance to dial.
func waitHealthWith(ctx context.Context, w *Worker, i core.Instance) (envdHealthResponse, error) {
	scoped, client := *w, *w.client
	probe := &healthProbeTransport{RoundTripper: client.Transport}
	if probe.RoundTripper == nil {
		probe.RoundTripper = http.DefaultTransport
	}
	client.Transport = probe
	client.CheckRedirect = stopEnvdRedirect
	scoped.client = &client
	for attempt := 0; ctx.Err() == nil; attempt++ {
		timeout := healthWaitAttemptTimeout[min(attempt, len(healthWaitAttemptTimeout)-1)]
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		res, err := scoped.expectResponse(attemptCtx, i, http.MethodGet, "/health", i.AccessToken, nil, http.StatusNoContent)
		cancel()
		if err == nil {
			return envdHealthResponse{envdResponse: res, restoreBootstrapCap: probe.restoreBootstrapCap}, nil
		}
		if ctx.Err() != nil {
			break
		}
		timer := time.NewTimer(healthWaitBackoff[min(attempt, len(healthWaitBackoff)-1)])
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return envdHealthResponse{}, errors.New("Firecracker envd health deadline expired")
}

type initFreshResult struct {
	envdVersion         string
	guestNetworkApplied bool
	initReady           bool
}

func newEntropySeedBase64() string {
	var seed [32]byte
	defer clear(seed[:])
	rand.Read(seed[:])
	return base64.StdEncoding.EncodeToString(seed[:])
}

func (w *Worker) initializeFresh(ctx context.Context, i core.Instance) error {
	return w.initializeFreshWithBroker(ctx, i, BrokerInitData{})
}

func (w *Worker) initializeFreshWithBroker(ctx context.Context, i core.Instance, broker BrokerInitData) error {
	_, err := w.initializeFreshWithOptions(ctx, i, broker, nil)
	return err
}

// Only a fresh guest advertising native networking receives it inline. Storage
// credentials still wait for positive acknowledgement of both required modes.
func (w *Worker) initializeFreshWithOptions(ctx context.Context, i core.Instance, broker BrokerInitData, guestNet *guestNetworkPayload) (initFreshResult, error) {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return initFreshResult{}, err
	}
	payload := map[string]any{
		"accessToken":       i.AccessToken,
		"defaultUser":       "user",
		"defaultWorkdir":    "/home/user",
		"envVars":           i.EnvVars,
		"timestamp":         time.Now().UTC().Format(time.RFC3339Nano),
		"entropySeedBase64": newEntropySeedBase64(),
	}
	if broker.CAPEM != "" {
		payload["brokerCA"] = broker.CAPEM
		if len(broker.EnvVars) > 0 {
			payload["brokerEnvVars"] = broker.EnvVars
		}
	}
	if guestNet != nil {
		payload["guestNetwork"] = guestNet
	}
	pidsMax := w.config.WorkloadPidsMax
	if pidsMax > 0 {
		payload["workloadPidsMax"] = pidsMax
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return initFreshResult{}, errors.New("cannot encode fresh initialization")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/init", bytes.NewReader(body))
	if err != nil {
		return initFreshResult{}, errors.New("cannot construct fresh initialization")
	}
	request.Header.Set("Content-Type", "application/json")
	// /init consumes credentials and guest identity exactly once. Never let
	// redirects or Transport rewind this body, including on the legacy path.
	request.GetBody = nil
	client := *w.client
	client.CheckRedirect = stopEnvdRedirect
	response, err := client.Do(request)
	if err != nil {
		return initFreshResult{}, errors.New("fresh initialization transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return initFreshResult{}, errors.New("fresh initialization refused")
	}
	drainEnvdAck(response.Body)
	if !hasEnvdCapability(response.Header, "X-Envd-Process-Env-Mode", "explicit-v1") {
		return initFreshResult{}, errors.New("fresh runtime lacks explicit process environment capability")
	}
	if i.StorageMode != "none" && !hasEnvdCapability(response.Header, "X-Envd-Storage-Bootstrap", "transaction-v1") {
		return initFreshResult{}, errors.New("fresh runtime lacks storage transaction capability")
	}
	if pidsMax > 0 && !hasEnvdCapability(response.Header, "X-Envd-Workload-Pids-Max", "applied-v1") {
		return initFreshResult{}, errors.New("fresh runtime did not acknowledge the workload PID limit")
	}
	return initFreshResult{
		envdVersion:         envdVersionHeader(response.Header),
		guestNetworkApplied: hasEnvdCapability(response.Header, "X-Envd-Guest-Network", "applied-v1"),
		initReady:           hasEnvdCapability(response.Header, "X-Envd-Init-Ready", "ready-v1"),
	}, nil
}

func drainEnvdAck(body io.Reader) {
	if body != http.NoBody {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	}
}

type guestRuntimeSync struct {
	TimestampUnixNano int64  `json:"timestampUnixNano"`
	EntropySeedBase64 string `json:"entropySeedBase64,omitempty"`
	RotateIdentity    bool   `json:"rotateIdentity"`
}

func rolloutClockTimestamp(i core.Instance) (int64, error) {
	raw := i.Metadata["cellglen.io/fixed-clock-unix"]
	if raw == "" {
		return 0, nil
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	// runtime-sync-v1 accepts only nonnegative Unix nanoseconds.
	if err != nil || seconds < 0 || seconds > math.MaxInt64/int64(time.Second) {
		return 0, errors.New("fixed rollout clock is outside the guest runtime range")
	}
	return seconds * int64(time.Second), nil
}

// A restored envd has already consumed its one-shot /init. Publish the new
// branch's exports under /run before thaw, not on the captured root disk.
// Only canonical integers enter the shell, never user-provided shell text.
func rolloutExports(i core.Instance) (string, error) {
	if i.Metadata["cellglen.io/rollout-seed"] == "" {
		return "", nil
	}
	var exports string
	for _, key := range []string{"CELLGLEN_ROLLOUT_SEED", "CELLGLEN_FIXED_CLOCK_UNIX", "CELLGLEN_ROLLOUT_BRANCH"} {
		value, ok := i.EnvVars[key]
		if !ok && key == "CELLGLEN_ROLLOUT_BRANCH" {
			exports += "unset CELLGLEN_ROLLOUT_BRANCH\n"
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != value {
			return "", errors.New("invalid deterministic guest environment")
		}
		exports += "export " + key + "=" + value + "\n"
	}
	return exports, nil
}

func (f *Firecracker) syncRolloutEnvironment(ctx context.Context, w *Worker, i core.Instance) error {
	exports, err := rolloutExports(i)
	if err != nil || exports == "" {
		return err
	}
	return f.shellWith(ctx, w, i, i.AccessToken, `PATH=/usr/bin:/bin
tmp=$(mktemp /run/.rollout.XXXXXX)
trap 'rm -f "$tmp"' EXIT
printf '%s' '`+exports+`' > "$tmp"
chmod 644 "$tmp"
mv -fT "$tmp" /run/cellglen-rollout.sh`)
}

// Fresh guests receive the rollout environment in /init. Apply the clock
// after bootstrapping storage and before the application can run.
func (w *Worker) syncFreshGuestClock(ctx context.Context, i core.Instance) error {
	timestamp, err := rolloutClockTimestamp(i)
	if err != nil || timestamp == 0 {
		return err
	}
	return w.postGuestRuntimeSync(ctx, i, guestRuntimeSync{TimestampUnixNano: timestamp}, http.StatusNoContent)
}

func restoredRuntimeSync(i core.Instance, rotateIdentity bool) (guestRuntimeSync, bool, error) {
	timestamp, err := rolloutClockTimestamp(i)
	if err != nil {
		return guestRuntimeSync{}, false, err
	}
	fixed := timestamp != 0
	if !fixed {
		timestamp = time.Now().UnixNano()
	}
	return guestRuntimeSync{
		TimestampUnixNano: timestamp,
		EntropySeedBase64: newEntropySeedBase64(),
		RotateIdentity:    rotateIdentity,
	}, fixed, nil
}

// Restores use the active token after any credential rotation. Old guests
// need not implement runtime sync unless a clock was explicitly requested.
func (w *Worker) syncGuestRuntime(ctx context.Context, i core.Instance, rotateIdentity bool) error {
	req, fixed, err := restoredRuntimeSync(i, rotateIdentity)
	if err != nil {
		return err
	}
	if fixed {
		return w.postGuestRuntimeSync(ctx, i, req, http.StatusNoContent)
	}
	return w.postGuestRuntimeSync(ctx, i, req, http.StatusNoContent, http.StatusNotFound)
}

func stopEnvdRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (w *Worker) postGuestRuntimeSync(ctx context.Context, i core.Instance, req guestRuntimeSync, accepted ...int) error {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return errors.New("cannot encode guest runtime sync")
	}
	// Keep the startup transport, but never forward the token or seed to a redirect.
	client := *w.client
	client.CheckRedirect = stopEnvdRedirect
	return postHostUpdate(ctx, &client, baseURL+"/bootstrap/runtime-sync-v1", i.AccessToken, body, "guest runtime sync", accepted...)
}

// syncBrokerCA installs, rotates, or removes (when caPEM is empty) the
// sandbox's ephemeral broker CA in cellglen-envd via the authenticated
// host-only POST /broker/ca endpoint.
func (w *Worker) syncBrokerCA(ctx context.Context, i core.Instance, token, caPEM string, envVars map[string]string) error {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return err
	}
	return w.postBrokerCA(ctx, baseURL, token, caPEM, envVars)
}

// RefreshBrokerCA publishes the current public root and unchanged broker
// placeholders to the guest at the exact applied network receipt. Unlike
// bootstrap, the background caller must not re-resolve a mutable SID-to-slot
// mapping when a slot could be recycled.
func (f *Firecracker) RefreshBrokerCA(ctx context.Context, i core.Instance, slot int, receipt firecracker.NetworkReceipt, init BrokerInitData) error {
	if !identifier.MatchString(i.ID) || !i.Egress.HasBroker() ||
		core.ValidateGuestPortMappings(i.Ports) != nil || !i.HasGuestPort(core.EnvdPort) ||
		len(i.AccessToken) < 32 || strings.ContainsAny(i.AccessToken, "\r\n\x00") ||
		init.CAPEM == "" || receipt.Validate() != nil || receipt.PolicyDigest != i.Egress.Digest {
		return errors.New("invalid broker CA target")
	}
	n, err := f.readNetwork(i.ID)
	if err != nil || n.Vsock || n.Index != slot || n.Receipt != receipt {
		return errors.New("stale broker CA target")
	}
	peer, err := firecracker.SlotPeerAddr(slot)
	if err != nil {
		return errors.New("invalid broker CA peer")
	}
	baseURL := "http://" + netip.AddrPortFrom(peer, core.EnvdPort).String()
	return f.w.postBrokerCA(ctx, baseURL, i.AccessToken, init.CAPEM, init.EnvVars)
}

func (w *Worker) postBrokerCA(ctx context.Context, baseURL, token, caPEM string, envVars map[string]string) error {
	payload := struct {
		CAPem   string            `json:"caPem"`
		EnvVars map[string]string `json:"envVars,omitempty"`
	}{
		CAPem: caPEM,
	}
	if caPEM != "" && len(envVars) > 0 {
		payload.EnvVars = envVars
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 128<<10 {
		return errors.New("cannot encode broker CA update")
	}
	// The worker's live transport disables keep-alives across slot reuse.
	// Never forward the guest token (or the request body) to a redirect.
	client := *w.client
	client.CheckRedirect = stopEnvdRedirect
	return postHostUpdate(ctx, &client, baseURL+"/broker/ca", token, body, "broker CA update", http.StatusNoContent)
}

func postHostUpdate(ctx context.Context, client *http.Client, url, token string, body []byte, operation string, accepted ...int) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct " + operation)
	}
	request.Header.Set("X-Access-Token", token)
	request.SetBasicAuth("root", "")
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return errors.New(operation + " transport failed")
	}
	defer response.Body.Close()
	if !slices.Contains(accepted, response.StatusCode) {
		return errors.New(operation + " refused")
	}
	drainEnvdAck(response.Body)
	return nil
}

type guestNetworkPayload struct {
	ResolvMode   string            `json:"resolvMode"`
	Resolvers    []string          `json:"resolvers,omitempty"`
	StaleSlotDNS string            `json:"staleSlotDns,omitempty"`
	Restored     bool              `json:"restored,omitempty"`
	IPv6         *guestIPv6Payload `json:"ipv6,omitempty"`
}

type guestIPv6Payload struct {
	Address string `json:"address"`
	Gateway string `json:"gateway"`
}

func validateGuestNetworkInputs(i core.Instance, n fcNetwork) error {
	if egress.ValidateCaptured(i.Egress) != nil || n.Receipt.PolicyDigest != i.Egress.Digest {
		return errors.New("invalid captured guest network")
	}
	return n.Guest.Validate(n.Index, i.Egress)
}

// Both the native handshake and the legacy shell projection use this policy.
func buildGuestNetworkPayload(policy egress.Captured, guest firecracker.GuestNetwork, restored bool) (guestNetworkPayload, error) {
	payload := guestNetworkPayload{ResolvMode: "replace", Restored: restored}
	if restored && !policy.HasBroker() {
		if len(policy.Domains) > 0 {
			payload.ResolvMode = "keep"
		} else {
			// A credential-stripped restore must not retain the parent's slot
			// proxy, but must preserve unrelated user-managed resolvers.
			payload.ResolvMode = "replace-if-stale-slot-dns"
			payload.StaleSlotDNS = firecracker.GuestHostAlias
		}
	}
	if len(policy.Domains) > 0 || policy.HasBroker() {
		// Never publish upstream resolvers when the slot DNS proxy is required.
		payload.Resolvers = []string{firecracker.GuestHostAlias}
	} else if len(policy.DNS) > 0 {
		resolvers := make([]netip.Addr, 0, egress.MaxResolvers)
		for _, rule := range policy.DNS {
			address := rule.CIDR.Addr()
			if slices.Contains(resolvers, address) {
				continue
			}
			if len(resolvers) == egress.MaxResolvers {
				return guestNetworkPayload{}, errors.New("too many captured guest resolvers")
			}
			resolvers = append(resolvers, address)
		}
		payload.Resolvers = make([]string, len(resolvers))
		for j, address := range resolvers {
			payload.Resolvers[j] = address.String()
		}
	}
	if v6 := guest.IPv6; v6 != nil {
		payload.IPv6 = &guestIPv6Payload{Address: v6.Address.String(), Gateway: v6.Gateway.String()}
	}
	return payload, nil
}

func (w *Worker) bootstrapGuestNetworkNative(ctx context.Context, i core.Instance, payload guestNetworkPayload) error {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return err
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 16<<10 {
		return errors.New("cannot encode guest network bootstrap")
	}
	return postHostUpdate(ctx, w.client, baseURL+"/bootstrap/network-v1", i.AccessToken, body, "guest network bootstrap", http.StatusNoContent)
}

func (f *Firecracker) bootstrapGuestNetwork(ctx context.Context, i core.Instance, n fcNetwork, restored bool) error {
	return f.bootstrapGuestNetworkWith(ctx, f.w, i, n, restored, false)
}

// Restored workloads remain frozen and use their captured identity until the
// destination network has been acknowledged. Never downgrade a native failure.
func (f *Firecracker) bootstrapGuestNetworkWith(ctx context.Context, w *Worker, i core.Instance, n fcNetwork, restored, native bool) error {
	if err := validateGuestNetworkInputs(i, n); err != nil {
		return err
	}
	if native {
		payload, err := buildGuestNetworkPayload(i.Egress, n.Guest, restored)
		if err != nil {
			return err
		}
		return w.bootstrapGuestNetworkNative(ctx, i, payload)
	}
	script, err := guestNetworkScript(i.Egress, n.Guest, restored)
	if err != nil {
		return err
	}
	return f.shellWith(ctx, w, i, i.AccessToken, script)
}

func guestNetworkScript(policy egress.Captured, guest firecracker.GuestNetwork, restored bool) (string, error) {
	payload, err := buildGuestNetworkPayload(policy, guest, restored)
	if err != nil {
		return "", err
	}
	// Paths are fixed and relative to the process's explicit cwd "/", including
	// PATH. No default user environment, working directory or shell text enters
	// this root process. Refuse writable/symlinked parent directories.
	script := `PATH=usr/sbin:usr/bin:sbin:bin
export PATH
umask 077
for dir in etc run; do
 test -d "$dir" && test ! -L "$dir"
 test "$(stat -c '%u:%g:%a' "$dir")" = '0:0:755'
done
`
	dns := "options timeout:1 attempts:1 ndots:1\n"
	if len(payload.Resolvers) == 0 {
		dns += "nameserver 127.0.0.1\n"
	}
	for _, address := range payload.Resolvers {
		// Validated canonical numeric addresses cannot introduce shell syntax.
		dns += "nameserver " + address + "\n"
	}
	writeResolv := `next=$(mktemp etc/.cellglen-resolv.XXXXXX)
trap 'rm -f -- "$next"' EXIT
printf '%s' '` + dns + `' > "$next"
chmod 644 "$next"
mv -fT -- "$next" etc/resolv.conf
trap - EXIT
`
	switch payload.ResolvMode {
	case "replace":
		script += writeResolv
	case "replace-if-stale-slot-dns":
		script += `if test -f etc/resolv.conf && test ! -L etc/resolv.conf; then
 stale_slot_dns=0
 while IFS= read -r line || test -n "$line"; do
  case "$line" in
   "nameserver ` + payload.StaleSlotDNS + `"|"nameserver ` + payload.StaleSlotDNS + ` "*) stale_slot_dns=1; break;;
  esac
 done < etc/resolv.conf
 if test "$stale_slot_dns" = 1; then
` + writeResolv + ` fi
fi
`
	}
	if payload.IPv6 == nil {
		// Native default-deny is authoritative even on IPv4-only guest kernels.
		script += `if test -e proc/sys/net/ipv6/conf/eth0/disable_ipv6; then
 printf '1\n' > proc/sys/net/ipv6/conf/eth0/disable_ipv6
fi
`
		return script, nil
	}
	script += `command -v ip >/dev/null
test -d proc/sys/net/ipv6/conf/eth0
for setting in accept_ra autoconf accept_dad; do
 printf '0\n' > "proc/sys/net/ipv6/conf/eth0/$setting"
done
printf '0\n' > proc/sys/net/ipv6/conf/eth0/disable_ipv6
`
	if !restored {
		script += "if ! test -d run/platform-network; then mkdir -m 700 run/platform-network; fi\n"
	}
	script += `test -d run/platform-network && test ! -L run/platform-network
test "$(stat -c '%u:%g:%a' run/platform-network)" = '0:0:700'
`
	if restored {
		// A managed address witness is required for safe destination rebinding.
		// Do not flush arbitrary user addresses or infer old slots from defaults.
		script += `test -f run/platform-network/ipv6 && test ! -L run/platform-network/ipv6
test "$(stat -c '%u:%g:%a' run/platform-network/ipv6)" = '0:0:600'
test "$(stat -c '%s' run/platform-network/ipv6)" -le 64
read -r previous < run/platform-network/ipv6
case "$previous" in *[!0-9a-f:/]*|'') exit 1;; esac
case "$previous" in */64) ;; *) exit 1;; esac
if test "$previous" != '` + payload.IPv6.Address + `'; then
 ip -6 addr del "$previous" dev eth0
fi
`
	}
	script += "ip -6 addr replace " + payload.IPv6.Address + " dev eth0 nodad\n" +
		"ip -6 route replace default via " + payload.IPv6.Gateway + " dev eth0\n" +
		`next=$(mktemp run/platform-network/.ipv6.XXXXXX)
trap 'rm -f -- "$next"' EXIT
printf '%s\n' '` + payload.IPv6.Address + `' > "$next"
mv -fT -- "$next" run/platform-network/ipv6
trap - EXIT
`
	return script, nil
}

func (w *Worker) transactionStorage(ctx context.Context, i core.Instance, storage core.Storage, passwd []byte) error {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return err
	}
	var ca []byte
	if storage.CAFile != "" {
		f, err := os.OpenFile(storage.CAFile, os.O_RDONLY, 0)
		if err != nil {
			return errors.New("storage CA unavailable")
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			f.Close()
			return errors.New("storage CA must be regular and not writable by other users")
		}
		ca, err = io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil || len(ca) == 0 || len(ca) == 1<<20 {
			return errors.New("invalid storage CA")
		}
	}
	body, err := json.Marshal(struct {
		Endpoint    string   `json:"endpoint"`
		Bucket      string   `json:"bucket"`
		Region      string   `json:"region"`
		Addresses   []string `json:"addresses"`
		Credentials []byte   `json:"credentials"`
		CA          []byte   `json:"ca"`
	}{storage.Endpoint, storage.Bucket, storage.Region, storage.Addresses, passwd, ca})
	if err != nil || len(body) > 2<<20 {
		return errors.New("bootstrap transaction payload exceeds bound")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline).Milliseconds()
	if !ok || remaining <= 0 {
		return errors.New("bootstrap transaction deadline expired")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/bootstrap/storage-v1", bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct bootstrap transaction")
	}
	request.Header.Set("X-Access-Token", i.AccessToken)
	// Basic selects the root username; the current VM token is the authority.
	request.Header.Set("Authorization", "Basic cm9vdDo=")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Connect-Timeout-Ms", strconv.FormatInt(remaining, 10))
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("bootstrap transaction transport failed")
	}
	defer response.Body.Close()
	// Reject before reading any guest error bytes, including compressed or
	// never-ending bodies. A 204 means the fixed transaction actually completed.
	if response.StatusCode != http.StatusNoContent {
		return errors.New("bootstrap transaction refused")
	}
	drainEnvdAck(response.Body)
	return nil
}

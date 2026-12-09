package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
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

// Initialization remains separate: no privileged operation or storage credential
// data is sent until this runtime positively acknowledges both implemented modes.
func (w *Worker) initializeFresh(ctx context.Context, i core.Instance) error {
	return w.initializeFreshWithBroker(ctx, i, BrokerInitData{})
}

func (w *Worker) initializeFreshWithBroker(ctx context.Context, i core.Instance, broker BrokerInitData) error {
	if err := core.ValidatePortMappings(i.Ports); err != nil {
		return err
	}
	payload := map[string]any{
		"accessToken":    i.AccessToken,
		"defaultUser":    "user",
		"defaultWorkdir": "/home/user",
		"envVars":        i.EnvVars,
		"timestamp":      time.Now().UTC().Format(time.RFC3339Nano),
	}
	if broker.CAPEM != "" {
		payload["brokerCA"] = broker.CAPEM
		if len(broker.EnvVars) > 0 {
			payload["brokerEnvVars"] = broker.EnvVars
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("cannot encode fresh initialization")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, i.RawURL()+"/init", bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct fresh initialization")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("fresh initialization transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("fresh initialization refused")
	}
	values := response.Header.Values("X-Envd-Process-Env-Mode")
	if len(values) != 1 || values[0] != "explicit-v1" {
		return errors.New("fresh runtime lacks explicit process environment capability")
	}
	if i.StorageMode == "none" {
		return nil
	}
	values = response.Header.Values("X-Envd-Storage-Bootstrap")
	if len(values) != 1 || values[0] != "transaction-v1" {
		return errors.New("fresh runtime lacks storage transaction capability")
	}
	return nil
}

// syncBrokerCA installs, rotates, or removes (when caPEM is empty) the
// sandbox's ephemeral broker CA in cellglen-envd via the authenticated
// host-only POST /broker/ca endpoint.
func (w *Worker) syncBrokerCA(ctx context.Context, i core.Instance, token, caPEM string, envVars map[string]string) error {
	if err := core.ValidatePortMappings(i.Ports); err != nil {
		return err
	}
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, i.RawURL()+"/broker/ca", bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct broker CA update")
	}
	request.Header.Set("X-Access-Token", token)
	request.Header.Set("Authorization", "Basic cm9vdDo=")
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("broker CA update transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errors.New("broker CA update refused")
	}
	return nil
}

// bootstrapGuestNetwork uses the existing authenticated root/_system process
// seam. Restored workload cgroups remain frozen until this acknowledges; no
// fresh identity, environment, resolver file or application is initialized there.
func (f *Firecracker) bootstrapGuestNetwork(ctx context.Context, i core.Instance, n fcNetwork, restored bool) error {
	if egress.ValidateCaptured(i.Egress) != nil || n.Receipt.PolicyDigest != i.Egress.Digest {
		return errors.New("invalid captured guest network")
	}
	if err := n.Guest.Validate(n.Index, i.Egress); err != nil {
		return err
	}
	script, err := guestNetworkScript(i.Egress, n.Guest, restored)
	if err != nil {
		return err
	}
	return f.shell(ctx, i, i.AccessToken, script)
}

func guestNetworkScript(policy egress.Captured, guest firecracker.GuestNetwork, restored bool) (string, error) {
	var resolvers []netip.Addr
	if len(policy.Domains) > 0 || policy.HasBroker() {
		// Domain-bearing and credential-broker policies route all guest DNS
		// queries through the fixed IPv4 slot gateway (DNAT'd to the node's
		// per-slot DNS proxy). Never publish direct upstream numeric resolvers
		// into /etc/resolv.conf.
		resolvers = []netip.Addr{netip.MustParseAddr(firecracker.GuestHostAlias)}
	} else {
		for _, rule := range policy.DNS {
			address := rule.CIDR.Addr()
			if !slices.Contains(resolvers, address) {
				resolvers = append(resolvers, address)
			}
		}
		if len(resolvers) > egress.MaxResolvers {
			return "", errors.New("too many captured guest resolvers")
		}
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
	if len(resolvers) == 0 {
		dns += "nameserver 127.0.0.1\n"
	}
	for _, address := range resolvers {
		// Validated canonical numeric addresses cannot introduce shell syntax.
		dns += "nameserver " + address.String() + "\n"
	}
	writeResolv := `next=$(mktemp etc/.cellglen-resolv.XXXXXX)
trap 'rm -f -- "$next"' EXIT
printf '%s' '` + dns + `' > "$next"
chmod 644 "$next"
mv -fT -- "$next" etc/resolv.conf
trap - EXIT
`
	if !restored || policy.HasBroker() {
		script += writeResolv
	} else if len(policy.Domains) == 0 {
		// On a credential-stripped restore where no per-slot DNS proxy runs,
		// replace a stale 172.30.0.1 resolver inherited from a credentialed
		// parent without disturbing user-managed resolv.conf files.
		script += `if test -f etc/resolv.conf && test ! -L etc/resolv.conf; then
 stale_slot_dns=0
 while IFS= read -r line || test -n "$line"; do
  case "$line" in
   "nameserver ` + firecracker.GuestHostAlias + `"|"nameserver ` + firecracker.GuestHostAlias + ` "*) stale_slot_dns=1; break;;
  esac
 done < etc/resolv.conf
 if test "$stale_slot_dns" = 1; then
` + writeResolv + ` fi
fi
`
	}
	if guest.IPv6 == nil {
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
if test "$previous" != '` + guest.IPv6.Address.String() + `'; then
 ip -6 addr del "$previous" dev eth0
fi
`
	}
	script += "ip -6 addr replace " + guest.IPv6.Address.String() + " dev eth0 nodad\n" +
		"ip -6 route replace default via " + guest.IPv6.Gateway.String() + " dev eth0\n" +
		`next=$(mktemp run/platform-network/.ipv6.XXXXXX)
trap 'rm -f -- "$next"' EXIT
printf '%s\n' '` + guest.IPv6.Address.String() + `' > "$next"
mv -fT -- "$next" run/platform-network/ipv6
trap - EXIT
`
	return script, nil
}

func (w *Worker) transactionStorage(ctx context.Context, i core.Instance, storage core.Storage, passwd []byte) error {
	if err := core.ValidatePortMappings(i.Ports); err != nil {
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, i.RawURL()+"/bootstrap/storage-v1", bytes.NewReader(body))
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
	return nil
}

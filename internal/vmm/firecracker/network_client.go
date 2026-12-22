package firecracker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
)

func invokeNetwork(ctx context.Context, helper, id string, slot int, verb string, input any, args ...string) ([]byte, error) {
	if !filepath.IsAbs(helper) || filepath.Clean(helper) != helper || !validID.MatchString(id) || slot < 0 || slot > 32767 || (slot == 0 && verb != "net-inspect") {
		return nil, errors.New("invalid network helper invocation")
	}
	data, err := json.Marshal(input)
	if err != nil || len(data) > NetworkInputLimit {
		return nil, errors.New("invalid network helper input")
	}
	argv := append([]string{"--id", id, "--slot", strconv.Itoa(slot)}, args...)
	stderr := &boundedDiagnostic{limit: 256}
	output := networkOutput{}
	if err := RunNetworkHelper(ctx, helper, verb, bytes.NewReader(data), &output, stderr, argv...); err != nil {
		if errors.Is(err, ErrNetworkHelperNotDispatched) {
			return nil, err
		}
		if msg := stderr.summary(); msg != "" {
			return nil, errors.New("network helper unavailable or refused " + verb + ": " + msg)
		}
		return nil, errors.New("network helper unavailable or refused " + verb)
	}
	return output.data, nil
}

type boundedDiagnostic struct {
	buf   []byte
	limit int
}

func (b *boundedDiagnostic) Write(p []byte) (int, error) {
	if rem := b.limit - len(b.buf); rem > 0 {
		if len(p) <= rem {
			b.buf = append(b.buf, p...)
		} else {
			b.buf = append(b.buf, p[:rem]...)
		}
	}
	return len(p), nil
}

func (b *boundedDiagnostic) summary() string {
	s := strings.TrimSpace(string(b.buf))
	if s == "" {
		return ""
	}
	if line, _, ok := strings.Cut(s, "\n"); ok {
		s = strings.TrimSpace(line)
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

type networkOutput struct{ data []byte }

func (o *networkOutput) Write(p []byte) (int, error) {
	if len(p) > NetworkInputLimit-len(o.data) {
		return 0, errors.New("network response limit")
	}
	o.data = append(o.data, p...)
	return len(p), nil
}

// PrepareNetwork asks the root helper to resolve an immutable declaration with
// its current topology. It does not allocate a namespace or install rules.
func PrepareNetwork(ctx context.Context, helper, id string, slot int, request NetworkRequest) (NetworkPlan, error) {
	data, err := invokeNetwork(ctx, helper, id, slot, "net-plan", request)
	if err != nil {
		return NetworkPlan{}, err
	}
	return DecodeNetworkPlan(data)
}

type publishedTCPRangesKey struct{}

type networkPublication struct {
	control uint16
	ranges  []egress.PortRange
}

// WithPublishedTCPRanges binds the node's routing ceiling to a network start.
// It is not part of the immutable workload egress capture.
func WithPublishedTCPRanges(ctx context.Context, control uint16, ranges []egress.PortRange) context.Context {
	return context.WithValue(ctx, publishedTCPRangesKey{}, networkPublication{control, slices.Clone(ranges)})
}

func PublishedTCPRangesFromContext(ctx context.Context) []egress.PortRange {
	pub, _ := ctx.Value(publishedTCPRangesKey{}).(networkPublication)
	return slices.Clone(pub.ranges)
}

// ApplyNetwork installs the exact captured declaration and guest-port DNAT.
// Failure or response loss is not evidence that no namespace was created.
func ApplyNetwork(ctx context.Context, helper, id string, slot int, plan NetworkPlan, guestPorts []uint16) (NetworkResult, error) {
	if pub, ok := ctx.Value(publishedTCPRangesKey{}).(networkPublication); ok && plan.PublishedTCPRanges == nil {
		// Bindings can include inherited ports revoked while a create was queued.
		// Only the live ceiling and the separately authenticated control port apply.
		guestPorts, plan.PublishedTCPRanges = []uint16{pub.control}, pub.ranges
	}
	if len(guestPorts) > egress.MaxRules {
		return NetworkResult{}, errors.New("too many published ports")
	}
	args := make([]string, 0, 2*len(guestPorts))
	for _, gp := range guestPorts {
		if gp == 0 {
			return NetworkResult{}, errors.New("invalid published port")
		}
		args = append(args, "--guest-port", strconv.Itoa(int(gp)))
	}
	data, err := invokeNetwork(ctx, helper, id, slot, "net-up", plan, args...)
	if err != nil {
		return NetworkResult{}, err
	}
	fields, err := objectFields(data, "namespace", "tap", "guestMAC", "guest", "receipt")
	if err != nil {
		return NetworkResult{}, err
	}
	if _, err = objectFields(fields["receipt"], "version", "birth", "bootID", "namespaceDevice", "namespaceInode", "policyDigest", "compilerVersion", "planDigest", "enforcementDigest", "generation"); err != nil {
		return NetworkResult{}, err
	}
	guestFields, err := objectFields(fields["guest"], "slot", "policyDigest", "ipv6")
	if err != nil {
		return NetworkResult{}, err
	}
	if raw, ok := guestFields["ipv6"]; ok {
		if _, err = objectFields(raw, "address", "gateway"); err != nil {
			return NetworkResult{}, err
		}
	}
	var result NetworkResult
	if json.Unmarshal(data, &result) != nil || result.Namespace != "cgvm-"+strconv.Itoa(slot) || result.Tap != "tap0" || result.GuestMAC != "06:00:ac:1e:00:02" || result.Receipt.Validate() != nil || result.Receipt.PolicyDigest != plan.Policy.Digest || result.Guest.Validate(slot, plan.Policy) != nil {
		return NetworkResult{}, errors.New("invalid applied network receipt")
	}
	return result, nil
}

// UpdateNetwork atomically replaces a running slot's egress ruleset via
// vmm-helper net-update, advancing Receipt.Generation to sever revoked flows.
func UpdateNetwork(ctx context.Context, helper, id string, slot int, plan NetworkPlan) (NetworkResult, error) {
	data, err := invokeNetwork(ctx, helper, id, slot, "net-update", plan)
	if err != nil {
		return NetworkResult{}, err
	}
	fields, err := objectFields(data, "namespace", "tap", "guestMAC", "guest", "receipt")
	if err != nil {
		return NetworkResult{}, err
	}
	if _, err = objectFields(fields["receipt"], "version", "birth", "bootID", "namespaceDevice", "namespaceInode", "policyDigest", "compilerVersion", "planDigest", "enforcementDigest", "generation"); err != nil {
		return NetworkResult{}, err
	}
	guestFields, err := objectFields(fields["guest"], "slot", "policyDigest", "ipv6")
	if err != nil {
		return NetworkResult{}, err
	}
	if raw, ok := guestFields["ipv6"]; ok {
		if _, err = objectFields(raw, "address", "gateway"); err != nil {
			return NetworkResult{}, err
		}
	}
	var result NetworkResult
	if json.Unmarshal(data, &result) != nil || result.Namespace != "cgvm-"+strconv.Itoa(slot) || result.Tap != "tap0" || result.GuestMAC != "06:00:ac:1e:00:02" || result.Receipt.Validate() != nil || result.Receipt.PolicyDigest != plan.Policy.Digest || result.Guest.Validate(slot, plan.Policy) != nil {
		return NetworkResult{}, errors.New("invalid updated network receipt")
	}
	return result, nil
}

func (r NetworkReceipt) Validate() error {
	if r.Version != 1 || !validID.MatchString(r.Birth) || r.CompilerVersion != egress.CompilerVersion || r.Generation == 0 || r.Generation > 65535 || r.NamespaceInode == 0 {
		return errors.New("invalid network receipt identity")
	}
	boot, err := hex.DecodeString(strings.ReplaceAll(r.BootID, "-", ""))
	if err != nil || len(boot) != 16 {
		return errors.New("invalid network boot identity")
	}
	for _, value := range []string{r.PolicyDigest, r.PlanDigest, r.EnforcementDigest} {
		if !validSHA256Hex(value) {
			return errors.New("invalid network receipt digest")
		}
	}
	return nil
}

func InspectNetwork(ctx context.Context, helper, id string, slot int) (NetworkReceipt, error) {
	data, err := invokeNetwork(ctx, helper, id, slot, "net-inspect", struct{}{})
	if err != nil {
		return NetworkReceipt{}, err
	}
	if _, err = objectFields(data, "version", "birth", "bootID", "namespaceDevice", "namespaceInode", "policyDigest", "compilerVersion", "planDigest", "enforcementDigest", "generation"); err != nil {
		return NetworkReceipt{}, err
	}
	var receipt NetworkReceipt
	if json.Unmarshal(data, &receipt) != nil || receipt.Validate() != nil {
		return NetworkReceipt{}, errors.New("invalid inspected network receipt")
	}
	return receipt, nil
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

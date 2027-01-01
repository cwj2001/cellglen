package firecracker

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
)

// ErrNetworkIntegrity distinguishes an unproved installed-policy/receipt identity
// from an unavailable observation reader. Neither class releases native custody.
var ErrNetworkIntegrity = errors.New("network integrity unproven")

type auditAttachmentError struct {
	reason    string
	integrity bool
}

func (e *auditAttachmentError) Error() string {
	if e.reason != "" {
		return "audit attachment failed: " + e.reason
	}
	return "audit attachment receipt mismatch or unavailable"
}

func (e *auditAttachmentError) Is(target error) bool {
	return target == ErrNetworkIntegrity && e.integrity
}

func auditReasonFailure(reason string) error {
	integrity := false
	switch reason {
	case "domain_set_full":
		return ErrDomainSetFull
	case "network_policy_receipt_invalid", "network_namespace_mismatch",
		"network_plan_mismatch", "network_enforcement_mismatch",
		"nft_inspection_unavailable", "egress_restore_incompatible":
		integrity = true
	}
	return &auditAttachmentError{reason: reason, integrity: integrity}
}

// AuditOpenResponse is the strict daemon reply payload for net-audit-open
// (paired with an SCM_RIGHTS NFLOG netlink socket FD) and net-audit-rules.
type AuditOpenResponse struct {
	Version int                   `json:"version"`
	Receipt NetworkReceipt        `json:"receipt"`
	Rules   []egress.RuleIdentity `json:"rules"`
}

func DecodeAuditOpenResponse(data []byte) (AuditOpenResponse, error) {
	fields, err := objectFields(data, "version", "receipt", "rules")
	if err != nil || len(fields) != 3 {
		return AuditOpenResponse{}, errors.New("invalid audit response")
	}
	if validateReceiptFields(fields["receipt"]) != nil {
		return AuditOpenResponse{}, errors.New("invalid audit receipt")
	}
	var resp AuditOpenResponse
	if json.Unmarshal(data, &resp) != nil || resp.Version != 1 || resp.Receipt.Validate() != nil || validateAuditRules(resp.Rules) != nil {
		return AuditOpenResponse{}, errors.New("invalid audit response")
	}
	return resp, nil
}

func validateAuditRules(rules []egress.RuleIdentity) error {
	if len(rules) == 0 || len(rules) > egress.MaxExpansion {
		return errors.New("invalid audit rule count")
	}
	for idx, rule := range rules {
		if rule.Number != idx {
			return errors.New("invalid audit rule number")
		}
		if idx == 0 {
			if rule.ID != "terminal-deny" || rule.Class != "deny" {
				return errors.New("invalid denial identity")
			}
		} else if !auditAllowClass(rule.Class) || !validSHA256Hex(rule.ID) {
			return errors.New("invalid allowed rule identity")
		}
	}
	return nil
}

func auditAllowClass(class string) bool {
	return class == "workload" || class == "dns" || class == "infrastructure" || class == "broker"
}

// AuditMessage contains sanitized observations only. Loss count units are
// explicit: decode is received records, kernel_sequence is sequence positions,
// and unknown intervals never claim an exact number of lost connections.
type AuditMessage struct {
	Version        int             `json:"version"`
	Kind           string          `json:"kind"`
	SandboxID      string          `json:"sandboxID"`
	Birth          string          `json:"birth"`
	BootID         string          `json:"bootID"`
	PolicyDigest   string          `json:"policyDigest"`
	Generation     uint32          `json:"generation"`
	ReceivedAt     time.Time       `json:"receivedAt"`
	Receipt        *NetworkReceipt `json:"receipt,omitempty"`
	Packet         *nflog.Packet   `json:"packet,omitempty"`
	RuleID         string          `json:"ruleID,omitempty"`
	Class          string          `json:"class,omitempty"`
	Verdict        string          `json:"verdict,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	LostCountKnown bool            `json:"lostCountKnown"`
	Count          uint64          `json:"count,omitzero"`
}

type AuditStream struct {
	id       string
	helperID string
	pending  *AuditMessage

	cmd     *exec.Cmd
	output  io.ReadCloser
	scanner *bufio.Scanner
	cancel  context.CancelFunc

	// Published rule slices are immutable. Never hold stateMu while sending
	// events: a slow consumer must not block a policy refresh.
	stateMu sync.RWMutex
	receipt NetworkReceipt
	rules   []egress.RuleIdentity

	inProcess  bool
	events     chan AuditMessage
	streamErr  error // published by closing events
	done       chan struct{}
	stopCh     chan struct{}
	stopCancel func() bool
	closeOnce  sync.Once
	wakeMu     sync.Mutex
	polledFile *os.File
	wakeClosed bool
}

func (s *AuditStream) IsInProcess() bool { return s != nil && s.inProcess }

// UpdateReceipt switches generations without detaching the namespace's reader.
func (s *AuditStream) UpdateReceipt(receipt NetworkReceipt, rules []egress.RuleIdentity) error {
	if !s.IsInProcess() {
		return errors.New("in-process audit stream required")
	}
	if receipt.Validate() != nil || validateAuditRules(rules) != nil {
		return auditReasonFailure("network_policy_receipt_invalid")
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if receipt.Birth != s.receipt.Birth || receipt.BootID != s.receipt.BootID || receipt.Generation < s.receipt.Generation {
		return auditReasonFailure("network_policy_receipt_invalid")
	}
	if receipt.Generation == s.receipt.Generation {
		if receipt != s.receipt || !slices.Equal(rules, s.rules) {
			return auditReasonFailure("network_policy_receipt_invalid")
		}
		return nil
	}
	// An unchanged filter epoch must still denote the same rule identities.
	if receipt.FilterGeneration() < s.receipt.FilterGeneration() ||
		receipt.FilterGeneration() == s.receipt.FilterGeneration() &&
			(receipt.PolicyDigest != s.receipt.PolicyDigest || !slices.Equal(rules, s.rules)) {
		return auditReasonFailure("network_policy_receipt_invalid")
	}
	s.receipt, s.rules = receipt, slices.Clone(rules)
	return nil
}

type auditHelperErrors struct {
	data     [1024]byte
	length   int
	overflow bool
}

func (e *auditHelperErrors) Write(p []byte) (int, error) {
	n := copy(e.data[e.length:], p)
	e.length += n
	e.overflow = e.overflow || n != len(p)
	return len(p), nil
}

// Never return helper text, paths, arguments or unknown/truncated diagnostics.
// Only whole fixed helper reasons map to this finite operator-facing vocabulary.
func (e *auditHelperErrors) code() string {
	if e.overflow {
		return ""
	}
	switch strings.TrimSpace(string(e.data[:e.length])) {
	case "egress_not_permitted":
		return "egress_not_permitted"
	case "egress_restore_incompatible":
		return "egress_restore_incompatible"
	case "egress_expansion_limit":
		return "egress_expansion_limit"
	case "network policy receipt missing or incompatible":
		return "network_policy_receipt_invalid"
	case "network namespace identity mismatch":
		return "network_namespace_mismatch"
	case "compiled network receipt mismatch":
		return "network_plan_mismatch"
	case "installed network policy mismatch":
		return "network_enforcement_mismatch"
	case "nft projection inspection unavailable":
		return "nft_inspection_unavailable"
	case "audit reader already attached":
		return "audit_reader_already_attached"
	case "domain_set_full":
		return "domain_set_full"
	default:
		return ""
	}
}

func validateAuditAttachment(helper, id string, slot int, receipt NetworkReceipt) error {
	if !filepath.IsAbs(helper) || filepath.Clean(helper) != helper || !validID.MatchString(id) || slot < 1 || slot > 32767 || receipt.Validate() != nil {
		return auditReasonFailure("network_policy_receipt_invalid")
	}
	return nil
}

func auditDaemonFailure(message string) error {
	var diagnostic auditHelperErrors
	_, _ = diagnostic.Write([]byte(message))
	if code := diagnostic.code(); code != "" {
		return auditReasonFailure(code)
	}
	return errors.New("audit attachment receipt mismatch or unavailable")
}

// RefreshAuditRules re-verifies installed policy without binding another reader.
func RefreshAuditRules(ctx context.Context, helper, id string, slot int, receipt NetworkReceipt) ([]egress.RuleIdentity, error) {
	if err := validateAuditAttachment(helper, id, slot, receipt); err != nil {
		return nil, err
	}
	res, used, daemonErr := CallHelperDaemon(ctx, helper, "net-audit-rules", []string{"--id", id, "--slot", strconv.Itoa(slot)}, nil)
	if !used {
		return nil, errors.New("audit helper daemon unavailable")
	}
	if res.FD != nil {
		_ = res.FD.Close()
	}
	if daemonErr != nil {
		return nil, auditDaemonFailure(res.ErrMsg)
	}
	resp, err := DecodeAuditOpenResponse(res.Output)
	if err != nil || resp.Receipt != receipt {
		return nil, auditReasonFailure("network_policy_receipt_invalid")
	}
	return resp.Rules, nil
}

// OpenAudit attaches to the helper's native run and emits observations for the
// logical sandbox id. Only an absent or disabled daemon permits CLI fallback.
// The caller supplies a lifetime context, not a create-operation context.
func OpenAudit(ctx context.Context, helper, helperID, id string, slot int, receipt NetworkReceipt) (*AuditStream, error) {
	helperID = cmp.Or(helperID, id)
	if helperID != id && !validID.MatchString(id) {
		return nil, auditReasonFailure("network_policy_receipt_invalid")
	}
	if err := validateAuditAttachment(helper, helperID, slot, receipt); err != nil {
		return nil, err
	}
	attachCtx, attachCancel := context.WithTimeout(ctx, 15*time.Second)
	defer attachCancel()
	res, used, daemonErr := CallHelperDaemon(attachCtx, helper, "net-audit-open", []string{"--id", helperID, "--slot", strconv.Itoa(slot)}, nil)
	if used {
		if daemonErr != nil {
			if res.FD != nil {
				_ = res.FD.Close()
			}
			return nil, auditDaemonFailure(res.ErrMsg)
		}
		if res.FD == nil {
			return nil, errors.New("audit attachment receipt mismatch or unavailable")
		}
		resp, err := DecodeAuditOpenResponse(res.Output)
		if err != nil || resp.Receipt != receipt {
			_ = res.FD.Close()
			return nil, auditReasonFailure("network_policy_receipt_invalid")
		}
		return openInProcessAuditStream(ctx, id, resp.Receipt, resp.Rules, res.FD)
	}

	lifetime, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(lifetime, "sudo", "-n", helper, "net-audit", "--id", helperID, "--slot", strconv.Itoa(slot))
	cmd.WaitDelay = time.Second
	output, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	diagnostic := &auditHelperErrors{}
	cmd.Stderr = diagnostic
	if err = cmd.Start(); err != nil {
		cancel()
		output.Close()
		return nil, errors.New("audit helper unavailable")
	}
	stream := &AuditStream{cmd: cmd, output: output, scanner: bufio.NewScanner(output), id: id, helperID: helperID, receipt: receipt, cancel: cancel}
	stream.scanner.Buffer(make([]byte, 4096), 16<<10)
	type observation struct {
		message AuditMessage
		err     error
	}
	ready := make(chan observation, 1)
	go func() { message, err := stream.Next(); ready <- observation{message, err} }()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	var first AuditMessage
	select {
	case result := <-ready:
		first, err = result.message, result.err
	case <-timer.C:
		err = errors.New("audit attachment deadline")
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil || first.Kind != "attached" || first.Receipt == nil || *first.Receipt != receipt {
		cancel()
		output.Close()
		_ = cmd.Wait()
		if code := diagnostic.code(); code != "" {
			return nil, auditReasonFailure(code)
		}
		if errors.Is(err, ErrNetworkIntegrity) || err == nil {
			return nil, &auditAttachmentError{reason: "network_policy_receipt_invalid", integrity: true}
		}
		return nil, errors.New("audit attachment receipt mismatch or unavailable")
	}
	stream.pending = &first
	return stream, nil
}

func (s *AuditStream) Next() (AuditMessage, error) {
	if s.pending != nil {
		message := *s.pending
		s.pending = nil
		return message, nil
	}
	if s.inProcess {
		if message, ok := <-s.events; ok {
			return message, nil
		}
		if s.streamErr != nil {
			return AuditMessage{}, s.streamErr
		}
		return AuditMessage{}, io.EOF
	}
	if !s.scanner.Scan() {
		if s.scanner.Err() != nil {
			return AuditMessage{}, errors.New("audit stream unavailable")
		}
		return AuditMessage{}, io.EOF
	}
	var message AuditMessage
	d := json.NewDecoder(bytes.NewReader(s.scanner.Bytes()))
	d.DisallowUnknownFields()
	if d.Decode(&message) != nil || d.Decode(new(any)) != io.EOF || message.Version != 1 || message.SandboxID != cmp.Or(s.helperID, s.id) || message.Birth != s.receipt.Birth || message.BootID != s.receipt.BootID || message.PolicyDigest != s.receipt.PolicyDigest || message.Generation != s.receipt.Generation || message.ReceivedAt.IsZero() {
		return AuditMessage{}, &auditAttachmentError{reason: "network_policy_receipt_invalid", integrity: true}
	}
	switch message.Kind {
	case "attached":
		if message.Receipt == nil || *message.Receipt != s.receipt || message.LostCountKnown || message.Count != 0 || message.Reason != "attach" {
			return AuditMessage{}, &auditAttachmentError{reason: "network_policy_receipt_invalid", integrity: true}
		}
	case "heartbeat":
		if message.Packet != nil || message.Receipt != nil || message.Count != 0 {
			return AuditMessage{}, errors.New("invalid audit heartbeat")
		}
	case "loss":
		switch message.Reason {
		case "attach", "decode", "kernel_sequence", "sequence_unavailable", "netlink_overrun", "framing", "counter_discontinuity":
		default:
			return AuditMessage{}, errors.New("invalid audit loss reason")
		}
		known := message.Reason == "decode" || message.Reason == "kernel_sequence"
		if message.LostCountKnown != known || (known && message.Count == 0) || (!known && message.Count != 0) {
			return AuditMessage{}, errors.New("invalid audit loss units")
		}
	case "packet":
		if message.Packet == nil || message.Packet.Generation != s.receipt.Generation || validateAuditPacket(message) != nil {
			return AuditMessage{}, errors.New("invalid audit packet identity")
		}
	default:
		return AuditMessage{}, errors.New("invalid audit observation kind")
	}
	message.SandboxID = s.id
	return message, nil
}

func (s *AuditStream) Close() error {
	if s.inProcess {
		s.closeOnce.Do(func() {
			if s.stopCancel != nil {
				s.stopCancel()
			}
			s.triggerStop()
			<-s.done
		})
		return nil
	}
	_ = s.output.Close()
	s.cancel()
	// The reader checks this pipe on its finite heartbeat timeout; closing a
	// stream does not delete firewall state or assert absence of its VM.
	return s.cmd.Wait()
}

func validateAuditPacket(m AuditMessage) error {
	p := m.Packet
	if p == nil || (p.Family != 4 && p.Family != 6) || p.SourceIP.Zone() != "" || p.DestinationIP.Zone() != "" {
		return errors.New("invalid audit IP family")
	}
	if p.Rule == 0 {
		if m.Verdict != "deny" || m.Class != "deny" || m.RuleID != "terminal-deny" {
			return errors.New("invalid denial identity")
		}
	} else {
		if m.Verdict != "allow" || !auditAllowClass(m.Class) {
			return errors.New("invalid allowed rule class")
		}
		if !validSHA256Hex(m.RuleID) {
			return errors.New("invalid audit rule digest")
		}
	}
	if p.Protocol != "tcp" && p.Protocol != "udp" && p.Protocol != "other" {
		return errors.New("invalid audit transport")
	}
	if p.Ports != nil {
		if p.TupleUnavailable != "" || (p.Protocol != "tcp" && p.Protocol != "udp") || !p.SourceIP.IsValid() || !p.DestinationIP.IsValid() || (p.Family == 4) != p.SourceIP.Is4() || (p.Family == 4) != p.DestinationIP.Is4() {
			return errors.New("invalid audit tuple")
		}
	} else {
		switch p.TupleUnavailable {
		case "ipv4_header", "ipv6_header", "noninitial_fragment", "extension_limit", "truncated_extension", "unsupported_transport", "truncated_transport", "unsupported_jumbogram":
		default:
			return errors.New("invalid tuple availability")
		}
	}
	return nil
}

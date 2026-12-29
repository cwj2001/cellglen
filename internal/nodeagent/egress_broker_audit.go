package nodeagent

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const (
	brokerAuditQueueCapacity = 4096
	brokerAuditDrainTimeout  = 2 * time.Second
	brokerAuditPutTimeout    = 500 * time.Millisecond
)

var (
	brokerAuditSource = netip.MustParseAddr("172.30.0.2")
	brokerAuditDest   = netip.MustParseAddr(firecracker.GuestHostAlias)
)

func brokerAuditIdentity(slot int, receipt firecracker.NetworkReceipt) egressbroker.AuditIdentity {
	return egressbroker.AuditIdentity{
		Birth: receipt.Birth, ReceiptGen: receipt.Generation, Slot: slot,
		BootID: receipt.BootID, PolicyDigest: receipt.PolicyDigest,
	}
}

func (a *Agent) recordBrokerAuditEvent(ev egressbroker.AuditEvent) {
	r := a.egressAudit
	if r == nil || r.store == nil || ev.SandboxID == "" {
		return
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = a.wallTime().UTC()
	}
	dstPort := ev.Port
	if dstPort == 0 {
		dstPort = 443
	}
	verdict := "deny"
	if ev.Verdict == "allow" {
		verdict = "allow"
	}
	reason := ev.Reason
	if reason == "" {
		if verdict == "allow" {
			reason = "allowed"
		} else {
			reason = "denied"
		}
	}
	// Preserve the empty method for TLS denials, but never drop a denial
	// just because the client sent a noncanonical HTTP method.
	if len(ev.Method) > 16 || strings.IndexFunc(ev.Method, func(c rune) bool { return c < 'A' || c > 'Z' }) >= 0 {
		ev.Method = "INVALID"
	}
	id := ev.AuditIdentity
	rec := egressaudit.Record{
		SandboxID: ev.SandboxID, Owner: a.cfg.ID, Slot: id.Slot, Birth: id.Birth,
		BootID: id.BootID, PolicyDigest: id.PolicyDigest, Generation: id.ReceiptGen,
		Kind: "broker_request", Class: "broker", Verdict: verdict, RuleID: ev.RuleID,
		Packet: nflog.Packet{
			Family: 4, Protocol: "tcp", SourceIP: brokerAuditSource, DestinationIP: brokerAuditDest,
			Ports: &nflog.Ports{Destination: dstPort},
		},
		Broker: &egressaudit.BrokerObservation{
			Host: ev.Host, Port: ev.Port, Method: ev.Method, Status: ev.Status, Reason: reason,
		},
		First: ts, Last: ts, Count: 1, Epoch: r.store.Epoch(),
	}
	if !egressaudit.ValidRecord(rec) {
		return
	}

	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	if r.auditClosed {
		return
	}
	select {
	case r.auditQueue <- rec:
	default:
		// Loss only takes the store's counter lock, not its SQLite writer lock.
		r.store.Loss("collector_queue", 1, time.Now().UTC())
	}
}

func (r *egressAuditRuntime) startBrokerAudit(put func(context.Context, egressaudit.Record) (int64, error)) {
	ctx, cancel := context.WithCancel(context.Background())
	r.auditCancel = cancel
	r.auditQueue = make(chan egressaudit.Record, brokerAuditQueueCapacity)
	r.auditDone = make(chan struct{})
	go func() {
		defer close(r.auditDone)
		for rec := range r.auditQueue {
			if ctx.Err() != nil {
				// Cancellation only follows sealing. Discard all unattempted
				// records without holding them until the runtime is collected.
				lost := uint64(1)
				for range r.auditQueue {
					lost++
				}
				r.store.Loss("collector_queue", lost, time.Now().UTC())
				return
			}
			putCtx, cancelPut := context.WithTimeout(ctx, brokerAuditPutTimeout)
			_, err := put(putCtx, rec)
			cancelPut()
			if err != nil {
				r.store.Loss("store", 1, time.Now().UTC())
			}
		}
	}()
}

// Called after the broker stops accepting handshakes and joins its producers.
func (r *egressAuditRuntime) stopBrokerAudit() {
	if r.auditQueue == nil {
		return
	}
	r.auditMu.Lock()
	if !r.auditClosed {
		r.auditClosed = true
		close(r.auditQueue)
		deadline := time.AfterFunc(brokerAuditDrainTimeout, r.auditCancel)
		defer deadline.Stop()
		defer r.auditCancel()
	}
	r.auditMu.Unlock()
	<-r.auditDone
}

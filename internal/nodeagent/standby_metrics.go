package nodeagent

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// All dimensions are closed sets. No template, execution, native ID or error
// string is stored as a metric label.
type standbyState uint8

const (
	standbyFilling standbyState = iota
	standbyReady
	standbyClaiming
	standbyRetiring
	standbyFenced
)

type standbyReason uint8

const (
	evictMemory standbyReason = iota
	evictDisk
	evictInodes
	evictSlots
	evictBalloon
	evictDemotion
	evictTTL
	evictStale
	evictDrain
	evictRetry
	evictFill
)

const (
	suppressQuiet = iota
	suppressForeground
	suppressTemplate
	suppressCapacity
	suppressPressure
	suppressPrepare
)

const (
	claimMiss = iota
	claimSuccess
	claimTransfer
	claimRejected
	claimFailed
	claimFenced
)

var standbyStates = [...]string{"filling", "ready", "claiming", "retiring", "fenced"}
var standbyReasons = [...]string{"memory", "disk", "inodes", "slots", "balloon", "demotion", "ttl", "stale", "drain", "retry", "fill"}
var standbySuppressions = [...]string{"quiet", "foreground", "template", "capacity", "pressure", "prepare"}
var standbyStages = [...]string{"miss", "claimed", "transfer", "rejected", "failed", "fenced"}

type standbyMetrics struct {
	claims      [len(standbyStages)]uint64
	fallbacks   uint64
	evictions   [len(standbyReasons)]uint64
	duration    [len(standbyReasons)]time.Duration
	unrecovered [len(standbyReasons)]uint64
	suppressed  [len(standbySuppressions)]uint64
}

func (p *standbyPool) writeMetrics(w io.Writer) error {
	var states [len(standbyStates)]int
	p.mu.Lock()
	for _, e := range p.entries {
		states[e.state]++
	}
	states[standbyFenced] += len(p.recovered)
	m := p.metrics
	p.mu.Unlock()
	var b strings.Builder
	header := func(name, kind, help string) {
		fmt.Fprintf(&b, "# HELP cellglen_standby_%s %s\n# TYPE cellglen_standby_%s %s\n", name, help, name, kind)
	}
	header("pool", "gauge", "Local standby births by state.")
	for i, state := range standbyStates {
		fmt.Fprintf(&b, "cellglen_standby_pool{state=%q} %d\n", state, states[i])
	}
	header("claims_total", "counter", "Standby claim outcomes.")
	for i, stage := range standbyStages {
		fmt.Fprintf(&b, "cellglen_standby_claims_total{stage=%q} %d\n", stage, m.claims[i])
	}
	header("fallbacks_total", "counter", "Cold launches after proven standby retirement.")
	fmt.Fprintf(&b, "cellglen_standby_fallbacks_total{stage=%q} %d\n", standbyStages[claimRejected], m.fallbacks)
	header("evictions_total", "counter", "Standby eviction attempts.")
	for i, reason := range standbyReasons {
		fmt.Fprintf(&b, "cellglen_standby_evictions_total{reason=%q} %d\n", reason, m.evictions[i])
	}
	header("eviction_duration_seconds_total", "counter", "Time spent retiring standbys and awaiting resource observations.")
	for i, reason := range standbyReasons {
		fmt.Fprintf(&b, "cellglen_standby_eviction_duration_seconds_total{reason=%q} %g\n", reason, m.duration[i].Seconds())
	}
	header("unrecovered_victims_total", "counter", "Evicted births without confirmed retirement.")
	for i, reason := range standbyReasons {
		fmt.Fprintf(&b, "cellglen_standby_unrecovered_victims_total{reason=%q} %d\n", reason, m.unrecovered[i])
	}
	header("refill_suppressed_total", "counter", "Suppressed standby replenishment attempts.")
	for i, reason := range standbySuppressions {
		fmt.Fprintf(&b, "cellglen_standby_refill_suppressed_total{reason=%q} %d\n", reason, m.suppressed[i])
	}
	_, err := io.WriteString(w, b.String())
	return err
}

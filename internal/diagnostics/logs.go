package diagnostics

import (
	"strconv"
	"strings"
	"time"
)

const MaxSerialBytes = 16 << 10

// A missing code or signal means the wait status was not observed, not that
// the VM exited cleanly. OOMKilled requires host cgroup evidence.
type VMExit struct {
	Timestamp time.Time `json:"timestamp"`
	Reason    string    `json:"reason"`
	ExitCode  *int      `json:"exitCode,omitempty"`
	Signal    int       `json:"signal,omitempty"`
	OOMKilled bool      `json:"oomKilled"`
}

type SandboxLogs struct {
	SandboxID  string    `json:"sandboxID"`
	State      string    `json:"state"`
	Exit       *VMExit   `json:"exit,omitempty"`
	SerialAt   time.Time `json:"serialAt,omitzero"`
	SerialTail []string  `json:"serialTail"`
}

// Serial consoles are guest-controlled. Project diagnostic phrases only; in
// particular, never copy guest arguments, environment values, credentials,
// broker placeholders, or even a partial line starting inside a secret.
var serialPhrases = [...]string{
	"kernel panic - not syncing", "kernel panic", "unable to mount root fs", "no working init found",
	"attempted to kill init", "out of memory: killed process", "memory cgroup out of memory", "oom-kill", "out of memory",
	"segfault", "general protection fault", "invalid opcode", "soft lockup", "hard lockup", "call trace:",
	"read-only file system", "no space left on device", "i/o error", "ext4-fs error", "permission denied",
	"failed to start", "failed to load", "failed to mount", "connection refused", "timed out", "fatal error",
	"shutting down", "reboot: restarting system", "reboot: power down", "power down", "system halted",
	"linux version", "booting linux", "mounted root", "run /init as init process", "started", "ready",
	"panic", "fatal", "error", "warning", "failed", "firecracker", "cellglen-envd",
}

func SerialMessage(line string) string {
	lower := strings.ToLower(line)
	for _, phrase := range serialPhrases {
		if strings.Contains(lower, phrase) {
			return phrase
		}
	}
	return "[redacted]"
}

func ParseLogSince(value string) (time.Time, bool) {
	if since, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return since, true
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds > 253402300799 { // Last second encodable in RFC3339.
		return time.Time{}, false
	}
	return time.Unix(int64(seconds), 0).UTC(), true
}

// Filter applies since to each observation independently. Serial logs have
// only a file mtime, not reliable per-line guest clocks.
func (l *SandboxLogs) Filter(since time.Time, limit int) {
	if l.Exit != nil && l.Exit.Timestamp.Before(since) {
		l.Exit = nil
	}
	if l.SerialAt.Before(since) {
		l.SerialTail = nil
		l.SerialAt = time.Time{}
	}
	if limit == 0 {
		limit = DefaultLimit
	}
	if len(l.SerialTail) > limit {
		l.SerialTail = l.SerialTail[len(l.SerialTail)-limit:]
	}
	if l.SerialTail == nil {
		l.SerialTail = []string{}
	}
}

// Valid checks the same closed vocabulary on the receiving side of mTLS.
func (l SandboxLogs) Valid(q Query) bool {
	if l.SandboxID != q.SandboxID || l.SerialTail == nil || len(l.SerialTail) > MaxLimit ||
		(q.Limit != 0 && len(l.SerialTail) > q.Limit) || (q.Limit == 0 && len(l.SerialTail) > DefaultLimit) ||
		(len(l.SerialTail) != 0 && (l.SerialAt.IsZero() || l.SerialAt.Before(q.Since))) {
		return false
	}
	for _, line := range l.SerialTail {
		if !ValidSerialMessage(line) {
			return false
		}
	}
	return l.Exit == nil || (l.Exit.Valid() && !l.Exit.Timestamp.Before(q.Since))
}

func ValidSerialMessage(line string) bool {
	return len(line) <= 64 && SerialMessage(line) == line
}

// Valid checks exit evidence independently of the caller's time filter.
func (e VMExit) Valid() bool {
	if e.Timestamp.IsZero() || e.Signal < 0 || e.Signal > 64 ||
		(e.ExitCode != nil && (e.Signal != 0 || *e.ExitCode < 0 || *e.ExitCode > 255)) {
		return false
	}
	switch e.Reason {
	case "oom_killed":
		return e.OOMKilled
	case "exited":
		return !e.OOMKilled && e.ExitCode != nil
	case "signaled":
		return !e.OOMKilled && e.Signal != 0
	case "stopped":
		return !e.OOMKilled && e.ExitCode == nil && e.Signal == 0
	default:
		return false
	}
}

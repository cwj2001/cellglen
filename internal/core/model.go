package core

import (
	"errors"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
	"net/netip"
	"strconv"
	"time"
)

// Storage is trusted platform configuration, never a sandbox creation option.
// Addresses pins IPv4 egress destinations; "host" is valid only for
// host.cellglen.internal. CredentialsFile contains accessKey/secretKey JSON.
type Storage struct {
	Endpoint        string   `json:"endpoint"`
	Bucket          string   `json:"bucket"`
	Region          string   `json:"region"`
	Addresses       []string `json:"addresses"`
	CredentialsFile string   `json:"credentialsFile"`
	CAFile          string   `json:"caFile"`
	ReadinessSHA256 string   `json:"readinessSha256"`
}

// The operator preinstalls this bounded, non-business object in each bucket.
const ReadinessPath = "/dataset/.cellglen-readiness"
const MaxReadinessBytes = 4096

// StorageBinding selects an operator-configured mount resource. It is not an
// identity, authorization scope or quota domain.
type StorageBinding struct {
	ID      string  `json:"id"`
	Storage Storage `json:"storage"`
}

// ValidateStorageMode preserves the empty legacy representation. Callers resolve
// legacy default/inheritance before validating an authoritative selection.
func ValidateStorageMode(mode, bindingID string) error {
	switch mode {
	case "", "binding":
		if bindingID != "" {
			return nil
		}
	case "none":
		if bindingID == "" {
			return nil
		}
	}
	return errors.New("invalid storage mode or binding")
}

// Empty reports whether no business storage configuration was supplied.
func (s Storage) Empty() bool {
	return s.Endpoint == "" && s.Bucket == "" && s.Region == "" &&
		len(s.Addresses) == 0 && s.CredentialsFile == "" && s.CAFile == "" && s.ReadinessSHA256 == ""
}

type Credentials struct {
	AccessKey string `json:"accessKey"`
	SecretKey string `json:"secretKey"`
}

// A missing code or signal means the wait status was not observed, not that
// the VM exited cleanly. OOMKilled requires host cgroup evidence.
type VMExit struct {
	Timestamp time.Time `json:"timestamp"`
	Reason    string    `json:"reason"`
	ExitCode  *int      `json:"exitCode,omitempty"`
	Signal    int       `json:"signal,omitempty"`
	OOMKilled bool      `json:"oomKilled"`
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

type Instance struct {
	Placement        Placement        `json:"-"`
	QoS              *qos.WorkloadQoS `json:"-"` // Original caller intent, never the launch-time budget.
	Egress           egress.Captured  `json:"-"`
	Owner            ExecutionOwner   `json:"-"`
	EnvdObservation  EnvdObservation  `json:"-"`
	envdApplicable   EnvdObservation
	envdOwner        ExecutionOwner
	ID               string            `json:"id"`
	StorageBindingID string            `json:"-"`
	StorageMode      string            `json:"-"`
	TemplateID       string            `json:"templateId"`
	State            string            `json:"state"`
	ErrorCode        string            `json:"errorCode,omitempty"` // Failed read projections only.
	Exit             *VMExit           `json:"exit,omitempty"`
	Ports            []PortMapping     `json:"-"`
	AccessToken      string            `json:"-"`
	CPUCount         int               `json:"cpuCount"`
	MemoryMB         int               `json:"memoryMB"`
	DiskSizeMB       int               `json:"diskSizeMB"`
	CreatedAt        time.Time         `json:"createdAt"`
	ExpiresAt        time.Time         `json:"expiresAt"`
	Metadata         map[string]string `json:"metadata"`
	EnvVars          map[string]string `json:"-"`

	AutoPause               bool `json:"autoPause,omitempty"`
	AutoPauseTimeoutSeconds int  `json:"-"`
	DisableAutoResume       bool `json:"-"`
}

// TrafficAutoResume preserves the original wake-on-traffic behavior for
// auto-paused sandboxes unless the caller explicitly opted out.
func (s Instance) TrafficAutoResume() bool { return s.AutoPause && !s.DisableAutoResume }

func (s Instance) RawURL() string {
	port, ok := s.HostPort(EnvdPort)
	if !ok {
		return ""
	}
	return "http://127.0.0.1:" + strconv.Itoa(port)
}

func (s Instance) PeerURL(peer netip.Addr, guestPort int) (string, bool) {
	if !peer.IsValid() || !peer.Is4() || peer.Is4In6() || peer.Zone() != "" ||
		guestPort < 1 || guestPort > 65535 || !s.HasGuestPort(guestPort) {
		return "", false
	}
	return "http://" + netip.AddrPortFrom(peer, uint16(guestPort)).String(), true
}

type Snapshot struct {
	Egress           egress.Captured `json:"-"`
	Owner            ExecutionOwner  `json:"-"`
	ID               string          `json:"id"`
	StorageBindingID string          `json:"-"`
	StorageMode      string          `json:"-"`
	SourceID         string          `json:"sourceId"`
	EngineRef        string          `json:"-"`
	AccessToken      string          `json:"-"`
	State            string          `json:"state"`
	Endpoint         string          `json:"-"`
	Bucket           string          `json:"-"`
	CreatedAt        time.Time       `json:"createdAt"`
}

// ExecutionOwner is private routing and fencing state, not public API metadata.
type ExecutionOwner struct {
	NodeID      string `json:"nodeId"`
	Incarnation string `json:"incarnation"`
	Generation  uint64 `json:"generation"`
}

type NodeConfig struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	// Empty means no static default; serving must prove catalog capability.
	TemplateID   string `json:"templateId"`
	MaxInstances int    `json:"maxInstances"`
	PortMin      int    `json:"portMin"`
	PortMax      int    `json:"portMax"`
	CPUCount     int    `json:"cpuCount"`
	MemoryMB     int    `json:"memoryMB"`
	DiskSizeMB   int    `json:"diskSizeMB"`
}

// CanRetainRegistration is shared by directory planning and the store's
// transactional proof gate. The embedded Firecracker node settles port custody
// in its own journal before serving. Remote range changes still require proof.
func (n NodeConfig) CanRetainRegistration(next NodeConfig) bool {
	n.MaxInstances = next.MaxInstances
	if n.Address == "" {
		n.PortMin, n.PortMax = next.PortMin, next.PortMax
	}
	return n == next
}

// NodeHardwareFingerprint describes host capabilities, not node identity or
// allocatable capacity. Unknown observations are omitted where applicable.
type NodeHardwareFingerprint struct {
	Architecture        string `json:"architecture"`
	CPUModel            string `json:"cpuModel,omitempty"`
	VCPUs               int    `json:"vcpus"`
	TotalRAMBytes       uint64 `json:"totalRAMBytes,omitempty"`
	KernelRelease       string `json:"kernelRelease,omitempty"`
	KVMAvailable        bool   `json:"kvmAvailable"`
	VhostVSockAvailable bool   `json:"vhostVSockAvailable"`
	StateFilesystem     string `json:"stateFilesystem,omitempty"`
}

type NodeHeartbeat struct {
	ID               string                   `json:"id"`
	Incarnation      string                   `json:"incarnation"`
	TemplateID       string                   `json:"templateId"`
	CPUCount         int                      `json:"cpuCount"`
	MemoryMB         int                      `json:"memoryMB"`
	DiskSizeMB       int                      `json:"diskSizeMB"`
	Accepting        bool                     `json:"accepting"`
	CPUCapacityMilli int64                    `json:"cpuCapacityMilli"`
	MemoryPoolBytes  uint64                   `json:"memoryPoolBytes"`
	ActiveInstances  int                      `json:"activeInstances"`
	ReadyTemplates   []string                 `json:"readyTemplates,omitempty"`
	Hardware         *NodeHardwareFingerprint `json:"hardware,omitempty"`
}

const (
	NodeReady    = "ready"
	NodeDraining = "draining"
	NodeJoining  = "joining"
)

type Node struct {
	NodeConfig
	Incarnation   string    `json:"incarnation"`
	State         string    `json:"state"`
	LastHeartbeat time.Time `json:"lastHeartbeat"`
	LeaseUntil    time.Time `json:"leaseUntil"`
	// LeaseFresh reflects controller-evaluated heartbeat lease freshness.
	LeaseFresh           bool                     `json:"leaseFresh"`
	TieredDemotionSource string                   `json:"tieredDemotionSource,omitempty"`
	Accepting            bool                     `json:"accepting"`
	CPUCapacityMilli     int64                    `json:"cpuCapacityMilli"`
	MemoryPoolBytes      uint64                   `json:"memoryPoolBytes"`
	ActiveInstances      int                      `json:"activeInstances"`
	ReadyTemplates       []string                 `json:"readyTemplates,omitempty"`
	Hardware             *NodeHardwareFingerprint `json:"hardware,omitempty"`
}

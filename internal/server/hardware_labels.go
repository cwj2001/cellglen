package server

import (
	"maps"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

const hardwareLabelPrefix = "hw.cellglen.io/"

// Caller holds d.mu. A missing report (including from older agents) does not
// erase hardware evidence already observed for this exact owner.
func (n *executionNode) projectHardware(h *core.NodeHardwareFingerprint) {
	if h == nil || n.labelHardware != nil && *n.labelHardware == *h {
		return
	}
	n.labelHardware = h
	kernel := h.KernelRelease
	if ValidateLabelValue(kernel) != nil {
		kernel = strings.ReplaceAll(kernel[:min(len(kernel), MaxLabelValueLength)], "+", "-")
		kernel = strings.TrimRight(kernel, "_.-")
	}
	n.hardwareLabels = map[string]string{
		hardwareLabelPrefix + "arch":        h.Architecture,
		hardwareLabelPrefix + "cpu-model":   hardwareSlug(strings.ToLower(h.CPUModel)),
		hardwareLabelPrefix + "ram-gib":     strconv.FormatUint(h.TotalRAMBytes>>30, 10),
		hardwareLabelPrefix + "kernel":      kernel,
		hardwareLabelPrefix + "state-fs":    h.StateFilesystem,
		hardwareLabelPrefix + "kvm":         strconv.FormatBool(h.KVMAvailable),
		hardwareLabelPrefix + "vhost-vsock": strconv.FormatBool(h.VhostVSockAvailable),
	}
}

func hardwareSlug(value string) string {
	var out strings.Builder
	dash := false
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			dash = out.Len() > 0
			continue
		}
		if out.Len()+1 > MaxLabelValueLength || dash && out.Len()+2 > MaxLabelValueLength {
			break
		}
		if dash {
			out.WriteByte('-')
			dash = false
		}
		out.WriteByte(c)
	}
	return out.String()
}

// effectiveNodeLabels returns a borrowed, immutable view under d.mu. Never
// let stored pre-upgrade labels impersonate read-only hardware observations.
func (d *executionRouter) effectiveNodeLabels(n *executionNode, operator map[string]string) map[string]string {
	var hardware map[string]string
	if n != nil {
		hardware = n.hardwareLabels
	}
	if len(operator) == 0 {
		return hardware
	}
	if len(hardware) == 0 {
		reserved := false
		for key := range operator {
			if strings.HasPrefix(key, hardwareLabelPrefix) {
				reserved = true
				break
			}
		}
		if !reserved {
			return operator
		}
	}
	labels := make(map[string]string, len(hardware)+len(operator))
	maps.Copy(labels, hardware)
	for key, value := range operator {
		if !strings.HasPrefix(key, hardwareLabelPrefix) {
			labels[key] = value
		}
	}
	return labels
}

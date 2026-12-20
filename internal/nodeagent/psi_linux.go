//go:build linux

package nodeagent

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ReadCgroupPSI samples memory and I/O pressure from one cgroup v2 directory.
func ReadCgroupPSI(cgroupRoot string) (PSISnapshot, error) {
	root := cmp.Or(cgroupRoot, "/sys/fs/cgroup")
	var snap PSISnapshot
	var err error
	snap.Memory, err = readPSIFile(filepath.Join(root, "memory.pressure"))
	if err == nil {
		snap.IO, err = readPSIFile(filepath.Join(root, "io.pressure"))
	}
	if err != nil {
		// ENOTSUP and EOPNOTSUPP are aliases on Linux.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EOPNOTSUPP) {
			return PSISnapshot{}, ErrPSIUnsupported
		}
		return PSISnapshot{}, err
	}
	snap.SampledAt = time.Now()
	snap.Supported = true
	return snap, nil
}

func readPSIFile(path string) (PSIResource, error) {
	f, err := os.Open(path)
	if err != nil {
		return PSIResource{}, err
	}
	defer f.Close()
	const limit = 4 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return PSIResource{}, err
	}
	if len(raw) == limit {
		// Do not accept a truncated total or read past the limit to probe for EOF.
		info, err := f.Stat()
		if err != nil {
			return PSIResource{}, err
		}
		if info.Size() > limit {
			return PSIResource{}, fmt.Errorf("%s: PSI data exceeds %d bytes", path, limit)
		}
	}
	p, err := ParsePSIPressure(string(raw))
	if err != nil {
		return PSIResource{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// The parser and policy are identical in psi_linux.go and psi_other.go.
var ErrPSIUnsupported = errors.New("cgroup PSI unsupported")

// PSILine reports stall percentages and cumulative stall time in microseconds.
type PSILine struct {
	Avg10, Avg60, Avg300 float64
	Total                uint64
}

type PSIResource struct {
	Some, Full PSILine
}

type PSISnapshot struct {
	Memory, IO PSIResource
	SampledAt  time.Time
	Supported  bool
}

// ParsePSIPressure accepts either row order and any order of the four fields.
func ParsePSIPressure(raw string) (PSIResource, error) {
	var result PSIResource
	pending := map[string]*PSILine{"some": &result.Some, "full": &result.Full}
	for line := range strings.Lines(raw) {
		var name string
		fields := make(map[string]string, 4)
		for token := range strings.FieldsSeq(line) {
			if name == "" {
				name = token
				continue
			}
			key, value, _ := strings.Cut(token, "=")
			if value == "" || fields[key] != "" || len(fields) == 4 {
				return PSIResource{}, fmt.Errorf("PSI %s: invalid or duplicate field %q", name, token)
			}
			fields[key] = value
		}
		if name == "" {
			continue
		}
		row := pending[name]
		if row == nil {
			return PSIResource{}, fmt.Errorf("PSI: unknown or duplicate line %q", name)
		}
		delete(pending, name)
		for _, avg := range []struct {
			key string
			dst *float64
		}{
			{"avg10", &row.Avg10}, {"avg60", &row.Avg60}, {"avg300", &row.Avg300},
		} {
			v, err := strconv.ParseFloat(fields[avg.key], 64)
			if err != nil || !(0 <= v && v <= 100) {
				return PSIResource{}, fmt.Errorf("PSI %s: invalid %s %q", name, avg.key, fields[avg.key])
			}
			*avg.dst = v
		}
		total, err := strconv.ParseUint(fields["total"], 10, 64)
		if err != nil {
			return PSIResource{}, fmt.Errorf("PSI %s: invalid total %q", name, fields["total"])
		}
		row.Total = total
	}
	if len(pending) != 0 {
		return PSIResource{}, errors.New("PSI: both some and full lines are required")
	}
	return result, nil
}

type PressureLevel uint8

const (
	PressureLevelNone PressureLevel = iota
	PressureLevelElevated
	PressureLevelHigh
)

func (l PressureLevel) String() string {
	switch l {
	case PressureLevelNone:
		return "none"
	case PressureLevelElevated:
		return "elevated"
	case PressureLevelHigh:
		return "high"
	default:
		return "unknown"
	}
}

// PSIPressureConfig uses percentages for watermarks. Zero selects the default.
type PSIPressureConfig struct {
	MemoryElevatedEnter float64 `json:"memoryElevatedEnter,omitempty"`
	MemoryElevatedExit  float64 `json:"memoryElevatedExit,omitempty"`
	MemoryHighEnter     float64 `json:"memoryHighEnter,omitempty"`
	MemoryHighExit      float64 `json:"memoryHighExit,omitempty"`
	MemoryFullHighEnter float64 `json:"memoryFullHighEnter,omitempty"`
	IOElevatedEnter     float64 `json:"ioElevatedEnter,omitempty"`
	IOElevatedExit      float64 `json:"ioElevatedExit,omitempty"`
	IOHighEnter         float64 `json:"ioHighEnter,omitempty"`
	IOHighExit          float64 `json:"ioHighExit,omitempty"`
	IOFullHighEnter     float64 `json:"ioFullHighEnter,omitempty"`
	FastFallRatio       float64 `json:"fastFallRatio,omitempty"`
}

type PSIDecision struct {
	Supported                   bool
	MemoryLevel, IOLevel, Level PressureLevel
	InflateBalloon              bool
	DeflateBalloon              bool
	HibernateTier2              bool
}

type psiWatermarks struct {
	elevatedEnter, elevatedExit float64
	highEnter, highExit         float64
	fullHighEnter               float64
}

func (w psiWatermarks) validate(resource string) error {
	if !(0 < w.elevatedExit && w.elevatedExit < w.elevatedEnter && w.elevatedEnter < w.highEnter && w.highEnter <= 100 &&
		w.elevatedExit < w.highExit && w.highExit < w.highEnter) {
		return fmt.Errorf("PSI %s: require increasing watermarks in (0, 100] with each exit below its enter", resource)
	}
	if !(0 < w.fullHighEnter && w.fullHighEnter <= 100) {
		return fmt.Errorf("PSI %s: full high watermark must be in (0, 100]", resource)
	}
	return nil
}

// PSIPressureController keeps independent memory and I/O hysteresis between samples.
type PSIPressureController struct {
	memory, io    psiWatermarks
	fastFallRatio float64

	mu   sync.Mutex
	last PSIDecision
}

func NewPSIPressureController(cfg PSIPressureConfig) (*PSIPressureController, error) {
	memory := psiWatermarks{
		elevatedEnter: cmp.Or(cfg.MemoryElevatedEnter, 1.5),
		elevatedExit:  cmp.Or(cfg.MemoryElevatedExit, 0.5),
		highEnter:     cmp.Or(cfg.MemoryHighEnter, 6),
		highExit:      cmp.Or(cfg.MemoryHighExit, 2.5),
		fullHighEnter: cmp.Or(cfg.MemoryFullHighEnter, 2),
	}
	if err := memory.validate("memory"); err != nil {
		return nil, err
	}
	io := psiWatermarks{
		elevatedEnter: cmp.Or(cfg.IOElevatedEnter, 5),
		elevatedExit:  cmp.Or(cfg.IOElevatedExit, 2),
		highEnter:     cmp.Or(cfg.IOHighEnter, 20),
		highExit:      cmp.Or(cfg.IOHighExit, 8),
		fullHighEnter: cmp.Or(cfg.IOFullHighEnter, 10),
	}
	if err := io.validate("I/O"); err != nil {
		return nil, err
	}
	ratio := cmp.Or(cfg.FastFallRatio, 0.5)
	if !(0 < ratio && ratio <= 1) {
		return nil, errors.New("PSI: fast fall ratio must be in (0, 1]")
	}
	return &PSIPressureController{memory: memory, io: io, fastFallRatio: ratio}, nil
}

func (p PSILine) smoothed(ratio float64) float64 {
	// Only a gradual decline carries debt from the longer window.
	if p.Avg10 >= p.Avg60 || p.Avg10 <= p.Avg60*ratio {
		return p.Avg10
	}
	return p.Avg10 + (1-ratio)*(p.Avg60-p.Avg10)
}

func (w psiWatermarks) level(p PSIResource, prev PressureLevel, ratio float64) PressureLevel {
	some := p.Some.smoothed(ratio)
	switch {
	case some >= w.highEnter || p.Full.smoothed(ratio) >= w.fullHighEnter || prev == PressureLevelHigh && some > w.highExit:
		return PressureLevelHigh
	case some >= w.elevatedEnter || prev >= PressureLevelElevated && some > w.elevatedExit:
		return PressureLevelElevated
	default:
		return PressureLevelNone
	}
}

// Evaluate gates disk-heavy hibernation on I/O pressure, but not balloon reclaim.
func (c *PSIPressureController) Evaluate(snap PSISnapshot) PSIDecision {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !snap.Supported {
		c.last = PSIDecision{}
		return c.last
	}
	memory := c.memory.level(snap.Memory, c.last.MemoryLevel, c.fastFallRatio)
	io := c.io.level(snap.IO, c.last.IOLevel, c.fastFallRatio)
	c.last = PSIDecision{
		Supported:      true,
		MemoryLevel:    memory,
		IOLevel:        io,
		Level:          max(memory, io),
		InflateBalloon: memory >= PressureLevelElevated,
		DeflateBalloon: memory == PressureLevelNone,
		HibernateTier2: memory == PressureLevelHigh && io < PressureLevelHigh,
	}
	return c.last
}

// Sample treats unavailable PSI as inactive. Other errors leave the last decision intact.
func (c *PSIPressureController) Sample(cgroupRoot string) (PSIDecision, error) {
	snap, err := ReadCgroupPSI(cgroupRoot)
	if err != nil && !errors.Is(err, ErrPSIUnsupported) {
		return PSIDecision{}, err
	}
	return c.Evaluate(snap), nil
}

func (c *PSIPressureController) Snapshot() PSIDecision {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

func (c *PSIPressureController) Reset() {
	c.mu.Lock()
	c.last = PSIDecision{}
	c.mu.Unlock()
}

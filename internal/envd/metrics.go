// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type MetricsResponse struct {
	TS         int64   `json:"ts"`
	CPUCount   int     `json:"cpu_count"`
	CPUUsedPct float64 `json:"cpu_used_pct"`
	MemTotal   uint64  `json:"mem_total"`
	MemUsed    uint64  `json:"mem_used"`
	MemCache   uint64  `json:"mem_cache"`
	DiskTotal  uint64  `json:"disk_total"`
	DiskUsed   uint64  `json:"disk_used"`
}

type cpuSample struct {
	total uint64
	idle  uint64
	valid bool
}

type metricsCollector struct {
	mu       sync.Mutex
	prevCPU  cpuSample
	procRoot string
	diskPath string
}

func newMetricsCollector() *metricsCollector {
	m := &metricsCollector{
		procRoot: "/proc",
		diskPath: "/",
	}
	m.prevCPU = readCPUSample(m.procRoot + "/stat")
	return m
}

func (m *metricsCollector) Collect() MetricsResponse {
	now := time.Now().UTC().Unix()
	cpus := readCPUCount(m.procRoot + "/cpuinfo")
	memTotal, memUsed, memCache := readMemInfo(m.procRoot + "/meminfo")
	diskTotal, diskUsed := readDiskUsage(m.diskPath)

	cur := readCPUSample(m.procRoot + "/stat")
	pct := 0.0
	m.mu.Lock()
	if m.prevCPU.valid && cur.valid && cur.total > m.prevCPU.total {
		dTotal := float64(cur.total - m.prevCPU.total)
		dIdle := float64(0)
		if cur.idle >= m.prevCPU.idle {
			dIdle = float64(cur.idle - m.prevCPU.idle)
		}
		if dTotal > 0 {
			pct = (1.0 - dIdle/dTotal) * 100.0
			if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
				pct = 0
			} else if pct > 100 {
				pct = 100
			}
		}
	}
	if cur.valid {
		m.prevCPU = cur
	}
	m.mu.Unlock()

	return MetricsResponse{
		TS:         now,
		CPUCount:   cpus,
		CPUUsedPct: math.Round(pct*100) / 100,
		MemTotal:   memTotal,
		MemUsed:    memUsed,
		MemCache:   memCache,
		DiskTotal:  diskTotal,
		DiskUsed:   diskUsed,
	}
}

func readCPUSample(statPath string) cpuSample {
	f, err := os.Open(statPath)
	if err != nil {
		return cpuSample{}
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuSample{}
		}
		var vals []uint64
		for _, tok := range fields[1:] {
			v, err := strconv.ParseUint(tok, 10, 64)
			if err != nil {
				return cpuSample{}
			}
			vals = append(vals, v)
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		idle := vals[3]
		if len(vals) > 4 {
			idle += vals[4] // iowait
		}
		return cpuSample{total: total, idle: idle, valid: true}
	}
	return cpuSample{}
}

func readCPUCount(cpuinfoPath string) int {
	f, err := os.Open(cpuinfoPath)
	if err != nil {
		return runtime.NumCPU()
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "processor") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "processor"))
			if strings.HasPrefix(rest, ":") {
				count++
			}
		}
	}
	if count <= 0 {
		return runtime.NumCPU()
	}
	return count
}

func readMemInfo(meminfoPath string) (total, used, cache uint64) {
	f, err := os.Open(meminfoPath)
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()
	var memTotal, memFree, memAvail, buffers, cached, sReclaimable uint64
	hasAvail := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		bytesVal := val * 1024
		switch fields[0] {
		case "MemTotal:":
			memTotal = bytesVal
		case "MemFree:":
			memFree = bytesVal
		case "MemAvailable:":
			memAvail = bytesVal
			hasAvail = true
		case "Buffers:":
			buffers = bytesVal
		case "Cached:":
			cached = bytesVal
		case "SReclaimable:":
			sReclaimable = bytesVal
		}
	}
	total = memTotal
	cache = cached + sReclaimable
	if cache > total {
		cache = total
	}
	if hasAvail {
		if total >= memAvail {
			used = total - memAvail
		}
	} else {
		reclaim := memFree + buffers + cached
		if total >= reclaim {
			used = total - reclaim
		}
	}
	return total, used, cache
}

func readDiskUsage(path string) (total, used uint64) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0
	}
	block := uint64(st.Frsize)
	if block == 0 {
		block = uint64(st.Bsize)
	}
	total = st.Blocks * block
	if st.Blocks >= st.Bavail {
		used = (st.Blocks - st.Bavail) * block
	}
	return total, used
}

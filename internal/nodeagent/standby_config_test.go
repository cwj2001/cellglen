package nodeagent

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestDecodeStandbyPoolConfig(t *testing.T) {
	managedID := "tpl-" + strings.Repeat("a", 64)
	input := `{"standbyPool":{"enabled":true,"maxTotalStandbys":3,"maxMemoryBytes":8589934592,"idleTTLSeconds":15,"templates":[{"templateId":"base.v1","targetCount":2},{"templateId":"` + managedID + `","targetCount":1}]}}`
	got, err := decodeNodeConfig(strings.NewReader(input))
	want := &StandbyPoolConfig{
		Enabled: true, MaxTotalStandbys: 3, MaxMemoryBytes: 8 << 30, IdleTTLSeconds: 15,
		Templates: []StandbyTemplateConfig{{TemplateID: "base.v1", TargetCount: 2}, {TemplateID: managedID, TargetCount: 1}},
	}
	if err != nil || !reflect.DeepEqual(got.StandbyPool, want) {
		t.Fatalf("decoded standbyPool = %+v, err = %v; want %+v", got.StandbyPool, err, want)
	}

	for _, tc := range []struct {
		name, json, wantError string
	}{
		{"unknown pool field", `{"standbyPool":{"enabled":false,"unknown":1}}`, "invalid node agent configuration"},
		{"unknown template field", `{"standbyPool":{"templates":[{"templateId":"base","targetCounts":1}]}}`, "invalid node agent configuration"},
		{"pool must be an object", `{"standbyPool":[]}`, "invalid node agent configuration"},
		{"count must be an integer", `{"standbyPool":{"templates":[{"templateId":"base","targetCount":1.5}]}}`, "invalid node agent configuration"},
		{"byte limit must fit int64", `{"standbyPool":{"maxMemoryBytes":9223372036854775808}}`, "invalid node agent configuration"},
		{"trailing object", input + `{}`, "invalid node agent configuration"},
		{"enabled pool requires bounds", `{"standbyPool":{"enabled":true}}`, "standbyPool.maxTotalStandbys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeNodeConfig(strings.NewReader(tc.json)); err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("error = %v; want %q", err, tc.wantError)
			}
		})
	}
}

func standbyConfigForNormalization() Config {
	return Config{
		ID: "node", ClusterID: "cluster", ControllerIdentity: "controller", Listen: ":9443",
		ControlPlaneURL: "https://example.invalid", TemplateID: "base", PortMin: 24000, PortMax: 24003,
		Worker: worker.Config{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
	}
}

func TestNormalizeStandbyPoolConfig(t *testing.T) {
	maxTTLSeconds := math.MaxInt64 / int64(time.Second)
	want := StandbyPoolConfig{
		Enabled: true, MaxTotalStandbys: 32767, MaxMemoryBytes: math.MaxInt64,
		IdleTTLSeconds: int(min(int64(math.MaxInt), maxTTLSeconds)),
		Templates: []StandbyTemplateConfig{
			{TemplateID: "later.v1", TargetCount: 1},
			{TemplateID: "tpl-" + strings.Repeat("7", 64), TargetCount: 32766},
		},
	}
	for _, backend := range []firecracker.MemBackend{firecracker.MemBackendFile, firecracker.MemBackendHybrid, firecracker.MemBackendUffd} {
		t.Run(string(backend), func(t *testing.T) {
			cfg := standbyConfigForNormalization()
			cfg.Worker.MemBackend = string(backend)
			pool := want
			pool.Templates = append([]StandbyTemplateConfig(nil), want.Templates...)
			cfg.StandbyPool = &pool
			got, err := NormalizeConfigFields(cfg, false)
			if err != nil {
				t.Fatal(err)
			}
			pool.MaxMemoryBytes = 1
			pool.Templates[0].TemplateID = "changed"
			if !reflect.DeepEqual(got.StandbyPool, &want) {
				t.Fatalf("normalization lost or aliased the standby targets: %+v", got.StandbyPool)
			}
			if got.Worker.MemBackend != string(backend) {
				t.Fatalf("standby settings changed worker.memBackend from %q to %q", backend, got.Worker.MemBackend)
			}
		})
	}
}

func TestNormalizeStandbyPoolConfigDisabled(t *testing.T) {
	for _, input := range []string{`{}`, `{"standbyPool":{}}`, `{"standbyPool":{"enabled":false,"maxMemoryBytes":-1,"templates":[{"templateId":"../unused"}]}}`} {
		t.Run(input, func(t *testing.T) {
			decoded, err := decodeNodeConfig(strings.NewReader(input))
			if err != nil {
				t.Fatal(err)
			}
			cfg := standbyConfigForNormalization()
			cfg.StandbyPool = decoded.StandbyPool
			got, err := NormalizeConfigFields(cfg, false)
			if err != nil || got.StandbyPool != nil && got.StandbyPool.Enabled {
				t.Fatalf("omitted or disabled settings did not leave warm standbys off: %+v, err = %v", got.StandbyPool, err)
			}
		})
	}
}

func TestNormalizeStandbyPoolConfigRejectsUnsafeBounds(t *testing.T) {
	maxTTLSeconds := math.MaxInt64 / int64(time.Second)
	for _, tc := range []struct {
		name, wantError string
		change          func(*StandbyPoolConfig)
	}{
		{"zero slots", "maxTotalStandbys", func(p *StandbyPoolConfig) { p.MaxTotalStandbys = 0 }},
		{"too many slots", "maxTotalStandbys", func(p *StandbyPoolConfig) { p.MaxTotalStandbys = 32768 }},
		{"zero bytes", "maxMemoryBytes", func(p *StandbyPoolConfig) { p.MaxMemoryBytes = 0 }},
		{"negative bytes", "maxMemoryBytes", func(p *StandbyPoolConfig) { p.MaxMemoryBytes = -1 }},
		{"zero TTL", "idleTTLSeconds", func(p *StandbyPoolConfig) { p.IdleTTLSeconds = 0 }},
		{"negative TTL", "idleTTLSeconds", func(p *StandbyPoolConfig) { p.IdleTTLSeconds = -1 }},
		{"overflowing TTL", "idleTTLSeconds", func(p *StandbyPoolConfig) { p.IdleTTLSeconds = int(maxTTLSeconds + 1) }},
		{"no targets", "templates", func(p *StandbyPoolConfig) { p.Templates = nil }},
		{"bad template ID", "templateId", func(p *StandbyPoolConfig) { p.Templates[0].TemplateID = "../base" }},
		{"snapshot ID", "templateId", func(p *StandbyPoolConfig) { p.Templates[0].TemplateID = "paaaaaaa-" + strings.Repeat("a", 26) }},
		{"bad managed ID", "templateId", func(p *StandbyPoolConfig) { p.Templates[0].TemplateID = "tpl-" + strings.Repeat("G", 64) }},
		{"duplicate templates", "duplicate", func(p *StandbyPoolConfig) { p.Templates[1].TemplateID = p.Templates[0].TemplateID }},
		{"zero target", "targetCount", func(p *StandbyPoolConfig) { p.Templates[0].TargetCount = 0 }},
		{"negative target", "targetCount", func(p *StandbyPoolConfig) { p.Templates[0].TargetCount = -1 }},
		{"total exceeds maximum", "total targetCount", func(p *StandbyPoolConfig) { p.Templates[1].TargetCount = 2 }},
		{"overflowing total", "total targetCount", func(p *StandbyPoolConfig) { p.Templates[1].TargetCount = math.MaxInt }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "overflowing TTL" && int64(math.MaxInt) <= maxTTLSeconds {
				t.Skip("int cannot hold a TTL that overflows duration")
			}
			cfg := standbyConfigForNormalization()
			cfg.StandbyPool = &StandbyPoolConfig{
				Enabled: true, MaxTotalStandbys: 2, MaxMemoryBytes: 1 << 30, IdleTTLSeconds: 15,
				Templates: []StandbyTemplateConfig{{TemplateID: "base", TargetCount: 1}, {TemplateID: "next", TargetCount: 1}},
			}
			tc.change(cfg.StandbyPool)
			if _, err := NormalizeConfigFields(cfg, false); err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("error = %v; want %q", err, tc.wantError)
			}
		})
	}
}

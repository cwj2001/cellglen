package egressdns

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

func TestBuildAtomicElementReplaceScript(t *testing.T) {
	script, err := BuildAtomicElementReplaceScript(NFTTableName, []SetElementUpdate{
		{SetName: "cg_d4_0001", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.20"), Timeout: 750*time.Millisecond + 900*time.Microsecond},
		{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 15 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"destroy element inet cellglen_egress cg_d4_0000 { 198.51.100.10 }",
		"add element inet cellglen_egress cg_d4_0000 { 198.51.100.10 timeout 15000ms }",
		"destroy element inet cellglen_egress cg_d4_0001 { 198.51.100.20 }",
		"add element inet cellglen_egress cg_d4_0001 { 198.51.100.20 timeout 750ms }",
		"",
	}, "\n")
	if script != want {
		t.Fatalf("script mismatch:\ngot:\n%s\nwant:\n%s", script, want)
	}
	// Never flushes the whole set.
	if strings.Contains(script, "flush") {
		t.Fatal("selected replacement must never flush untouched elements")
	}

	for _, bad := range [][]SetElementUpdate{
		nil,
		{{SetName: "not_generated", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second}},
		{{SetName: "cg_d4_0000", Family: "ipv6", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second}},
		{{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 500 * time.Microsecond}},
		{{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: MaxAllowedTTL + time.Second}},
		{
			{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 2 * time.Second},
		},
	} {
		if _, err := BuildAtomicElementReplaceScript(NFTTableName, bad); err == nil {
			t.Fatalf("accepted invalid update batch: %+v", bad)
		}
	}
	if _, err := BuildAtomicElementReplaceScript("other_table", []SetElementUpdate{
		{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second},
	}); err == nil {
		t.Fatal("accepted unexpected nft table")
	}
}

func TestVerifyInstalledElementsStrictReadback(t *testing.T) {
	readAt := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	specs := map[string]egress.DomainSetSpec{
		"cg_d4_0000": {Name: "cg_d4_0000", Family: "ipv4", MaxSize: egress.MaxDomainSetElements},
	}
	a1 := netip.MustParseAddr("198.51.100.10")
	a2 := netip.MustParseAddr("198.51.100.11")
	existing := netip.MustParseAddr("198.51.100.99")
	updates := []SetElementUpdate{
		{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 750 * time.Millisecond},
		{SetName: "cg_d4_0000", Family: "ipv4", Address: a2, Timeout: 5 * time.Second},
	}
	allowedExisting := map[string]map[netip.Addr]time.Time{
		"cg_d4_0000": {existing: readAt.Add(20 * time.Second)},
	}

	// Happy path: both new elements + 1 recorded untouched element, subsecond 749ms earliest deadline.
	observed := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 750 * time.Millisecond, Expiration: 749 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a2, Timeout: 5 * time.Second, Expiration: 4990 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: existing, Timeout: 30 * time.Second, Expiration: 19 * time.Second},
		},
	}
	earliest, perElem, err := VerifyInstalledElements(readAt, updates, specs, observed, allowedExisting)
	if err != nil {
		t.Fatal(err)
	}
	if !earliest.Equal(readAt.Add(749 * time.Millisecond)) {
		t.Fatalf("earliest=%s, want %s", earliest, readAt.Add(749*time.Millisecond))
	}
	if len(perElem) != 2 {
		t.Fatalf("perElem=%+v", perElem)
	}

	// Missing installed element fails closed.
	missing := map[string][]ObservedElement{
		"cg_d4_0000": {observed["cg_d4_0000"][0]},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, missing, allowedExisting); !errors.Is(err, ErrMissingKernelElement) {
		t.Fatalf("missing element err=%v, want ErrMissingKernelElement", err)
	}

	// Unrecorded stray element fails closed.
	stray := map[string][]ObservedElement{
		"cg_d4_0000": append(append([]ObservedElement(nil), observed["cg_d4_0000"]...),
			ObservedElement{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.77"), Timeout: time.Second, Expiration: time.Second},
		),
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, stray, allowedExisting); !errors.Is(err, ErrUnrecordedKernelElement) {
		t.Fatalf("stray element err=%v, want ErrUnrecordedKernelElement", err)
	}

	// Overlong installed timeout/expiration fails closed.
	overlong := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 2 * time.Second, Expiration: 1500 * time.Millisecond},
			observed["cg_d4_0000"][1],
		},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, overlong, allowedExisting); !errors.Is(err, ErrOverlongKernelElement) {
		t.Fatalf("overlong element err=%v, want ErrOverlongKernelElement", err)
	}

	// Overlong untouched existing element fails closed.
	overlongExisting := map[string][]ObservedElement{
		"cg_d4_0000": {
			observed["cg_d4_0000"][0],
			observed["cg_d4_0000"][1],
			{SetName: "cg_d4_0000", Family: "ipv4", Address: existing, Timeout: 30 * time.Second, Expiration: 25 * time.Second},
		},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, overlongExisting, allowedExisting); !errors.Is(err, ErrOverlongKernelElement) {
		t.Fatalf("overlong existing err=%v, want ErrOverlongKernelElement", err)
	}

	// Zero kernel expiration fails closed (expired element).
	expired := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 750 * time.Millisecond, Expiration: 0},
			observed["cg_d4_0000"][1],
		},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, expired, allowedExisting); !errors.Is(err, ErrMissingKernelElement) {
		t.Fatalf("zero expiration err=%v, want ErrMissingKernelElement", err)
	}

	// HZ=250 jiffy quantization (750ms -> 752ms) and existing tick-phase skew (+4ms)
	// succeed while ConfirmedExpiresAt stays conservatively clamped to requested 750ms!
	quantized := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 752 * time.Millisecond, Expiration: 752 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a2, Timeout: 5004 * time.Millisecond, Expiration: 5004 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: existing, Timeout: 30 * time.Second, Expiration: 20*time.Second + 4*time.Millisecond},
		},
	}
	qEarliest, _, err := VerifyInstalledElements(readAt, updates, specs, quantized, allowedExisting)
	if err != nil {
		t.Fatalf("HZ=250 jiffy quantization rejected: %v", err)
	}
	if !qEarliest.Equal(readAt.Add(750 * time.Millisecond)) {
		t.Fatalf("confirmed expiry overstated beyond requested 750ms: got %s", qEarliest.Sub(readAt))
	}
}

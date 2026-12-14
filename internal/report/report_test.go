package report

import (
	"net/netip"
	"strings"
	"testing"
)

func TestExplainUnusable(t *testing.T) {
	got := ExplainUnusable([]netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2001:db8::53"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("0.0.0.0"),
	})
	if len(got) != 2 {
		t.Fatalf("got %d lines %q, want 2 (loopback and unspecified only)", len(got), got)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "::1 is every device's own loopback address") {
		t.Errorf("missing loopback explanation in %q", joined)
	}
	if !strings.Contains(joined, "0.0.0.0 is the unspecified address, not a usable DNS server") {
		t.Errorf("missing unspecified explanation in %q", joined)
	}
}

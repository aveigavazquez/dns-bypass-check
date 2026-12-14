package dhcpcheck

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

var (
	pihole = []netip.Addr{netip.MustParseAddr("192.168.1.145"), netip.MustParseAddr("fd00::145")}
	ph4    = netip.MustParseAddr("192.168.1.145")
	ph6    = netip.MustParseAddr("fd00::145")
	google = netip.MustParseAddr("8.8.8.8")
	isp6   = netip.MustParseAddr("2001:db8::53")
	// router passes every query on to Pi-hole.
	router   = netip.MustParseAddr("192.168.1.1")
	router6  = netip.MustParseAddr("fd00::1")
	forwards = map[netip.Addr]bool{router: true, router6: true}
)

func TestEvaluate4(t *testing.T) {
	tests := []struct {
		name   string
		offers []Offer
		want   report.Status
		detail string
	}{
		{"no server", nil, report.Skipped, ""},
		{"only Pi-hole", []Offer{{"192.168.1.1", []netip.Addr{ph4}}}, report.OK, "only Pi-hole"},
		{"Pi-hole plus 8.8.8.8", []Offer{{"192.168.1.1", []netip.Addr{ph4, google}}}, report.Open, "8.8.8.8, which is not Pi-hole"},
		{"no DNS option", []Offer{{"192.168.1.1", nil}}, report.Warn, "no DNS server"},
		{"two servers, both fine", []Offer{{"192.168.1.1", []netip.Addr{ph4}}, {"192.168.1.66", []netip.Addr{ph4}}}, report.Warn, "2 DHCP servers"},
		{"rogue server with its own DNS", []Offer{{"192.168.1.1", []netip.Addr{ph4}}, {"192.168.1.66", []netip.Addr{google}}}, report.Open, "server 192.168.1.66 hands out 8.8.8.8"},
		{"router that forwards to Pi-hole", []Offer{{"192.168.1.1", []netip.Addr{router}}}, report.Warn, "192.168.1.1, which forwards to Pi-hole"},
		{"forwarding router plus 8.8.8.8", []Offer{{"192.168.1.1", []netip.Addr{router, google}}}, report.Open, "8.8.8.8, which is not Pi-hole"},
		{"loopback handed out", []Offer{{"192.168.1.1", []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}, report.Open, "127.0.0.1 is every device's own loopback address, so each device would ask itself and never reach Pi-hole"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate4(tt.offers, pihole, forwards, 3*time.Second)
			check(t, got, tt.want, tt.detail)
		})
	}
}

func TestEvaluate6(t *testing.T) {
	foreign := []Offer{{"fe80::1", []netip.Addr{isp6}}}
	tests := []struct {
		name           string
		offers         []Offer
		raKnown, flags bool
		want           report.Status
		detail         string
	}{
		{"no server", nil, true, true, report.OK, ""},
		{"only Pi-hole", []Offer{{"fe80::1", []netip.Addr{ph6}}}, true, true, report.OK, "only Pi-hole"},
		{"foreign, router sets M/O", foreign, true, true, report.Open, "2001:db8::53, which is not Pi-hole"},
		{"foreign, no router flags", foreign, true, false, report.Warn, "2001:db8::53"},
		{"foreign, RA unknown", foreign, false, false, report.Open, "2001:db8::53"},
		{"router that forwards to Pi-hole", []Offer{{"fe80::1", []netip.Addr{router6}}}, true, true, report.Warn, "fd00::1, which forwards to Pi-hole"},
		{"loopback handed out", []Offer{{"fe80::1", []netip.Addr{netip.MustParseAddr("::1")}}}, true, true, report.Open, "::1 is every device's own loopback address, so each device would ask itself and never reach Pi-hole; advertise Pi-hole's own IPv6 address instead, ideally its ULA (fd00::/8)"},
		{"unspecified handed out", []Offer{{"fe80::1", []netip.Addr{netip.MustParseAddr("::")}}}, true, true, report.Open, ":: is the unspecified address, not a usable DNS server"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate6(tt.offers, pihole, forwards, tt.raKnown, tt.flags, 3*time.Second)
			check(t, got, tt.want, tt.detail)
		})
	}
}

func check(t *testing.T, got report.Result, want report.Status, detail string) {
	t.Helper()
	if got.Status != want {
		t.Fatalf("status = %s, want %s (%+v)", got.Status, want, got)
	}
	if (want == report.Open || want == report.Warn) && got.Fix == "" {
		t.Errorf("%s result has no fix", want)
	}
	if detail != "" && !strings.Contains(strings.Join(got.Details, "\n"), detail) {
		t.Errorf("details %q do not mention %q", got.Details, detail)
	}
}

package ra

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

var (
	router  = netip.MustParseAddr("fe80::1")
	router2 = netip.MustParseAddr("fe80::2")
	pihole  = []netip.Addr{
		netip.MustParseAddr("192.168.1.145"),
		netip.MustParseAddr("fd00::145"),
		netip.MustParseAddr("fe80::145"),
	}
	isp = netip.MustParseAddr("2a01:db8::53")
	// fritz is a router's own address; it forwards every query to Pi-hole.
	fritz    = netip.MustParseAddr("fd00::1")
	forwards = map[netip.Addr]bool{fritz: true}
)

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name       string
		ads        []Advert
		want       report.Status
		wantDetail string
	}{
		{
			name: "no advertisements",
			want: report.OK,
		},
		{
			name: "router advertises no DNS",
			ads:  []Advert{{Router: router}},
			want: report.OK,
		},
		{
			name: "router advertises Pi-hole",
			ads:  []Advert{{Router: router, DNS: []netip.Addr{netip.MustParseAddr("fd00::145")}}},
			want: report.OK,
		},
		{
			name: "router advertises Pi-hole's link-local address",
			ads:  []Advert{{Router: router, DNS: []netip.Addr{netip.MustParseAddr("fe80::145")}}},
			want: report.OK,
		},
		{
			name:       "router advertises the ISP resolver",
			ads:        []Advert{{Router: router, DNS: []netip.Addr{isp}}},
			want:       report.Open,
			wantDetail: "2a01:db8::53, which is not Pi-hole",
		},
		{
			name: "Pi-hole and the ISP resolver together",
			ads: []Advert{{Router: router, DNS: []netip.Addr{
				netip.MustParseAddr("fd00::145"), isp,
			}}},
			want:       report.Open,
			wantDetail: "2a01:db8::53",
		},
		{
			name: "second router on the link advertises the ISP resolver",
			ads: []Advert{
				{Router: router, DNS: []netip.Addr{netip.MustParseAddr("fd00::145")}},
				{Router: router2, DNS: []netip.Addr{isp}},
			},
			want:       report.Open,
			wantDetail: "router fe80::2",
		},
		{
			name:       "router advertises itself and forwards to Pi-hole",
			ads:        []Advert{{Router: router, DNS: []netip.Addr{fritz}}},
			want:       report.Warn,
			wantDetail: "fd00::1, which forwards to Pi-hole",
		},
		{
			name:       "forwarding router next to the ISP resolver",
			ads:        []Advert{{Router: router, DNS: []netip.Addr{fritz, isp}}},
			want:       report.Open,
			wantDetail: "2a01:db8::53, which is not Pi-hole",
		},
		{
			name:       "router advertises the loopback address",
			ads:        []Advert{{Router: router, DNS: []netip.Addr{netip.MustParseAddr("::1")}}},
			want:       report.Open,
			wantDetail: "::1 is every device's own loopback address, so each device would ask itself and never reach Pi-hole; use Pi-hole's own IPv6 address instead, ideally its ULA (fd00::/8)",
		},
		{
			name:       "router advertises the unspecified address",
			ads:        []Advert{{Router: router, DNS: []netip.Addr{netip.MustParseAddr("::")}}},
			want:       report.Open,
			wantDetail: ":: is the unspecified address, not a usable DNS server",
		},
		{
			name:       "router advertises a multicast address",
			ads:        []Advert{{Router: router, DNS: []netip.Addr{netip.MustParseAddr("ff02::1")}}},
			want:       report.Open,
			wantDetail: "ff02::1 is a multicast address, not a usable DNS server",
		},
		{
			name:       "DHCPv6 flags are pointed out",
			ads:        []Advert{{Router: router, Other: true}},
			want:       report.OK,
			wantDetail: "check 2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.ads, pihole, forwards, 3*time.Second)
			if got.Status != tt.want {
				t.Fatalf("status = %s, want %s (%+v)", got.Status, tt.want, got)
			}
			if (tt.want == report.Open || tt.want == report.Warn) && got.Fix == "" {
				t.Errorf("open result has no fix")
			}
			if tt.wantDetail != "" && !strings.Contains(strings.Join(got.Details, "\n"), tt.wantDetail) {
				t.Errorf("details %q do not mention %q", got.Details, tt.wantDetail)
			}
		})
	}
}

// The router may already announce Pi-hole's IPv6 address while the user only
// passed its IPv4 address with -pihole; the fix must say to pass that too,
// like checks 2 and 3 do for a second Pi-hole.
func TestEvaluateFixSuggestsPassingPiholeIPv6(t *testing.T) {
	got := Evaluate(
		[]Advert{{Router: router, DNS: []netip.Addr{isp}}},
		[]netip.Addr{netip.MustParseAddr("192.168.1.145")},
		nil, 3*time.Second,
	)
	if got.Status != report.Open {
		t.Fatalf("status = %s, want %s (%+v)", got.Status, report.Open, got)
	}
	if !strings.Contains(got.Fix, "Pi-hole's IPv6 address") ||
		!strings.Contains(got.Fix, "pass it with -pihole") {
		t.Errorf("fix %q does not suggest passing Pi-hole's IPv6 address with -pihole", got.Fix)
	}
}

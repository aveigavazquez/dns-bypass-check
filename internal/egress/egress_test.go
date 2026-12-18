package egress

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

var (
	cf4  = Resolvers[0]
	gg4  = Resolvers[1]
	gg6  = Resolvers[4]
	lvl1 = Resolver{"Level 3", netip.MustParseAddr("4.2.2.1"), ""}
	lvl2 = Resolver{"Level 3", netip.MustParseAddr("4.2.2.2"), ""}
)

func probes(pairs ...any) []Probe {
	var out []Probe
	for i := 0; i < len(pairs); i += 3 {
		out = append(out, Probe{
			Resolver:  pairs[i].(Resolver),
			Transport: pairs[i+1].(string),
			Outcome:   pairs[i+2].(Outcome),
		})
	}
	return out
}

func TestEvaluatePlain(t *testing.T) {
	tests := []struct {
		name        string
		probes      []Probe
		onHost      bool
		want        report.Status
		wantDetails []string
		noDetails   []string
	}{
		{
			name:   "everything blocked",
			probes: probes(cf4, "UDP", Blocked, cf4, "TCP", Blocked, gg4, "UDP", Blocked),
			want:   report.OK,
		},
		{
			name:        "Google answers over UDP and TCP",
			probes:      probes(gg4, "UDP", Reachable, gg4, "TCP", Reachable, cf4, "UDP", Blocked),
			want:        report.Open,
			wantDetails: []string{"8.8.8.8 (Google) answers over TCP, UDP"},
			noDetails:   []string{"Pi-hole host"},
		},
		{
			name:        "open on the Pi-hole host gets the caveat",
			probes:      probes(gg4, "UDP", Reachable),
			onHost:      true,
			want:        report.Open,
			wantDetails: []string{"Pi-hole host"},
		},
		{
			name:        "redirected to Pi-hole",
			probes:      probes(gg4, "UDP", Intercepted, gg4, "TCP", Intercepted),
			want:        report.OK,
			wantDetails: []string{"is redirected to Pi-hole over TCP, UDP"},
		},
		{
			name:        "one resolver open, another redirected",
			probes:      probes(gg4, "UDP", Intercepted, cf4, "UDP", Reachable),
			want:        report.Open,
			wantDetails: []string{"1.1.1.1 (Cloudflare) answers over UDP"},
		},
		{
			name:        "addresses of one provider share a line",
			probes:      probes(lvl1, "UDP", Reachable, lvl2, "UDP", Reachable, gg4, "UDP", Reachable, gg6, "UDP", Reachable, gg6, "TCP", Reachable),
			want:        report.Open,
			wantDetails: []string{"4.2.2.1, 4.2.2.2 (Level 3) answer over UDP", "8.8.8.8 (Google) answers over UDP", "2001:4860:4860::8888 (Google) answers over TCP, UDP"},
		},
		{
			name:        "no IPv6 route is reported, not failed",
			probes:      probes(gg4, "UDP", Blocked, gg6, "UDP", NoRoute, gg6, "TCP", NoRoute),
			want:        report.OK,
			wantDetails: []string{"no route to: 2001:4860:4860::8888"},
		},
		{
			name:        "every query refused",
			probes:      probes(gg4, "UDP", Refused, gg4, "TCP", Refused, cf4, "UDP", Blocked),
			want:        report.OK,
			wantDetails: []string{"8.8.8.8 (Google) answers REFUSED over TCP, UDP"},
		},
		{
			name:        "one refused, another open",
			probes:      probes(gg4, "UDP", Refused, cf4, "UDP", Reachable),
			want:        report.Open,
			wantDetails: []string{"1.1.1.1 (Cloudflare) answers over UDP", "8.8.8.8 (Google) answers REFUSED over UDP"},
		},
		{
			name:   "no route to any resolver",
			probes: probes(gg4, "UDP", NoRoute, gg4, "TCP", NoRoute, gg6, "UDP", NoRoute),
			want:   report.Skipped,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluatePlain(tt.probes, tt.onHost)
			check(t, got, tt.want, tt.wantDetails, tt.noDetails)
		})
	}
}

func TestResolvers(t *testing.T) {
	seen := map[netip.Addr]bool{}
	for _, r := range Resolvers {
		if r.Name == "" || !r.Addr.IsValid() || !r.Addr.IsGlobalUnicast() {
			t.Errorf("bad resolver %+v", r)
		}
		if seen[r.Addr] {
			t.Errorf("%s listed twice", r.Addr)
		}
		seen[r.Addr] = true
	}
}

func TestProbeTLSSkipsResolversWithoutDoT(t *testing.T) {
	// A resolver without a TLS name must not be dialled: with no route
	// check involved, an empty result proves it was left out.
	got := ProbeTLS(context.Background(), []Resolver{lvl1, lvl2}, time.Second)
	if len(got) != 0 {
		t.Errorf("probed %d resolvers without DoT", len(got))
	}
}

func TestPlainOutcome(t *testing.T) {
	isPihole := map[netip.Addr]bool{netip.MustParseAddr("192.168.1.145"): true}
	answer := func(rcode int, ips ...string) *dns.Msg {
		m := new(dns.Msg)
		m.Rcode = rcode
		for _, ip := range ips {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: probeName, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(ip)})
		}
		return m
	}
	tests := []struct {
		name string
		resp *dns.Msg
		want Outcome
	}{
		{"public resolver: NXDOMAIN", answer(dns.RcodeNameError), Reachable},
		{"redirected to Pi-hole", answer(dns.RcodeSuccess, "192.168.1.145"), Intercepted},
		{"ISP rewrites NXDOMAIN to its search page", answer(dns.RcodeSuccess, "92.242.132.24"), Reachable},
		{"NOERROR without records", answer(dns.RcodeSuccess), Reachable},
		{"REFUSED", answer(dns.RcodeRefused), Refused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := plainOutcome(tt.resp, isPihole); got != tt.want {
				t.Errorf("plainOutcome = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEvaluateTLS(t *testing.T) {
	got := EvaluateTLS(probes(cf4, "TLS", Reachable, gg4, "TLS", Blocked), false)
	check(t, got, report.Open, []string{"1.1.1.1 (Cloudflare) answers over TLS"}, []string{"8.8.8.8"})

	got = EvaluateTLS(probes(cf4, "TLS", Blocked, gg6, "TLS", NoRoute), false)
	check(t, got, report.OK, []string{"no route to: 2001:4860:4860::8888"}, nil)

	got = EvaluateTLS(probes(cf4, "TLS", NoRoute, gg6, "TLS", NoRoute), false)
	check(t, got, report.Skipped, nil, nil)

	// Without CA certificates nothing can be verified: not a block.
	got = EvaluateTLS(probes(cf4, "TLS", Unverified, gg4, "TLS", Blocked), false)
	check(t, got, report.Skipped, nil, nil)
	if !strings.Contains(got.Summary, "CA certificates") {
		t.Errorf("summary %q does not say why", got.Summary)
	}
}

func check(t *testing.T, got report.Result, want report.Status, wantDetails, noDetails []string) {
	t.Helper()
	if got.Status != want {
		t.Fatalf("status = %s, want %s (%+v)", got.Status, want, got)
	}
	if want == report.Open && got.Fix == "" {
		t.Errorf("open result has no fix")
	}
	all := strings.Join(got.Details, "\n")
	for _, d := range wantDetails {
		if !strings.Contains(all, d) {
			t.Errorf("details %q do not mention %q", got.Details, d)
		}
	}
	for _, d := range noDetails {
		if strings.Contains(all, d) {
			t.Errorf("details %q should not mention %q", got.Details, d)
		}
	}
}

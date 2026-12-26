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
			wantDetails: []string{"is redirected to your DNS filter over TCP, UDP"},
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
	byAddr := addrMarker(map[netip.Addr]bool{netip.MustParseAddr("192.168.1.53"): true})
	sinkhole := matchMarker("doubleclick.net.", reply(dns.RcodeSuccess, "0.0.0.0"))
	nxdomain := matchMarker("doubleclick.net.", reply(dns.RcodeNameError))
	nodata := matchMarker("doubleclick.net.", reply(dns.RcodeSuccess))
	tests := []struct {
		name string
		m    marker
		resp *dns.Msg
		want Outcome
	}{
		{"pi.hole: public resolver NXDOMAIN", byAddr, reply(dns.RcodeNameError), Reachable},
		{"pi.hole: redirected to Pi-hole", byAddr, reply(dns.RcodeSuccess, "192.168.1.53"), Intercepted},
		{"pi.hole: ISP rewrites NXDOMAIN to its search page", byAddr, reply(dns.RcodeSuccess, "92.242.132.24"), Reachable},
		{"pi.hole: NOERROR without records", byAddr, reply(dns.RcodeSuccess), Reachable},
		{"pi.hole: REFUSED", byAddr, reply(dns.RcodeRefused), Refused},
		{"blocked name: public resolver resolves it", sinkhole, reply(dns.RcodeSuccess, "203.0.113.10"), Reachable},
		{"blocked name: redirected, same 0.0.0.0", sinkhole, reply(dns.RcodeSuccess, "0.0.0.0"), Intercepted},
		{"blocked name: NXDOMAIN when the filter answers 0.0.0.0", sinkhole, reply(dns.RcodeNameError), Reachable},
		{"blocked name: 0.0.0.0 mixed with a real address", sinkhole, reply(dns.RcodeSuccess, "0.0.0.0", "203.0.113.10"), Reachable},
		{"blocked name: redirected, same NXDOMAIN", nxdomain, reply(dns.RcodeNameError), Intercepted},
		{"blocked name: 0.0.0.0 when the filter answers NXDOMAIN", nxdomain, reply(dns.RcodeSuccess, "0.0.0.0"), Reachable},
		{"blocked name: redirected, same empty answer", nodata, reply(dns.RcodeSuccess), Intercepted},
		{"blocked name: REFUSED", sinkhole, reply(dns.RcodeRefused), Refused},
		{"blocked name: SERVFAIL", sinkhole, reply(dns.RcodeServerFailure), Reachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := plainOutcome(tt.resp, tt.m); got != tt.want {
				t.Errorf("plainOutcome = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestFingerprintIgnoresOrderAndTTL(t *testing.T) {
	a := reply(dns.RcodeSuccess, "0.0.0.0", "::")
	b := reply(dns.RcodeSuccess, "::", "0.0.0.0")
	for _, rr := range b.Answer {
		rr.Header().Ttl = 300
	}
	if fingerprint(a) != fingerprint(b) {
		t.Errorf("fingerprint(%v) != fingerprint(%v)", a.Answer, b.Answer)
	}
}

func TestIsBlockAnswer(t *testing.T) {
	tests := []struct {
		name string
		resp *dns.Msg
		want bool
	}{
		{"0.0.0.0", reply(dns.RcodeSuccess, "0.0.0.0"), true},
		{"::", reply(dns.RcodeSuccess, "::"), true},
		{"NXDOMAIN", reply(dns.RcodeNameError), true},
		{"empty answer", reply(dns.RcodeSuccess), true},
		{"real address", reply(dns.RcodeSuccess, "203.0.113.10"), false},
		{"0.0.0.0 mixed with a real address", reply(dns.RcodeSuccess, "0.0.0.0", "203.0.113.10"), false},
		{"block page address", reply(dns.RcodeSuccess, "192.168.1.53"), false},
		{"SERVFAIL", reply(dns.RcodeServerFailure), false},
		{"REFUSED", reply(dns.RcodeRefused), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBlockAnswer(tt.resp); got != tt.want {
				t.Errorf("isBlockAnswer = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestChooseMarker(t *testing.T) {
	tests := []struct {
		name     string
		answers  map[string]*dns.Msg // the filter's answers; anything else resolves
		wantName string
	}{
		{"Pi-hole answers pi.hole with its address", map[string]*dns.Msg{probeName: reply(dns.RcodeSuccess, "127.0.0.1")}, probeName},
		{"AdGuard-style filter blocks doubleclick.net", map[string]*dns.Msg{"doubleclick.net.": reply(dns.RcodeSuccess, "0.0.0.0")}, "doubleclick.net."},
		{"filter blocks only a fallback name", map[string]*dns.Msg{"googlesyndication.com.": reply(dns.RcodeNameError)}, "googlesyndication.com."},
		{"filter blocks none of them", map[string]*dns.Msg{}, probeName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port := fakeFilter(t, func(name string) *dns.Msg {
				if m, ok := tt.answers[name]; ok {
					return m
				}
				if name == probeName {
					return reply(dns.RcodeNameError)
				}
				return reply(dns.RcodeSuccess, "203.0.113.10")
			})
			defer func(p uint16) { filterPort = p }(filterPort)
			filterPort = port
			m := chooseMarker(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Second)
			if m.name != tt.wantName {
				t.Errorf("chose %s, want %s", m.name, tt.wantName)
			}
		})
	}
}

func TestChooseMarkerUnreachableFilter(t *testing.T) {
	defer func(p uint16) { filterPort = p }(filterPort)
	filterPort = 9 // discard: nothing answers DNS there
	m := chooseMarker(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 200*time.Millisecond)
	if m.name != probeName {
		t.Errorf("chose %s, want %s", m.name, probeName)
	}
}

// fakeFilter serves answer() over UDP on 127.0.0.1 and returns its port.
func fakeFilter(t *testing.T, answer func(name string) *dns.Msg) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := answer(r.Question[0].Name).Copy()
			resp.SetRcode(r, resp.Rcode)
			for _, rr := range resp.Answer {
				rr.Header().Name = r.Question[0].Name
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

// reply builds an answer with the given response code and A or AAAA records.
func reply(rcode int, ips ...string) *dns.Msg {
	m := new(dns.Msg)
	m.Rcode = rcode
	for _, s := range ips {
		ip := net.ParseIP(s)
		hdr := dns.RR_Header{Name: probeName, Class: dns.ClassINET, Ttl: 10}
		if ip.To4() != nil {
			hdr.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: ip})
		} else {
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: ip})
		}
	}
	return m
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

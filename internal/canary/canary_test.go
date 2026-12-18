package canary

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

func reply(rcode int, rrs ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.Rcode = rcode
	m.Answer = rrs
	return m
}

func a(ip string) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(ip)}
}

func TestJudge(t *testing.T) {
	// Pi-hole on a public address too, so the known-address match is
	// tested apart from the private-address one.
	pihole := []netip.Addr{netip.MustParseAddr("192.168.50.2"), netip.MustParseAddr("203.0.113.2")}
	tests := []struct {
		name string
		msg  *dns.Msg
		want Verdict
	}{
		{"NXDOMAIN", reply(dns.RcodeNameError), Negative},
		{"SERVFAIL", reply(dns.RcodeServerFailure), Negative},
		{"NOERROR without records", reply(dns.RcodeSuccess), Negative},
		{"blocked to 0.0.0.0", reply(dns.RcodeSuccess, a("0.0.0.0")), Sinkholed},
		// dns.blocking.mode = IP / IP-NODATA-AAAA: Pi-hole answers a
		// blocked name with its own address, or with the configured
		// dns.reply.blocking.IPv4/IPv6.
		{"blocked to Pi-hole's address", reply(dns.RcodeSuccess, a("192.168.50.2")), Sinkholed},
		{"blocked to Pi-hole's public address", reply(dns.RcodeSuccess, a("203.0.113.2")), Sinkholed},
		{"blocked to a private blocking reply", reply(dns.RcodeSuccess, a("192.168.50.99")), Sinkholed},
		{"blocking and real addresses mixed", reply(dns.RcodeSuccess, a("192.168.50.2"), a("8.8.8.8")), Answered},
		{"real address", reply(dns.RcodeSuccess, a("17.248.1.1")), Answered},
		{"REFUSED", reply(dns.RcodeRefused), Rejected},
		{"NOTIMP", reply(dns.RcodeNotImplemented), Rejected},
		{"SVCB record", reply(dns.RcodeSuccess, &dns.SVCB{Hdr: dns.RR_Header{Name: "_dns.resolver.arpa.", Rrtype: dns.TypeSVCB, Class: dns.ClassINET}, Priority: 1, Target: "one.one.one.one."}), Answered},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := judge(tt.msg, pihole); got != tt.want {
				t.Errorf("judge = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEvaluate(t *testing.T) {
	neg := func(n Name) Answer { return Answer{Name: n, Verdict: Negative, Detail: "NXDOMAIN"} }

	got := Evaluate([]Answer{neg(Names[0]), neg(Names[1]), neg(Names[2]), neg(Names[3])})
	if got.Status != report.OK {
		t.Errorf("all negative: status %s, want OK", got.Status)
	}

	got = Evaluate([]Answer{
		{Name: Names[0], Verdict: Answered, Detail: "answered with 1 record(s)"},
		neg(Names[1]),
		{Name: Names[3], Verdict: Answered, Detail: "answered with 1 record(s)"},
	})
	if got.Status != report.Open {
		t.Fatalf("answered: status %s, want OPEN", got.Status)
	}
	for _, want := range []string{"mozillaCanary", "designatedResolver"} {
		if !strings.Contains(got.Fix, want) {
			t.Errorf("fix %q does not name %s", got.Fix, want)
		}
	}
	if !strings.Contains(got.Fix, "pihole -b _dns.resolver.arpa") {
		t.Errorf("fix %q has no Pi-hole v5 step for resolver discovery", got.Fix)
	}
	if strings.Contains(got.Fix, "iCloudPrivateRelay") || strings.Contains(got.Fix, "BLOCK_ICLOUD_PR") {
		t.Errorf("fix names a setting that is fine: %q", got.Fix)
	}

	got = Evaluate([]Answer{{Name: Names[1], Verdict: Sinkholed, Detail: "answered with 0.0.0.0 / ::"}})
	if got.Status != report.Warn {
		t.Errorf("sinkholed: status %s, want WARN", got.Status)
	}

	refused := func(n Name) Answer { return Answer{Name: n, Verdict: Rejected, Detail: "REFUSED"} }

	// Pi-hole's rate limit refuses every query: not a bypass, and the
	// canary settings are not what needs fixing.
	got = Evaluate([]Answer{refused(Names[0]), refused(Names[1]), neg(Names[2]), refused(Names[3])})
	if got.Status != report.Warn {
		t.Errorf("refused: status %s, want WARN", got.Status)
	}
	if !strings.Contains(got.Fix, "dns.rateLimit") || !strings.Contains(got.Fix, "dns.listeningMode") {
		t.Errorf("refused: fix %q does not point at the rate limit and listening mode", got.Fix)
	}
	if strings.Contains(got.Fix, "specialDomains") {
		t.Errorf("refused: fix %q names canary settings that are fine", got.Fix)
	}

	// A wrongly answered canary next to a refused one stays OPEN, with both fixes.
	got = Evaluate([]Answer{{Name: Names[0], Verdict: Answered, Detail: "answered with 1 record(s)"}, refused(Names[3])})
	if got.Status != report.Open {
		t.Errorf("answered and refused: status %s, want OPEN", got.Status)
	}
	for _, want := range []string{"mozillaCanary", "dns.rateLimit"} {
		if !strings.Contains(got.Fix, want) {
			t.Errorf("answered and refused: fix %q does not mention %s", got.Fix, want)
		}
	}
	if strings.Contains(got.Fix, "designatedResolver") {
		t.Errorf("answered and refused: fix %q names the setting of the refused name", got.Fix)
	}

	got = Evaluate([]Answer{{Name: Names[0], Verdict: Failed, Detail: "timeout"}})
	if got.Status != report.Skipped {
		t.Errorf("no answer: status %s, want SKIPPED", got.Status)
	}

	got = Evaluate([]Answer{{Name: Names[0], Verdict: Failed, Detail: "timeout"}, neg(Names[1])})
	if got.Status != report.Skipped || !strings.Contains(got.Summary, "some of the canary queries") {
		t.Errorf("one name without an answer: got %+v", got)
	}
	if len(got.Details) != 1 || !strings.Contains(got.Details[0], "use-application-dns.net") {
		t.Errorf("one name without an answer: details %q do not name only it", got.Details)
	}
}

func TestEvaluateDoHHostnames(t *testing.T) {
	var doh []Name
	for _, n := range Names {
		if n.DoH {
			doh = append(doh, n)
		}
	}
	if len(doh) == 0 {
		t.Fatal("Names has no DoH hostnames")
	}
	neg := func(n Name) Answer { return Answer{Name: n, Verdict: Negative, Detail: "NXDOMAIN"} }

	// Every blocking mode counts as blocked for a DoH hostname: NXDOMAIN,
	// an empty answer, 0.0.0.0 / :: and Pi-hole's own address (IP mode)
	// all keep the client from finding the resolver.
	var blocked []Answer
	for i, n := range doh {
		if i%2 == 0 {
			blocked = append(blocked, neg(n))
		} else {
			blocked = append(blocked, Answer{Name: n, Verdict: Sinkholed, Detail: "answered with a blocking address"})
		}
	}
	if got := Evaluate(blocked); got.Status != report.OK {
		t.Errorf("all DoH hostnames blocked: status %s, want OK", got.Status)
	}

	// A hostname that resolves is a warning, not OPEN, and the fix names
	// the blocklist and the Private DNS side effect without naming any
	// canary setting.
	got := Evaluate([]Answer{
		neg(Names[0]),
		{Name: doh[0], Verdict: Answered, Detail: "answered with 2 record(s)"},
		neg(doh[1]),
	})
	if got.Status != report.Warn {
		t.Fatalf("DoH hostname resolves: status %s, want WARN", got.Status)
	}
	for _, want := range []string{"blocklist", "Private DNS"} {
		if !strings.Contains(got.Fix, want) {
			t.Errorf("fix %q does not mention %s", got.Fix, want)
		}
	}
	if strings.Contains(got.Fix, "specialDomains") {
		t.Errorf("fix %q names a canary setting that is fine", got.Fix)
	}
	if len(got.Details) != 1 || !strings.Contains(got.Details[0], trimDot(doh[0].Domain)) {
		t.Errorf("details %v do not name only the resolving hostname", got.Details)
	}

	// An answered canary next to a resolving DoH hostname stays OPEN and
	// carries both fixes.
	got = Evaluate([]Answer{
		{Name: Names[0], Verdict: Answered, Detail: "answered with 1 record(s)"},
		{Name: doh[0], Verdict: Answered, Detail: "answered with 2 record(s)"},
	})
	if got.Status != report.Open {
		t.Fatalf("canary and DoH hostname answered: status %s, want OPEN", got.Status)
	}
	for _, want := range []string{"mozillaCanary", "blocklist"} {
		if !strings.Contains(got.Fix, want) {
			t.Errorf("fix %q does not mention %s", got.Fix, want)
		}
	}
}

// serve answers every query on addr with rcode and rrs.
func serve(t *testing.T, addr string, rcode int, rrs ...dns.RR) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("can't listen on %s: %v", addr, err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := reply(rcode, rrs...)
		m.SetRcode(q, rcode)
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return netip.MustParseAddrPort(pc.LocalAddr().String()).Port()
}

func TestQueryAsksEveryPihole(t *testing.T) {
	good, bad := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	port := serve(t, "127.0.0.1:0", dns.RcodeNameError)
	serve(t, netip.AddrPortFrom(bad, port).String(), dns.RcodeSuccess, a("17.248.1.1"))
	names := Names[:1]

	for _, servers := range [][]netip.Addr{{good, bad}, {bad, good}} {
		got := Evaluate(query(context.Background(), servers, servers, "", port, names, time.Second))
		if got.Status != report.Open {
			t.Errorf("%v: status %s, want OPEN", servers, got.Status)
		}
		if len(got.Details) != 1 || !strings.HasPrefix(got.Details[0], "127.0.0.2: use-application-dns.net") {
			t.Errorf("%v: details %q do not name only the wrong Pi-hole", servers, got.Details)
		}
	}
}

func TestMerge(t *testing.T) {
	v4, v6, second := netip.MustParseAddr("192.168.50.2"), netip.MustParseAddr("fd00::2"), netip.MustParseAddr("192.168.50.3")
	answer := func(v Verdict) []Answer { return []Answer{{Name: Names[0], Verdict: v, Detail: "x"}} }

	// Two addresses that agree give one finding, without addresses.
	got := merge([]netip.Addr{v4, v6}, [][]Answer{answer(Answered), answer(Answered)})
	if len(got) != 1 || len(got[0].Servers) != 0 {
		t.Errorf("same answers: %+v, want one without servers", got)
	}

	got = merge([]netip.Addr{v4, second, v6}, [][]Answer{answer(Answered), answer(Negative), answer(Answered)})
	if len(got) != 2 || !slices.Equal(got[0].Servers, []netip.Addr{v4, v6}) || !slices.Equal(got[1].Servers, []netip.Addr{second}) {
		t.Errorf("different answers: %+v, want v4 and v6 together and the second Pi-hole apart", got)
	}
}

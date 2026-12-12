package canary

import (
	"net"
	"strings"
	"testing"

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
	tests := []struct {
		name string
		msg  *dns.Msg
		want Verdict
	}{
		{"NXDOMAIN", reply(dns.RcodeNameError), Negative},
		{"SERVFAIL", reply(dns.RcodeServerFailure), Negative},
		{"NOERROR without records", reply(dns.RcodeSuccess), Negative},
		{"blocked to 0.0.0.0", reply(dns.RcodeSuccess, a("0.0.0.0")), Sinkholed},
		{"real address", reply(dns.RcodeSuccess, a("17.248.1.1")), Answered},
		{"REFUSED", reply(dns.RcodeRefused), Answered},
		{"SVCB record", reply(dns.RcodeSuccess, &dns.SVCB{Hdr: dns.RR_Header{Name: "_dns.resolver.arpa.", Rrtype: dns.TypeSVCB, Class: dns.ClassINET}, Priority: 1, Target: "one.one.one.one."}), Answered},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := judge(tt.msg); got != tt.want {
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

	got = Evaluate([]Answer{{Name: Names[0], Verdict: Failed, Detail: "timeout"}})
	if got.Status != report.Skipped {
		t.Errorf("no answer: status %s, want SKIPPED", got.Status)
	}
}

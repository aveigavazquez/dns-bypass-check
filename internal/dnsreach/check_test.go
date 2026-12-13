package dnsreach

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// timeoutErr looks like the error a DNS client returns on a timeout.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestEvaluate(t *testing.T) {
	v4 := netip.MustParseAddr("192.168.1.145")
	v4b := netip.MustParseAddr("192.168.1.201")
	v6 := netip.MustParseAddr("2001:db8::145")
	ok := func(a netip.Addr) Reply { return Reply{Addr: a, Rcode: dns.RcodeSuccess} }
	fail := func(a netip.Addr, err error) Reply { return Reply{Addr: a, Err: err} }
	refusedConn := fmt.Errorf("read udp: %w", &os.SyscallError{Syscall: "read", Err: syscall.ECONNREFUSED})
	noRoute := fmt.Errorf("dial udp: %w", &os.SyscallError{Syscall: "connect", Err: syscall.ENETUNREACH})

	tests := []struct {
		name    string
		replies []Reply
		want    report.Status
		detail  string
		fix     string
	}{
		{"every address answers", []Reply{ok(v4), ok(v4b)}, report.OK, "", ""},
		{"no IPv6 route from here is not a problem", []Reply{ok(v4), fail(v6, noRoute)}, report.OK, "no route to: 2001:db8::145", ""},
		{"second Pi-hole is down", []Reply{ok(v4), fail(v4b, refusedConn)}, report.Warn, "192.168.1.201: nothing listens on port 53", "ss -lunp"},
		{"firewall drops DNS", []Reply{fail(v4, timeoutErr{})}, report.Open, "192.168.1.145: no answer", "firewall"},
		{"listening mode refuses this client", []Reply{{Addr: v4, Rcode: dns.RcodeRefused}}, report.Open, "refuses this machine's queries", "dns.listeningMode"},
		{"nothing reachable from here", []Reply{fail(v6, noRoute)}, report.Skipped, "no route to", ""},
		{"unknown error", []Reply{ok(v4), fail(v4b, errors.New("boom"))}, report.Warn, "no answer (boom)", "Check that Pi-hole runs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.replies)
			if got.ID != 0 || got.Status != tt.want {
				t.Fatalf("got check %d %s, want check 0 %s (%+v)", got.ID, got.Status, tt.want, got)
			}
			if tt.detail != "" && !strings.Contains(strings.Join(got.Details, "\n"), tt.detail) {
				t.Errorf("details %q do not mention %q", got.Details, tt.detail)
			}
			if tt.fix != "" && !strings.Contains(got.Fix, tt.fix) {
				t.Errorf("fix %q does not mention %q", got.Fix, tt.fix)
			}
			if (tt.want == report.OK || tt.want == report.Skipped) && got.Fix != "" {
				t.Errorf("%s result has a fix: %q", tt.want, got.Fix)
			}
		})
	}
}

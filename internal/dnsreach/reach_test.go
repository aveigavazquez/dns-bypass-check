package dnsreach

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// serve starts a DNS server on a free loopback UDP port that answers every
// query with rcode.
func serve(t *testing.T, rcode int) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

// freePort returns a loopback UDP port nothing listens on.
func freePort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	pc.Close()
	return port
}

var loopback = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

func TestAsk(t *testing.T) {
	tests := []struct {
		name  string
		port  uint16
		want  bool
		rcode int
	}{
		{"server answers", serve(t, dns.RcodeSuccess), true, dns.RcodeSuccess},
		{"NXDOMAIN still counts as an answer", serve(t, dns.RcodeNameError), true, dns.RcodeNameError},
		{"REFUSED still counts as an answer", serve(t, dns.RcodeRefused), true, dns.RcodeRefused},
		{"nothing listening", freePort(t), false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ask(context.Background(), loopback, "", tt.port, time.Second)
			if len(got) != 1 {
				t.Fatalf("got %d replies, want 1", len(got))
			}
			if got[0].Answered() != tt.want {
				t.Fatalf("Answered() = %v (err %v), want %v", got[0].Answered(), got[0].Err, tt.want)
			}
			if tt.want && got[0].Rcode != tt.rcode {
				t.Errorf("Rcode = %d, want %d", got[0].Rcode, tt.rcode)
			}
		})
	}
}

func TestAnyAnswered(t *testing.T) {
	refused := Reply{Err: errors.New("connection refused")}
	if AnyAnswered(nil) {
		t.Error("no replies: want false")
	}
	if AnyAnswered([]Reply{refused, refused}) {
		t.Error("only failures: want false")
	}
	if !AnyAnswered([]Reply{refused, {Rcode: dns.RcodeNameError}}) {
		t.Error("one answer: want true")
	}
}

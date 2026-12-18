package dnsreach

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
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

// servePiHole starts a DNS server on loopback that answers pi.hole A
// queries with ips (NXDOMAIN when there are none) and AAAA with no records.
func servePiHole(t *testing.T, ips ...string) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(ips) == 0 {
			m.Rcode = dns.RcodeNameError
		} else if r.Question[0].Qtype == dns.TypeA {
			for _, ip := range ips {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)})
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestInspect(t *testing.T) {
	pihole := []netip.Addr{netip.MustParseAddr("192.168.1.145"), netip.MustParseAddr("fd00::145")}
	server := loopback[0] // every test server listens on 127.0.0.1
	tests := []struct {
		name               string
		port               uint16
		forwards, isPihole bool
	}{
		{"router forwards to Pi-hole", servePiHole(t, "192.168.1.145"), true, false},
		{"Pi-hole itself on an address that wasn't given", servePiHole(t, "127.0.0.1", "192.168.1.145"), false, true},
		{"ISP resolver: NXDOMAIN for pi.hole", servePiHole(t), false, false},
		{"another Pi-hole answers with its own address", servePiHole(t, "127.0.0.1"), false, false},
		{"nothing listening", freePort(t), false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inspect(context.Background(), loopback, "", tt.port, pihole, time.Second)
			if got.Forwarders[server] != tt.forwards {
				t.Errorf("forwards = %v, want %v", got.Forwarders[server], tt.forwards)
			}
			if isPihole := len(got.Pihole) == 1 && got.Pihole[0] == server; isPihole != tt.isPihole {
				t.Errorf("Pihole = %v, want server listed: %v", got.Pihole, tt.isPihole)
			}
		})
	}
}

func TestAskRetriesLostPacket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if queries.Add(1) == 1 {
			return // lost
		}
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeSuccess)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	if got := ask(context.Background(), loopback, "", port, 200*time.Millisecond); !got[0].Answered() {
		t.Errorf("one lost packet: got %v, want an answer", got[0].Err)
	}
}

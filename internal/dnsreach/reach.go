// Package dnsreach finds out whether a DNS server answers on a set of
// addresses. The tool uses it before the checks, so that it doesn't report on
// a network as if Pi-hole were somewhere it isn't.
package dnsreach

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Reply is what happened when one address was asked.
type Reply struct {
	Addr netip.Addr
	// Err is set when no DNS answer came back at all (connection refused,
	// timeout, no route). Any answer, even REFUSED, leaves it nil.
	Err   error
	Rcode int
}

// Answered reports whether a DNS server answered on this address.
func (r Reply) Answered() bool { return r.Err == nil }

// queryName is answered by every Pi-hole; any other server answers it too,
// with NXDOMAIN, which is all this package needs.
const queryName = "pi.hole."

// Ask sends one query to port 53 of every address, in parallel. zone is the
// interface used for link-local addresses, which can't be reached without one.
func Ask(ctx context.Context, addrs []netip.Addr, zone string, timeout time.Duration) []Reply {
	return ask(ctx, addrs, zone, 53, timeout)
}

func ask(ctx context.Context, addrs []netip.Addr, zone string, port uint16, timeout time.Duration) []Reply {
	out := make([]Reply, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		out[i].Addr = a
		wg.Add(1)
		go func(r *Reply) {
			defer wg.Done()
			host := r.Addr
			if host.Is6() && host.IsLinkLocalUnicast() && zone != "" {
				host = host.WithZone(zone)
			}
			msg := new(dns.Msg)
			msg.SetQuestion(queryName, dns.TypeA)
			resp, err := Exchange(ctx, msg, net.JoinHostPort(host.String(), strconv.Itoa(int(port))), timeout)
			if err != nil {
				r.Err = err
				return
			}
			r.Rcode = resp.Rcode
		}(&out[i])
	}
	wg.Wait()
	return out
}

// Exchange sends msg to server over UDP, and once more if no answer comes
// within timeout: a single lost packet says nothing about the server.
func Exchange(ctx context.Context, msg *dns.Msg, server string, timeout time.Duration) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, msg, server)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		resp, _, err = c.ExchangeContext(ctx, msg, server)
	}
	return resp, err
}

// AnyAnswered reports whether at least one address answered.
func AnyAnswered(replies []Reply) bool {
	for _, r := range replies {
		if r.Answered() {
			return true
		}
	}
	return false
}

// Found is what asking the foreign DNS servers for pi.hole revealed.
type Found struct {
	// Forwarders pass queries on to Pi-hole, as a router set up with
	// Pi-hole as its upstream DNS server does.
	Forwarders map[netip.Addr]bool
	// Pihole are more addresses of Pi-hole itself, which were not given.
	Pihole []netip.Addr
}

// Inspect asks every server for pi.hole. Only Pi-hole answers that name with
// its own addresses, including the one the query reached it on; any other
// resolver answers NXDOMAIN. So an answer that contains one of Pi-hole's
// addresses comes from Pi-hole: directly when it also contains the server's
// own address, through a forwarder otherwise. A router with DNS rebind
// protection drops the private addresses and is not detected.
func Inspect(ctx context.Context, servers []netip.Addr, zone string, pihole []netip.Addr, timeout time.Duration) Found {
	return inspect(ctx, servers, zone, 53, pihole, timeout)
}

func inspect(ctx context.Context, servers []netip.Addr, zone string, port uint16, pihole []netip.Addr, timeout time.Duration) Found {
	isPihole := map[netip.Addr]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("")] = true
	}
	answers := make([]map[netip.Addr]bool, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s netip.Addr) {
			defer wg.Done()
			host := s
			if host.Is6() && host.IsLinkLocalUnicast() && zone != "" {
				host = host.WithZone(zone)
			}
			addr := net.JoinHostPort(host.String(), strconv.Itoa(int(port)))
			c := &dns.Client{Net: "udp", Timeout: timeout}
			got := map[netip.Addr]bool{}
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				msg := new(dns.Msg)
				msg.SetQuestion(queryName, qtype)
				if resp, _, err := c.ExchangeContext(ctx, msg, addr); err == nil {
					addresses(resp, got)
				}
			}
			answers[i] = got
		}(i, s)
	}
	wg.Wait()

	found := Found{Forwarders: map[netip.Addr]bool{}}
	for i, s := range servers {
		toPihole := false
		for a := range answers[i] {
			toPihole = toPihole || isPihole[a]
		}
		switch {
		case !toPihole:
		case answers[i][s.WithZone("")]:
			found.Pihole = append(found.Pihole, s.WithZone(""))
		default:
			found.Forwarders[s.WithZone("")] = true
		}
	}
	return found
}

// addresses adds the A and AAAA records of a successful answer to into.
func addresses(resp *dns.Msg, into map[netip.Addr]bool) {
	if resp.Rcode != dns.RcodeSuccess {
		return
	}
	for _, rr := range resp.Answer {
		var ip net.IP
		switch r := rr.(type) {
		case *dns.A:
			ip = r.A
		case *dns.AAAA:
			ip = r.AAAA
		default:
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			into[a.Unmap()] = true
		}
	}
}

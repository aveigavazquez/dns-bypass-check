// Package dnsreach finds out whether a DNS server answers on a set of
// addresses. The tool uses it before the checks, so that it doesn't report on
// a network as if Pi-hole were somewhere it isn't.
package dnsreach

import (
	"context"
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
			c := &dns.Client{Net: "udp", Timeout: timeout}
			resp, _, err := c.ExchangeContext(ctx, msg, net.JoinHostPort(host.String(), strconv.Itoa(int(port))))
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

// AnyAnswered reports whether at least one address answered.
func AnyAnswered(replies []Reply) bool {
	for _, r := range replies {
		if r.Answered() {
			return true
		}
	}
	return false
}

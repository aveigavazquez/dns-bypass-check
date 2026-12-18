package dnsreach

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/neterr"
	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

const (
	checkID   = 0
	checkName = "Pi-hole answers DNS"
)

// problem is why one address didn't answer properly.
type problem int

const (
	noProblem problem = iota
	refused           // DNS answer REFUSED
	closed            // nothing listens on port 53
	dropped           // no answer before the timeout
	noRoute           // this machine can't reach the address
	other
)

// diagnose tells what went wrong with one reply.
func diagnose(r Reply) problem {
	var netErr net.Error
	switch {
	case r.Err == nil && r.Rcode == dns.RcodeRefused:
		return refused
	case r.Err == nil:
		return noProblem
	case neterr.Is(r.Err, syscall.ECONNREFUSED), neterr.Is(r.Err, syscall.ECONNRESET):
		return closed
	case errors.As(r.Err, &netErr) && netErr.Timeout():
		return dropped
	case neterr.Is(r.Err, syscall.ENETUNREACH), neterr.Is(r.Err, syscall.EHOSTUNREACH),
		neterr.Is(r.Err, syscall.EADDRNOTAVAIL), neterr.Is(r.Err, syscall.EAFNOSUPPORT):
		return noRoute
	}
	return other
}

var (
	explain = map[problem]string{
		refused: "refuses this machine's queries",
		closed:  "nothing listens on port 53",
		dropped: "no answer: wrong address, or the query or the reply is dropped",
	}
	fixes = map[problem]string{
		refused: "Pi-hole refuses queries from a client that goes over its rate limit (dns.rateLimit) or from a network its listening mode (dns.listeningMode) doesn't serve; set the listening mode to ALL if devices in other networks or VLANs use Pi-hole.",
		closed:  "Nothing answers on port 53: either pihole-FTL isn't running (sudo systemctl status pihole-FTL) or another DNS service holds the port, such as named, systemd-resolved or the dnsmasq that NetworkManager starts for connection sharing (sudo ss -lunp 'sport = :53' shows which).",
		dropped: "Queries get no answer: check the address, then whether a firewall on the Pi-hole host (ufw, nftables) or between networks drops DNS; allow UDP and TCP port 53 to Pi-hole.",
		other:   "Check that Pi-hole runs and can be reached from this machine.",
	}
)

// Evaluate turns the replies into the result of check 0: whether Pi-hole
// answers on each of its addresses. Devices given an address that doesn't
// answer fall back to their other DNS server, around Pi-hole.
func Evaluate(replies []Reply) report.Result {
	res := report.Result{ID: checkID, Name: checkName}
	var good, untested []string
	seen := map[problem]bool{}
	var order []problem
	for _, r := range replies {
		p := diagnose(r)
		switch p {
		case noProblem:
			good = append(good, r.Addr.String())
			continue
		case noRoute:
			untested = append(untested, r.Addr.String())
			continue
		}
		why := explain[p]
		if p == other {
			why = "no answer (" + r.Err.Error() + ")"
		}
		res.Details = append(res.Details, fmt.Sprintf("%s: %s", r.Addr, why))
		if !seen[p] {
			seen[p] = true
			order = append(order, p)
		}
	}
	if len(untested) > 0 {
		res.Details = append(res.Details, "not tested, this machine has no route to: "+strings.Join(untested, ", "))
	}
	switch {
	case len(order) == 0 && len(good) > 0:
		res.Status = report.OK
		res.Summary = "Pi-hole answers DNS on " + strings.Join(good, ", ") + "."
		return res
	case len(order) == 0:
		res.Status = report.Skipped
		res.Summary = "None of Pi-hole's addresses can be reached from this machine."
		return res
	case len(good) > 0:
		res.Status = report.Warn
		res.Summary = "Pi-hole doesn't answer on every address: devices given one of the others fall back to their other DNS server, around Pi-hole."
	default:
		res.Status = report.Open
		res.Summary = "Pi-hole doesn't answer DNS: devices fall back to their other DNS server, around Pi-hole, or can't resolve at all."
	}
	var fix []string
	for _, p := range order {
		fix = append(fix, fixes[p])
	}
	res.Fix = strings.Join(fix, " ")
	return res
}

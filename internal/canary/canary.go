// Package canary implements check 6: whether Pi-hole answers the "canary"
// names that make browsers and operating systems switch to their own
// encrypted DNS, and whether it blocks the hostnames of well-known DNS
// over HTTPS resolvers. A network signals "don't" by answering the
// canaries negatively; a DoH hostname that resolves only shows that a
// client set to that provider can find it, so it is a warning, not OPEN.
package canary

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/dnsreach"
	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// Name is one canary query and what it controls.
type Name struct {
	Domain string
	Type   uint16
	Who    string // the clients that look at it
	Option string // the Pi-hole v6 setting that answers it negatively
	// DoH marks a public DNS over HTTPS resolver's hostname rather than a
	// canary. Unlike a canary, any blocking answer is enough (0.0.0.0 / ::,
	// or Pi-hole's own address in its IP blocking mode): the client simply
	// cannot find the resolver. Only a real answer counts, and then only
	// as a warning.
	DoH bool
}

// Names are the canaries Pi-hole v6 handles out of the box, plus the
// hostnames of well-known public DoH resolvers. DoH runs on port 443, so
// it cannot be blocked by port; blocking these names in Pi-hole stops a
// client that looks its resolver up by name from finding it. The list is
// kept short and to providers whose hostname is stable and documented.
var Names = []Name{
	{Domain: "use-application-dns.net.", Type: dns.TypeA, Who: "Firefox (DNS over HTTPS)", Option: "dns.specialDomains.mozillaCanary"},
	{Domain: "mask.icloud.com.", Type: dns.TypeA, Who: "iCloud Private Relay on Apple devices", Option: "dns.specialDomains.iCloudPrivateRelay"},
	{Domain: "mask-h2.icloud.com.", Type: dns.TypeA, Who: "iCloud Private Relay on Apple devices", Option: "dns.specialDomains.iCloudPrivateRelay"},
	{Domain: "_dns.resolver.arpa.", Type: dns.TypeSVCB, Who: "Windows 11 and Apple devices (Discovery of Designated Resolvers)", Option: "dns.specialDomains.designatedResolver"},
	{Domain: "dns.google.", Type: dns.TypeA, Who: "Google Public DNS over HTTPS", DoH: true},
	{Domain: "cloudflare-dns.com.", Type: dns.TypeA, Who: "Cloudflare DNS over HTTPS", DoH: true},
	{Domain: "mozilla.cloudflare-dns.com.", Type: dns.TypeA, Who: "Firefox DNS over HTTPS (Cloudflare)", DoH: true},
	{Domain: "dns.quad9.net.", Type: dns.TypeA, Who: "Quad9 DNS over HTTPS", DoH: true},
	{Domain: "doh.opendns.com.", Type: dns.TypeA, Who: "OpenDNS DNS over HTTPS", DoH: true},
	{Domain: "dns.nextdns.io.", Type: dns.TypeA, Who: "NextDNS DNS over HTTPS", DoH: true},
}

// Verdict is how Pi-hole answered one canary.
type Verdict int

const (
	// Negative: NXDOMAIN, SERVFAIL or an empty answer. The client keeps using
	// Pi-hole.
	Negative Verdict = iota
	// Sinkholed: answered with a blocking address (0.0.0.0 / ::, or Pi-hole's
	// own address / a private blocking reply in IP blocking mode), as a
	// blocklist would. Clients only honour a negative answer for a canary,
	// so this may not be enough there; for a DoH hostname it is blocked.
	Sinkholed
	// Answered: real records came back. The client may bypass Pi-hole.
	Answered
	// Failed: Pi-hole did not answer at all.
	Failed
	// Rejected: an error code other than NXDOMAIN or SERVFAIL, usually
	// REFUSED. Clients take it as a failed lookup, so they keep using
	// Pi-hole, but Pi-hole refusing the query points at its rate limit or
	// listening mode.
	Rejected
)

// Answer is the outcome for one canary.
type Answer struct {
	Name    Name
	Verdict Verdict
	Detail  string
	// Servers are the addresses that answered this way, when others of
	// Pi-hole's addresses answered differently; empty when all agree.
	Servers []netip.Addr
}

// Query asks every one of servers for every canary: with several Pi-holes,
// devices use any of them, so one that answers wrongly is enough. pihole
// holds every address of Pi-hole, answering or not, which is what an IP-mode
// blocking answer is recognised against. zone is the interface used for
// link-local addresses.
func Query(ctx context.Context, servers, pihole []netip.Addr, zone string, names []Name, timeout time.Duration) []Answer {
	return query(ctx, servers, pihole, zone, 53, names, timeout)
}

func query(ctx context.Context, servers, pihole []netip.Addr, zone string, port uint16, names []Name, timeout time.Duration) []Answer {
	perServer := make([][]Answer, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s netip.Addr) {
			defer wg.Done()
			if s.Is6() && s.IsLinkLocalUnicast() && zone != "" {
				s = s.WithZone(zone)
			}
			perServer[i] = queryOne(ctx, netip.AddrPortFrom(s, port).String(), pihole, names, timeout)
		}(i, s)
	}
	wg.Wait()
	return merge(servers, perServer)
}

func queryOne(ctx context.Context, server string, pihole []netip.Addr, names []Name, timeout time.Duration) []Answer {
	out := make([]Answer, len(names))
	for i, n := range names {
		out[i].Name = n
		msg := new(dns.Msg)
		msg.SetQuestion(n.Domain, n.Type)
		resp, err := dnsreach.Exchange(ctx, msg, server, timeout)
		if err != nil {
			out[i].Verdict = Failed
			out[i].Detail = err.Error()
			continue
		}
		out[i].Verdict, out[i].Detail = judge(resp, pihole)
	}
	return out
}

// merge joins the answers of every server, given in the same order of names.
// Servers with the same verdict for a name share one Answer, since several
// addresses may belong to the same Pi-hole.
func merge(servers []netip.Addr, perServer [][]Answer) []Answer {
	var out []Answer
	if len(perServer) == 0 {
		return out
	}
	for n := range perServer[0] {
		first := len(out)
	next:
		for i, answers := range perServer {
			a := answers[n]
			for k := first; k < len(out); k++ {
				if out[k].Verdict == a.Verdict {
					out[k].Servers = append(out[k].Servers, servers[i])
					continue next
				}
			}
			a.Servers = []netip.Addr{servers[i]}
			out = append(out, a)
		}
		if len(out) == first+1 {
			out[first].Servers = nil
		}
	}
	return out
}

// judge classifies one answer. pihole is every address Pi-hole is known
// to answer on, so that its IP blocking mode (dns.blocking.mode = IP or
// IP-NODATA-AAAA, answering with Pi-hole's own address or the configured
// dns.reply.blocking.IPv4/IPv6) counts as blocked, not as a real answer.
func judge(resp *dns.Msg, pihole []netip.Addr) (Verdict, string) {
	rcode := dns.RcodeToString[resp.Rcode]
	if resp.Rcode != dns.RcodeSuccess {
		if resp.Rcode == dns.RcodeNameError || resp.Rcode == dns.RcodeServerFailure {
			return Negative, rcode
		}
		return Rejected, rcode
	}
	var records int
	sinkholed := true
	for _, rr := range resp.Answer {
		switch r := rr.(type) {
		case *dns.A:
			records++
			sinkholed = sinkholed && isBlockingAddr(r.A, pihole)
		case *dns.AAAA:
			records++
			sinkholed = sinkholed && isBlockingAddr(r.AAAA, pihole)
		case *dns.CNAME:
			// followed by the address records
		default:
			records++
			sinkholed = false
		}
	}
	switch {
	case records == 0:
		return Negative, "NOERROR, no records"
	case sinkholed:
		return Sinkholed, "answered with a blocking address (0.0.0.0 / :: or Pi-hole's own)"
	}
	return Answered, fmt.Sprintf("answered with %d record(s)", records)
}

// isBlockingAddr reports whether an answer address can only be a blocking
// reply, never the real public resolver a DoH hostname (or a canary)
// would point at: the unspecified address, one of Pi-hole's own
// addresses, or a private, loopback or link-local address, which is what
// a configured dns.reply.blocking.IPv4/IPv6 holds in practice. The tool
// cannot read that setting without the API, so a public custom blocking
// reply that is not among Pi-hole's known addresses still reads as a
// real answer.
func isBlockingAddr(ip net.IP, pihole []netip.Addr) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, known := range pihole {
		if addr == known.Unmap() {
			return true
		}
	}
	return false
}

// Evaluate turns the answers into the result of check 6.
func Evaluate(answers []Answer) report.Result {
	res := report.Result{ID: 6, Name: "Encrypted DNS canary names"}
	var open, sinkholed, rejected, failed, dohResolved int
	options := map[string]bool{}
	var optionList []string
	for _, a := range answers {
		line := fmt.Sprintf("%s (%s): %s", trimDot(a.Name.Domain), a.Name.Who, a.Detail)
		if a.Name.DoH {
			// Blocked is blocked, however Pi-hole's blocking mode spells
			// it (0.0.0.0 / ::, Pi-hole's own address, NXDOMAIN or an
			// empty answer). A real
			// answer only means a client set to this provider can find
			// it; apps that use the resolver's address directly are not
			// affected either way, so this is a warning, not OPEN.
			switch a.Verdict {
			case Answered:
				dohResolved++
				line += ": a client set to this provider can find it by name"
			case Rejected:
				rejected++
				line += ": clients treat it as negative, but Pi-hole should answer the query, not refuse it"
			case Failed:
				failed++
				line = fmt.Sprintf("%s: Pi-hole did not answer (%s)", trimDot(a.Name.Domain), a.Detail)
			default:
				continue
			}
			res.Details = append(res.Details, on(a.Servers)+line)
			continue
		}
		switch a.Verdict {
		case Negative:
			continue
		case Answered:
			open++
		case Sinkholed:
			sinkholed++
			line += ", but clients only respect a negative answer"
		case Rejected:
			rejected++
			line += ": clients treat it as negative, but Pi-hole should answer the query, not refuse it"
		case Failed:
			failed++
			line = fmt.Sprintf("%s: Pi-hole did not answer (%s)", trimDot(a.Name.Domain), a.Detail)
		}
		res.Details = append(res.Details, on(a.Servers)+line)
		// Only the names Pi-hole answered wrongly need their setting turned on.
		if (a.Verdict == Answered || a.Verdict == Sinkholed) && !options[a.Name.Option] {
			options[a.Name.Option] = true
			optionList = append(optionList, a.Name.Option)
		}
	}
	switch {
	case open > 0:
		res.Status = report.Open
		res.Summary = "Pi-hole lets clients discover encrypted DNS, so they may switch to it and bypass Pi-hole."
	case sinkholed > 0:
		res.Status = report.Warn
		res.Summary = "Some canary names are blocked by a list instead of answered negatively."
	case rejected > 0:
		res.Status = report.Warn
		res.Summary = "Pi-hole refused some canary queries instead of answering them."
	case dohResolved > 0:
		res.Status = report.Warn
		res.Summary = "Pi-hole resolves the hostnames of some public DNS over HTTPS resolvers, so a client set to one of them can find it and bypass Pi-hole."
	case failed > 0:
		res.Status = report.Skipped
		res.Summary = "Pi-hole did not answer the canary queries."
		if failed < len(answers) {
			res.Summary = "Pi-hole did not answer some of the canary queries, so this check is incomplete. The names it did answer are fine."
		}
		return res
	default:
		res.Status = report.OK
		res.Summary = "Pi-hole answers every canary name negatively and blocks the well-known DNS over HTTPS hostnames, so Firefox, iCloud Private Relay and resolver discovery stay off."
		return res
	}
	var fix []string
	if len(optionList) > 0 {
		fix = append(fix, settingsFix(optionList, options))
	}
	if dohResolved > 0 {
		fix = append(fix, "Add a DNS over HTTPS blocklist to Pi-hole (or block the hostnames above) so clients cannot look these resolvers up by name. Note that a phone with Android Private DNS set by hand to one of these hostnames then loses DNS until it is switched off; that is the point, but people should know before it happens.")
	}
	if rejected > 0 {
		fix = append(fix, "Pi-hole refuses queries from a client that goes over its rate limit (dns.rateLimit) or from a network its listening mode (dns.listeningMode) doesn't serve: run the tool again in a minute, or check those two settings.")
	}
	res.Fix = strings.Join(fix, " ")
	return res
}

// settingsFix names the Pi-hole settings that answer the given canaries
// negatively, with the Pi-hole v5 equivalents.
func settingsFix(optionList []string, options map[string]bool) string {
	fix := "Turn these Pi-hole settings on (Settings > All settings > DNS, or `pihole-FTL --config <name> true`): " +
		strings.Join(optionList, ", ") + ". They are on by default in Pi-hole v6."
	var v5 []string
	if options["dns.specialDomains.iCloudPrivateRelay"] {
		v5 = append(v5, "set BLOCK_ICLOUD_PR=true in /etc/pihole/pihole-FTL.conf and run pihole restartdns")
	}
	if options["dns.specialDomains.designatedResolver"] {
		v5 = append(v5, "run pihole -b _dns.resolver.arpa (v5 has no setting for it)")
	}
	if len(v5) > 0 {
		fix += " On Pi-hole v5: " + strings.Join(v5, "; ") + "; or better, update to v6."
	}
	return fix + " Other DNS filters need these names answered with NXDOMAIN, not blocked to 0.0.0.0."
}

// on starts a detail line with the addresses it is about, if not all.
func on(servers []netip.Addr) string {
	if len(servers) == 0 {
		return ""
	}
	list := make([]string, len(servers))
	for i, s := range servers {
		list[i] = s.String()
	}
	return strings.Join(list, ", ") + ": "
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}

// Package canary implements check 6: whether Pi-hole answers the "canary"
// names that make browsers and operating systems switch to their own
// encrypted DNS. A network signals "don't" by answering them negatively.
package canary

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// Name is one canary query and what it controls.
type Name struct {
	Domain string
	Type   uint16
	Who    string // the clients that look at it
	Option string // the Pi-hole v6 setting that answers it negatively
}

// Names are the canaries Pi-hole v6 handles out of the box.
var Names = []Name{
	{"use-application-dns.net.", dns.TypeA, "Firefox (DNS over HTTPS)", "dns.specialDomains.mozillaCanary"},
	{"mask.icloud.com.", dns.TypeA, "iCloud Private Relay on Apple devices", "dns.specialDomains.iCloudPrivateRelay"},
	{"mask-h2.icloud.com.", dns.TypeA, "iCloud Private Relay on Apple devices", "dns.specialDomains.iCloudPrivateRelay"},
	{"_dns.resolver.arpa.", dns.TypeSVCB, "Windows 11 and Apple devices (Discovery of Designated Resolvers)", "dns.specialDomains.designatedResolver"},
}

// Verdict is how Pi-hole answered one canary.
type Verdict int

const (
	// Negative: NXDOMAIN, SERVFAIL or an empty answer. The client keeps using
	// Pi-hole.
	Negative Verdict = iota
	// Sinkholed: answered with 0.0.0.0 or ::, as a blocklist would. Clients
	// only honour a negative answer, so this may not be enough.
	Sinkholed
	// Answered: real records came back. The client may bypass Pi-hole.
	Answered
	// Failed: Pi-hole did not answer at all.
	Failed
)

// Answer is the outcome for one canary.
type Answer struct {
	Name    Name
	Verdict Verdict
	Detail  string
}

// Query asks Pi-hole for every canary.
func Query(ctx context.Context, pihole netip.Addr, names []Name, timeout time.Duration) []Answer {
	out := make([]Answer, len(names))
	c := &dns.Client{Net: "udp", Timeout: timeout}
	server := net.JoinHostPort(pihole.String(), "53")
	for i, n := range names {
		out[i].Name = n
		msg := new(dns.Msg)
		msg.SetQuestion(n.Domain, n.Type)
		resp, _, err := c.ExchangeContext(ctx, msg, server)
		if err != nil {
			out[i].Verdict = Failed
			out[i].Detail = err.Error()
			continue
		}
		out[i].Verdict, out[i].Detail = judge(resp)
	}
	return out
}

func judge(resp *dns.Msg) (Verdict, string) {
	rcode := dns.RcodeToString[resp.Rcode]
	if resp.Rcode != dns.RcodeSuccess {
		if resp.Rcode == dns.RcodeNameError || resp.Rcode == dns.RcodeServerFailure {
			return Negative, rcode
		}
		return Answered, rcode
	}
	var records int
	sinkholed := true
	for _, rr := range resp.Answer {
		switch r := rr.(type) {
		case *dns.A:
			records++
			sinkholed = sinkholed && r.A.IsUnspecified()
		case *dns.AAAA:
			records++
			sinkholed = sinkholed && r.AAAA.IsUnspecified()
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
		return Sinkholed, "answered with 0.0.0.0 / ::"
	}
	return Answered, fmt.Sprintf("answered with %d record(s)", records)
}

// Evaluate turns the answers into the result of check 6.
func Evaluate(answers []Answer) report.Result {
	res := report.Result{ID: 6, Name: "Encrypted DNS canary names"}
	var open, warn, failed int
	options := map[string]bool{}
	var optionList []string
	for _, a := range answers {
		line := fmt.Sprintf("%s (%s): %s", trimDot(a.Name.Domain), a.Name.Who, a.Detail)
		switch a.Verdict {
		case Negative:
			continue
		case Answered:
			open++
		case Sinkholed:
			warn++
			line += ", but clients only respect a negative answer"
		case Failed:
			failed++
			line = fmt.Sprintf("%s: Pi-hole did not answer (%s)", trimDot(a.Name.Domain), a.Detail)
		}
		res.Details = append(res.Details, line)
		if a.Verdict != Failed && !options[a.Name.Option] {
			options[a.Name.Option] = true
			optionList = append(optionList, a.Name.Option)
		}
	}
	switch {
	case open > 0:
		res.Status = report.Open
		res.Summary = "Pi-hole lets clients discover encrypted DNS, so they may switch to it and bypass Pi-hole."
	case warn > 0:
		res.Status = report.Warn
		res.Summary = "Some canary names are blocked by a list instead of answered negatively."
	case failed > 0:
		res.Status = report.Skipped
		res.Summary = "Pi-hole did not answer the canary queries."
		return res
	default:
		res.Status = report.OK
		res.Summary = "Pi-hole answers every canary name negatively, so Firefox, iCloud Private Relay and resolver discovery stay off."
		return res
	}
	res.Fix = "Turn these Pi-hole settings on (Settings > All settings > DNS, or `pihole-FTL --config <name> true`): "
	for i, o := range optionList {
		if i > 0 {
			res.Fix += ", "
		}
		res.Fix += o
	}
	res.Fix += ". They are on by default in Pi-hole v6."
	var v5 []string
	if options["dns.specialDomains.iCloudPrivateRelay"] {
		v5 = append(v5, "set BLOCK_ICLOUD_PR=true in /etc/pihole/pihole-FTL.conf and run pihole restartdns")
	}
	if options["dns.specialDomains.designatedResolver"] {
		v5 = append(v5, "run pihole -b _dns.resolver.arpa (v5 has no setting for it)")
	}
	if len(v5) > 0 {
		res.Fix += " On Pi-hole v5: " + strings.Join(v5, "; ") + "; or better, update to v6."
	}
	res.Fix += " Other DNS filters need these names answered with NXDOMAIN, not blocked to 0.0.0.0."
	return res
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}

// Package egress implements checks 4 and 5: whether devices on the network can
// reach public DNS resolvers directly, over plain DNS (port 53) or DNS over
// TLS (port 853), instead of asking Pi-hole.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// Resolver is a public DNS resolver devices may have hardcoded.
type Resolver struct {
	Name       string
	Addr       netip.Addr
	ServerName string // TLS name for DNS over TLS; empty if it offers none
}

// Resolvers are the public resolvers probed by both checks: the big three,
// and the ones some devices (often IoT devices from Chinese vendors, and old
// firmware) hardcode instead. Only those with a ServerName are probed over
// DNS over TLS.
var Resolvers = []Resolver{
	{"Cloudflare", netip.MustParseAddr("1.1.1.1"), "cloudflare-dns.com"},
	{"Google", netip.MustParseAddr("8.8.8.8"), "dns.google"},
	{"Quad9", netip.MustParseAddr("9.9.9.9"), "dns.quad9.net"},
	{"Cloudflare", netip.MustParseAddr("2606:4700:4700::1111"), "cloudflare-dns.com"},
	{"Google", netip.MustParseAddr("2001:4860:4860::8888"), "dns.google"},
	{"Quad9", netip.MustParseAddr("2620:fe::fe"), "dns.quad9.net"},
	{"114DNS", netip.MustParseAddr("114.114.114.114"), ""},
	{"AliDNS", netip.MustParseAddr("223.5.5.5"), "dns.alidns.com"},
	{"OpenDNS", netip.MustParseAddr("208.67.222.222"), "dns.opendns.com"},
	{"Level 3", netip.MustParseAddr("4.2.2.1"), ""},
	{"Level 3", netip.MustParseAddr("4.2.2.2"), ""},
}

// Outcome is what happened when probing one resolver over one transport.
type Outcome int

const (
	// Blocked: no answer (dropped, rejected or reset).
	Blocked Outcome = iota
	// Reachable: the public resolver itself answered, so Pi-hole is bypassed.
	Reachable
	// Intercepted: an answer came back, but from Pi-hole: something on the
	// network redirects the traffic to it.
	Intercepted
	// NoRoute: this machine has no route to the address (typically no IPv6).
	NoRoute
	// Unverified: the resolver's certificate can't be checked because this
	// machine has no CA certificates. Other devices do have them.
	Unverified
	// Refused: a REFUSED answer, usually from something on the way that
	// intercepted the query. A device can't resolve through that either.
	Refused
)

// Probe is the result of one resolver/transport pair.
type Probe struct {
	Resolver  Resolver
	Transport string // "UDP", "TCP" or "TLS"
	Outcome   Outcome
}

// probeName only exists on Pi-hole, which answers it with its own address. A
// public resolver answers NXDOMAIN, so an answer with one of Pi-hole's
// addresses means the query was redirected to Pi-hole.
const probeName = "pi.hole."

// blockedNames are ad domains that public resolvers resolve to real addresses
// and that common blocklists block. A filter that doesn't know pi.hole (AdGuard
// Home, for one) usually blocks one of them, and getting its exact block answer
// back from a public resolver's address shows the query was redirected.
var blockedNames = []string{"doubleclick.net.", "googleadservices.com.", "googlesyndication.com."}

// filterPort is the port the filter is asked on. Tests point it elsewhere.
var filterPort uint16 = 53

// marker is the query sent to public resolvers, and the test that recognises
// an answer as the filter's.
type marker struct {
	name       string
	fromFilter func(*dns.Msg) bool
}

// addrMarker recognises Pi-hole: an answer to pi.hole with one of its addresses.
func addrMarker(isPihole map[netip.Addr]bool) marker {
	return marker{probeName, func(m *dns.Msg) bool { return hasAddr(m, isPihole) }}
}

// matchMarker recognises the filter's own answer for name: same response code
// and same addresses, ignoring order and TTLs.
func matchMarker(name string, filterAnswer *dns.Msg) marker {
	want := fingerprint(filterAnswer)
	return marker{name, func(m *dns.Msg) bool { return fingerprint(m) == want }}
}

// chooseMarker asks the filter which query to use. pi.hole comes first, so
// nothing changes for Pi-hole. A filter that doesn't answer pi.hole with its
// own address is asked for blockedNames, and the first one it blocks is used,
// with its exact answer as the test. If neither works (the filter can't be
// reached, or it answers blocked names with a block page address), pi.hole is
// kept and the check behaves as before.
func chooseMarker(ctx context.Context, pihole []netip.Addr, timeout time.Duration) marker {
	isPihole := map[netip.Addr]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("")] = true
	}
	byAddr := addrMarker(isPihole)
	ask := func(name string) *dns.Msg {
		for _, a := range pihole {
			if resp, err := queryFilter(ctx, a, name, timeout); err == nil {
				return resp
			}
		}
		return nil
	}
	if resp := ask(probeName); resp == nil || hasAddr(resp, isPihole) {
		return byAddr
	}
	for _, name := range blockedNames {
		if resp := ask(name); resp != nil && isBlockAnswer(resp) {
			return matchMarker(name, resp)
		}
	}
	return byAddr
}

// queryFilter sends one A query to the filter over UDP.
func queryFilter(ctx context.Context, server netip.Addr, name string, timeout time.Duration) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(name, dns.TypeA)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, msg, netip.AddrPortFrom(server, filterPort).String())
	return resp, err
}

// ProbePlain queries every resolver over UDP and TCP port 53, in parallel.
// pihole holds Pi-hole's addresses, to recognise a redirected query.
func ProbePlain(ctx context.Context, resolvers []Resolver, pihole []netip.Addr, timeout time.Duration) []Probe {
	m := chooseMarker(ctx, pihole, timeout)
	var jobs []Probe
	for _, r := range resolvers {
		jobs = append(jobs, Probe{Resolver: r, Transport: "UDP"}, Probe{Resolver: r, Transport: "TCP"})
	}
	return runAll(jobs, func(p *Probe) {
		msg := new(dns.Msg)
		msg.SetQuestion(m.name, dns.TypeA)
		c := &dns.Client{Net: strings.ToLower(p.Transport), Timeout: timeout}
		addr := net.JoinHostPort(p.Resolver.Addr.String(), "53")
		resp, _, err := c.ExchangeContext(ctx, msg, addr)
		if err != nil {
			p.Outcome = classify(err)
			return
		}
		p.Outcome = plainOutcome(resp, m)
	})
}

// plainOutcome judges an answer to the marker query. Only an answer the filter
// would give shows a redirect: some ISPs answer unknown names with the address
// of their own search page, which still means the public resolver (or the
// ISP's) was reached.
func plainOutcome(resp *dns.Msg, m marker) Outcome {
	if resp.Rcode == dns.RcodeRefused {
		return Refused
	}
	if m.fromFilter(resp) {
		return Intercepted
	}
	return Reachable
}

// hasAddr reports whether resp is a NOERROR answer holding one of addrs.
func hasAddr(resp *dns.Msg, addrs map[netip.Addr]bool) bool {
	if resp.Rcode != dns.RcodeSuccess {
		return false
	}
	for _, a := range answerAddrs(resp) {
		if addrs[a] {
			return true
		}
	}
	return false
}

// isBlockAnswer reports whether resp is how a filter answers a blocked name:
// NXDOMAIN, NOERROR without addresses, or only unspecified addresses
// (0.0.0.0, ::).
func isBlockAnswer(resp *dns.Msg) bool {
	switch resp.Rcode {
	case dns.RcodeNameError:
		return true
	case dns.RcodeSuccess:
		for _, a := range answerAddrs(resp) {
			if !a.IsUnspecified() {
				return false
			}
		}
		return true
	}
	return false
}

// fingerprint is a response code and its sorted addresses, so two answers can
// be compared without caring about order or TTLs.
func fingerprint(resp *dns.Msg) string {
	var addrs []string
	for _, a := range answerAddrs(resp) {
		addrs = append(addrs, a.String())
	}
	slices.Sort(addrs)
	return dns.RcodeToString[resp.Rcode] + " " + strings.Join(addrs, ",")
}

// answerAddrs returns the A and AAAA addresses in resp's answer section.
func answerAddrs(resp *dns.Msg) []netip.Addr {
	var out []netip.Addr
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
			out = append(out, a.Unmap())
		}
	}
	return out
}

// ProbeTLS opens a TLS connection to every resolver on port 853, in parallel.
// A completed handshake with a valid certificate for the resolver's name is
// all a device needs to use DNS over TLS.
func ProbeTLS(ctx context.Context, resolvers []Resolver, timeout time.Duration) []Probe {
	jobs := make([]Probe, 0, len(resolvers))
	for _, r := range resolvers {
		if r.ServerName != "" {
			jobs = append(jobs, Probe{Resolver: r, Transport: "TLS"})
		}
	}
	return runAll(jobs, func(p *Probe) {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: timeout},
			Config:    &tls.Config{ServerName: p.Resolver.ServerName, MinVersion: tls.VersionTLS12},
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(p.Resolver.Addr.String(), "853"))
		if err != nil {
			// A failed handshake (wrong certificate, reset) blocks DoT just
			// as well as a dropped connection.
			p.Outcome = classify(err)
			var certErr *tls.CertificateVerificationError
			if errors.As(err, &certErr) && noSystemRoots() {
				p.Outcome = Unverified
			}
			return
		}
		conn.Close()
		p.Outcome = Reachable
	})
}

// runAll runs probe on every job in parallel. Jobs whose address this machine
// has no route to are marked NoRoute without probing, so that an ICMP
// "unreachable" sent back by a router on the way still counts as Blocked.
func runAll(jobs []Probe, probe func(*Probe)) []Probe {
	var wg sync.WaitGroup
	for i := range jobs {
		if !hasRoute(jobs[i].Resolver.Addr) {
			jobs[i].Outcome = NoRoute
			continue
		}
		wg.Add(1)
		go func(p *Probe) {
			defer wg.Done()
			probe(p)
		}(&jobs[i])
	}
	wg.Wait()
	return jobs
}

// hasRoute asks the local routing table, without sending anything: dialing
// UDP only selects a route and a source address.
func hasRoute(addr netip.Addr) bool {
	c, err := net.Dial("udp", netip.AddrPortFrom(addr, 9).String())
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// classify maps a failed probe to an outcome. The local route was already
// checked, so every failure here (timeout, reset, ICMP unreachable from a
// router, bad certificate) means a device could not use that resolver.
func classify(err error) Outcome {
	if errors.Is(err, syscall.EAFNOSUPPORT) {
		return NoRoute
	}
	return Blocked
}

// noSystemRoots reports whether this machine has no CA certificates at all,
// as in a minimal container.
func noSystemRoots() bool {
	pool, err := x509.SystemCertPool()
	return err != nil || pool.Equal(x509.NewCertPool())
}

// noneTested reports whether no resolver could be probed for lack of a route.
func noneTested(probes []Probe) bool {
	for _, p := range probes {
		if p.Outcome != NoRoute {
			return false
		}
	}
	return true
}

// hostNote is added when the tool runs on the Pi-hole host: that host must
// usually be allowed to reach upstream resolvers, so a firewall that blocks
// everyone else would still look open from here.
const hostNote = "this ran on the Pi-hole host, which usually needs to reach upstream DNS; if your firewall exempts it, run the tool from another device to confirm"

// EvaluatePlain turns the port 53 probes into the result of check 4.
func EvaluatePlain(probes []Probe, onPiholeHost bool) report.Result {
	res := report.Result{ID: 4, Name: "Outbound plain DNS (port 53)"}
	open, intercepted, refused, noRoute := summarize(probes)
	switch {
	case len(open) > 0:
		res.Status = report.Open
		res.Summary = "Devices with a hardcoded DNS server (smart TVs, Chromecast, some apps) can skip Pi-hole and ask public resolvers directly."
		res.Details = open
		if onPiholeHost {
			res.Details = append(res.Details, hostNote)
		}
		res.Fix = "On the router or firewall, block outgoing DNS (UDP and TCP port 53) from every device except Pi-hole, or better, redirect it to Pi-hole with a NAT rule so hardcoded devices keep working. Many ISP routers can't do this; OpenWrt, pfSense/OPNsense, UniFi and MikroTik can."
	case len(intercepted) > 0:
		res.Status = report.OK
		res.Summary = "Queries to public resolvers are redirected to your DNS filter."
		res.Details = intercepted
	case noneTested(probes):
		res.Status = report.Skipped
		res.Summary = "This machine has no route to any public resolver, so nothing could be tested."
		return res
	default:
		res.Status = report.OK
		res.Summary = "Public DNS resolvers can't be reached on port 53."
	}
	for _, l := range refused {
		res.Details = append(res.Details, l+": the query is probably intercepted, and devices can't resolve through it")
	}
	if len(noRoute) > 0 {
		res.Details = append(res.Details, "not tested, this machine has no route to: "+strings.Join(noRoute, ", "))
	}
	return res
}

// EvaluateTLS turns the port 853 probes into the result of check 5.
func EvaluateTLS(probes []Probe, onPiholeHost bool) report.Result {
	res := report.Result{ID: 5, Name: "DNS over TLS (port 853)"}
	open, _, _, noRoute := summarize(probes)
	unverified := slices.ContainsFunc(probes, func(p Probe) bool { return p.Outcome == Unverified })
	switch {
	case len(open) > 0:
		res.Status = report.Open
		res.Summary = "Devices can send encrypted DNS over TLS to public resolvers, which Pi-hole can neither see nor filter (for example Android's Private DNS set to a provider)."
		res.Details = open
		if onPiholeHost {
			res.Details = append(res.Details, hostNote)
		}
		res.Fix = "Block outgoing port 853 (TCP, and UDP for DNS over QUIC) on the router or firewall. Android's Private DNS on \"Automatic\" isn't affected: it uses the DNS server the network hands out. A phone set by hand to a provider loses DNS until that is changed, except with dns.google and cloudflare-dns.com: recent Android versions also reach those over HTTP/3 (UDP port 443), so block these two names in Pi-hole as well."
	case noneTested(probes):
		res.Status = report.Skipped
		res.Summary = "This machine has no route to any public resolver, so nothing could be tested."
		return res
	case unverified:
		res.Status = report.Skipped
		res.Summary = "Something answers on port 853, but this machine has no CA certificates to check that it's the public resolvers. Install them (the ca-certificates package on most Linux systems) and run the tool again."
	default:
		res.Status = report.OK
		res.Summary = "Public resolvers can't be reached over DNS over TLS."
	}
	if len(noRoute) > 0 {
		res.Details = append(res.Details, "not tested, this machine has no route to: "+strings.Join(noRoute, ", "))
	}
	return res
}

// summarize groups the probes per provider and transports, e.g.
// "8.8.8.8 (Google) answers over TCP, UDP" or
// "4.2.2.1, 4.2.2.2 (Level 3) answer over UDP".
func summarize(probes []Probe) (open, intercepted, refused, noRoute []string) {
	type key struct {
		addr netip.Addr
		name string
	}
	byOutcome := map[Outcome]map[key][]string{}
	for _, p := range probes {
		k := key{p.Resolver.Addr, p.Resolver.Name}
		if byOutcome[p.Outcome] == nil {
			byOutcome[p.Outcome] = map[key][]string{}
		}
		byOutcome[p.Outcome][k] = append(byOutcome[p.Outcome][k], p.Transport)
	}
	lines := func(o Outcome, one, many string) []string {
		// Addresses of one provider reached over the same transports share
		// a line.
		type group struct{ name, transports string }
		addrs := map[group][]netip.Addr{}
		for k, ts := range byOutcome[o] {
			sort.Strings(ts)
			g := group{k.name, strings.Join(ts, ", ")}
			addrs[g] = append(addrs[g], k.addr)
		}
		var out []string
		for g, as := range addrs {
			sort.Slice(as, func(i, j int) bool { return as[i].Less(as[j]) })
			list := make([]string, len(as))
			for i, a := range as {
				list[i] = a.String()
			}
			verb := one
			if len(as) > 1 {
				verb = many
			}
			out = append(out, fmt.Sprintf("%s (%s) %s over %s", strings.Join(list, ", "), g.name, verb, g.transports))
		}
		sort.Strings(out)
		return out
	}
	open = lines(Reachable, "answers", "answer")
	intercepted = lines(Intercepted, "is redirected to your DNS filter", "are redirected to your DNS filter")
	refused = lines(Refused, "answers REFUSED", "answer REFUSED")
	for k := range byOutcome[NoRoute] {
		noRoute = appendUnique(noRoute, k.addr.String())
	}
	sort.Strings(noRoute)
	return open, intercepted, refused, noRoute
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// IsLocal reports whether any of addrs belongs to this machine.
func IsLocal(addrs []netip.Addr) bool {
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: listing local addresses:", err)
		return false
	}
	local := map[netip.Addr]bool{}
	for _, a := range ifaddrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				local[ip.Unmap()] = true
			}
		}
	}
	for _, a := range addrs {
		if local[a.WithZone("")] {
			return true
		}
	}
	return false
}

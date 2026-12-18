// Package sysdns reads the DNS servers the operating system already got for
// an interface, from Router Advertisements, DHCPv6 or DHCP. Any user can read
// them, so checks 1 to 3 fall back to them when their own probe can't run
// (no privileges, port 546 taken, Windows or macOS).
//
// The configuration only shows what this computer accepted: one DHCP server,
// whatever the OS kept from IPv6, nothing at all with a static setup. So a
// foreign server found here proves a bypass, while finding none proves
// nothing.
package sysdns

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// ErrNotFound means no source of DNS settings could be read.
var ErrNotFound = errors.New("no DNS settings found")

// Config is what the OS reports for one interface.
type Config struct {
	// Servers are the DNS servers in use, without local stubs such as
	// 127.0.0.53 and without Windows' fec0:0:0:ffff::/48 placeholders.
	Servers []netip.Addr
	// Manual are servers set by hand on this computer.
	Manual []netip.Addr
	// Ignores4 and Ignores6 say the OS drops the DNS servers the network
	// hands out for that family (NetworkManager's ignore-auto-dns, a static
	// DNS server on Windows): then Servers say nothing about the network.
	Ignores4, Ignores6 bool
	// Source names where the servers were read, for the report.
	Source string
	// Unsure is true when the source doesn't say where a server came from:
	// /etc/resolv.conf, which covers every interface, or systemd-resolved
	// without NetworkManager. It may be set by hand or come from a VPN.
	Unsure bool
	// Shown are servers left out because another check already reported
	// them from its own probe, named by ShownBy.
	Shown   []netip.Addr
	ShownBy string
}

// family returns the servers of one address family that may have come from
// the network.
func (c Config) family(v6 bool) []netip.Addr {
	manual := map[netip.Addr]bool{}
	for _, a := range c.Manual {
		manual[a.WithZone("")] = true
	}
	var out []netip.Addr
	for _, a := range c.Servers {
		if a.Is6() == v6 && !manual[a.WithZone("")] {
			out = append(out, a)
		}
	}
	return out
}

// Without returns the configuration minus the given servers, which check
// "by" already reported from its own probe (for instance check 1 from a
// Router Advertisement), so they don't show up twice.
func (c Config) Without(addrs []netip.Addr, by string) Config {
	drop := map[netip.Addr]bool{}
	for _, a := range addrs {
		drop[a.WithZone("")] = true
	}
	var keep, shown []netip.Addr
	for _, a := range c.Servers {
		if drop[a.WithZone("")] {
			shown = append(shown, a)
		} else {
			keep = append(keep, a)
		}
	}
	c.Servers, c.Shown, c.ShownBy = keep, shown, by
	return c
}

// usable drops what can't be a DNS server handed out by the network: local
// stubs (127.0.0.53, ::1), the unspecified address, and the fec0:0:0:ffff::1-3
// placeholders Windows lists when it has no IPv6 DNS server.
func usable(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	return !windowsPlaceholder.Contains(a.WithZone(""))
}

var windowsPlaceholder = netip.MustParsePrefix("fec0:0:0:ffff::/48")

// parseAddr reads one server as the tools print it: with a zone (fe80::1%eth0),
// a port (1.1.1.1:53, [fd00::1]:53) or a TLS name (1.1.1.1#cloudflare-dns.com).
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, `\:`, ":"))
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a, true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr(), true
	}
	return netip.Addr{}, false
}

func appendUnique(list []netip.Addr, a netip.Addr) []netip.Addr {
	for _, b := range list {
		if b == a {
			return list
		}
	}
	return append(list, a)
}

// ParseResolvectl reads `resolvectl dns <iface>`, which prints
// "Link 2 (eth0): 192.168.1.1 fe80::1%eth0".
func ParseResolvectl(out, iface string) []netip.Addr {
	var addrs []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "Link ") || !strings.Contains(line, "("+iface+"):") {
			continue
		}
		_, list, _ := strings.Cut(line, "):")
		for _, f := range strings.Fields(list) {
			if a, ok := parseAddr(f); ok && usable(a) {
				addrs = appendUnique(addrs, a)
			}
		}
	}
	return addrs
}

// ParseNmcliDevice reads `nmcli -t -f IP4.DNS,IP6.DNS device show <iface>`,
// which prints "IP4.DNS[1]:192.168.1.1" and "IP6.DNS[1]:fe80::1".
func ParseNmcliDevice(out string) []netip.Addr {
	var addrs []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		key, val, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok || !(strings.HasPrefix(key, "IP4.DNS") || strings.HasPrefix(key, "IP6.DNS")) {
			continue
		}
		if a, ok := parseAddr(val); ok && usable(a) {
			addrs = appendUnique(addrs, a)
		}
	}
	return addrs
}

// ParseList reads a list of servers separated by commas or spaces, as
// `nmcli -g ipv4.dns connection show` and the Windows registry give them.
func ParseList(s string) []netip.Addr {
	s = strings.ReplaceAll(s, `\:`, ":")
	var addrs []netip.Addr
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if a, ok := parseAddr(f); ok && usable(a) {
			addrs = appendUnique(addrs, a)
		}
	}
	return addrs
}

// ParseResolvConf reads the nameserver lines of /etc/resolv.conf.
func ParseResolvConf(out string) []netip.Addr {
	var addrs []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, ok := parseAddr(f[1]); ok && usable(a) {
				addrs = appendUnique(addrs, a)
			}
		}
	}
	return addrs
}

// ParseScutil reads `scutil --dns` on macOS. It prefers the resolvers scoped
// to the interface ("if_index : 6 (en0)"), and falls back to the default
// resolver when none is scoped.
func ParseScutil(out, iface string) []netip.Addr {
	var scoped, first []netip.Addr
	var cur []netip.Addr
	curIface, section, resolver := "", "", 0
	flush := func() {
		if section == "scoped" && curIface == iface {
			for _, a := range cur {
				scoped = appendUnique(scoped, a)
			}
		}
		if section == "main" && resolver == 1 {
			first = append(first, cur...)
		}
		cur, curIface = nil, ""
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "DNS configuration (for scoped queries)"):
			flush()
			section, resolver = "scoped", 0
		case strings.HasPrefix(line, "DNS configuration"):
			flush()
			section, resolver = "main", 0
		case strings.HasPrefix(line, "resolver #"):
			flush()
			resolver++
		case strings.HasPrefix(line, "nameserver["):
			if _, v, ok := strings.Cut(line, ":"); ok {
				if a, ok := parseAddr(v); ok && usable(a) {
					cur = appendUnique(cur, a)
				}
			}
		case strings.HasPrefix(line, "if_index"):
			if i, j := strings.IndexByte(line, '('), strings.IndexByte(line, ')'); i >= 0 && j > i {
				curIface = line[i+1 : j]
			}
		}
	}
	flush()
	if len(scoped) > 0 {
		return scoped
	}
	return first
}

// Evaluate judges the DNS servers this computer got for one address family,
// for a check whose own probe couldn't run. base is that check's SKIPPED
// result, whose summary says why. fix is the check's usual fix.
//
// A foreign server becomes OPEN (WARN when the source doesn't say whether
// it came from the network); anything else stays SKIPPED, because the
// configuration only covers what this computer accepted.
func Evaluate(base report.Result, v6 bool, cfg Config, readErr error, pihole []netip.Addr, forwards map[netip.Addr]bool, fix string) report.Result {
	res := base
	why := strings.TrimSuffix(base.Summary, ".")
	fam, famName := "", "IPv4"
	if v6 {
		fam, famName = "IPv6 ", "IPv6"
	}
	if readErr != nil {
		res.Summary = base.Summary + " This computer's own DNS settings couldn't be read either."
		return res
	}
	ignores := cfg.Ignores4
	if v6 {
		ignores = cfg.Ignores6
	}
	if ignores {
		res.Summary = base.Summary + fmt.Sprintf(" This computer ignores the %sDNS servers the network hands out (set by hand), so its settings say nothing about the network.", fam)
		return res
	}

	isPihole := map[netip.Addr]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("")] = true
	}
	var foreign, fwd, good []netip.Addr
	for _, a := range cfg.family(v6) {
		switch b := a.WithZone(""); {
		case isPihole[b]:
			good = append(good, b)
		case forwards[b]:
			fwd = append(fwd, b)
		default:
			foreign = append(foreign, b)
		}
	}
	source := "read from this computer's DNS settings (" + cfg.Source + ") because the network probe couldn't run: " + why
	var shown []netip.Addr
	for _, a := range cfg.Shown {
		if a.Is6() == v6 {
			shown = append(shown, a.WithZone(""))
		}
	}
	if len(foreign) == 0 {
		switch {
		case len(shown) > 0:
			res.Summary = base.Summary + fmt.Sprintf(" The %s DNS servers in this computer's settings (%s) are covered by %s.", famName, join(shown), cfg.ShownBy)
		case len(fwd) > 0:
			res.Summary = base.Summary + fmt.Sprintf(" This computer's %s DNS servers are Pi-hole or forward to it (%s), but that only covers what this computer accepted.", famName, join(append(good, fwd...)))
		case len(good) > 0:
			res.Summary = base.Summary + fmt.Sprintf(" This computer's %s DNS servers are only Pi-hole (%s), but that only covers what this computer accepted.", famName, join(good))
		default:
			res.Summary = base.Summary + fmt.Sprintf(" This computer has no %s DNS server from the network, which doesn't rule one out for other devices.", famName)
		}
		return res
	}

	res.Source = report.SourceSystem
	res.Fix = fix
	res.Details = []string{fmt.Sprintf("this computer uses %s, %s", join(foreign), report.NotPihole(len(foreign)))}
	if cfg.Unsure {
		res.Status = report.Warn
		res.Summary = fmt.Sprintf("This computer uses an %s DNS server that is not Pi-hole. It may come from the network, or be set by hand or by a VPN: %s doesn't say.", famName, cfg.Source)
		res.Details = append(res.Details, source)
		res.Fix = "If it was set by hand or by a VPN on this computer, nothing on the network is wrong. Otherwise: " + fix
		return res
	}
	res.Status = report.Open
	if v6 {
		res.Summary = "This computer got a DNS server over IPv6 (from a Router Advertisement or DHCPv6) that is not Pi-hole, so other devices that use IPv6 most likely get it too."
	} else {
		res.Summary = "This computer got a DNS server that is not Pi-hole, most likely from DHCP, so other devices most likely get it too."
	}
	res.Details = append(res.Details, source)
	return res
}

func join(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

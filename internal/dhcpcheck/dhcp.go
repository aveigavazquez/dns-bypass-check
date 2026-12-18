// Package dhcpcheck implements checks 2 and 3: which DNS servers the DHCPv6
// and DHCPv4 servers on the link hand out. Neither check takes a lease: the
// DHCPv4 check stops after the DISCOVER/OFFER exchange and the DHCPv6 check
// sends an Information-Request, which assigns no address.
package dhcpcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"

	"github.com/aveigavazquez/dns-bypass-check/internal/neterr"
	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// Offer is what one DHCP server answered.
type Offer struct {
	Server string // server identifier, or the source address
	// DNS is the list as handed out. A DHCPv4 server may list Pi-hole
	// twice on purpose (see Evaluate4), so repeats are kept.
	DNS []netip.Addr
}

// ErrPortInUse means another DHCP client on this machine holds the port.
var ErrPortInUse = errors.New("port in use")

// ErrUnsupported means this check can't run on this operating system.
var ErrUnsupported = errors.New("not supported on this operating system")

var allDHCPv6 = &net.UDPAddr{IP: net.ParseIP("ff02::1:2"), Port: dhcpv6.DefaultServerPort}

// Inform6 multicasts a DHCPv6 Information-Request on ifi and collects every
// Reply that arrives within wait.
func Inform6(ctx context.Context, ifi *net.Interface, wait time.Duration) ([]Offer, error) {
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6.DefaultClientPort})
	if err != nil {
		if neterr.Is(err, syscall.EADDRINUSE) {
			return nil, ErrPortInUse
		}
		return nil, err
	}
	defer conn.Close()

	msg, err := dhcpv6.NewMessage(
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: ifi.HardwareAddr}),
		dhcpv6.WithRequestedOptions(dhcpv6.OptionDNSRecursiveNameServer),
		dhcpv6.WithOption(dhcpv6.OptElapsedTime(0)),
	)
	if err != nil {
		return nil, err
	}
	msg.MessageType = dhcpv6.MessageTypeInformationRequest

	dst := *allDHCPv6
	dst.Zone = ifi.Name
	// Right after the interface comes up its link-local address is still
	// tentative and the kernel refuses to send from it; wait for it.
	_, err = conn.WriteTo(msg.ToBytes(), &dst)
	for retry := time.Now().Add(3 * time.Second); neterr.Is(err, syscall.EADDRNOTAVAIL) && time.Now().Before(retry); {
		time.Sleep(250 * time.Millisecond)
		_, err = conn.WriteTo(msg.ToBytes(), &dst)
	}
	if err != nil {
		return nil, fmt.Errorf("sending DHCPv6 Information-Request: %w", err)
	}
	if err := conn.SetReadDeadline(deadline(ctx, wait)); err != nil {
		return nil, err
	}

	seen := map[string]*Offer{}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return nil, err
		}
		pkt, err := dhcpv6.FromBytes(buf[:n])
		if err != nil {
			continue
		}
		reply, ok := pkt.(*dhcpv6.Message)
		if !ok || reply.TransactionID != msg.TransactionID || reply.MessageType != dhcpv6.MessageTypeReply {
			continue
		}
		server := from.IP.String()
		o := seen[server]
		if o == nil {
			o = &Offer{Server: server}
			seen[server] = o
		}
		for _, ip := range reply.Options.DNS() {
			if a, ok := netip.AddrFromSlice(ip); ok {
				o.DNS = appendUnique(o.DNS, a)
			}
		}
	}
	return sorted(seen), nil
}

// forwardSummary and forwardFix describe a DNS server that passes every query
// on to Pi-hole, such as a router with Pi-hole as its upstream DNS server.
const (
	forwardSummary = "Devices get a DNS server that forwards to Pi-hole: ads are blocked, but Pi-hole sees every query as coming from that server."
	forwardFix     = "Nothing bypasses Pi-hole here. To see and filter each device separately (statistics, groups, per-client lists), hand out Pi-hole's own address instead, if the router allows it."
	// rebindHint covers a router that forwards to Pi-hole but hides it.
	rebindHint = " If a listed address is a router that forwards to Pi-hole, its DNS rebind protection may hide that: allow pi.hole as an exception there and run the tool again."
)

// Fix4Foreign and Fix6Foreign are how to stop DHCP and DHCPv6 from handing
// out a DNS server that isn't Pi-hole.
const (
	Fix4Foreign = "In the router's LAN / DHCP settings, set Pi-hole's address as the only DNS server, in both the primary and secondary fields if the router has two; a different secondary one such as 8.8.8.8 is used whenever a device feels like it. If the router can't, turn its DHCP server off and enable Pi-hole's, with dhcp.multiDNS on; don't leave both running, or devices take whichever answers first. If it allows neither, as many ISP routers do, set Pi-hole as the DNS server by hand on the devices that matter, or put your own router behind it (in bridge or modem mode if it has one) and let that router or Pi-hole do DHCP. If a listed address is a second Pi-hole, pass it with -pihole." + rebindHint
	Fix6Foreign = "In the router's IPv6 / DHCPv6 settings, hand out Pi-hole's IPv6 address as DNS server, or turn DHCPv6 off. If a listed address is a second Pi-hole, pass it with -pihole." + rebindHint
)

// soleSummary and soleFix describe a DHCPv4 server that hands out Pi-hole
// as its only DNS server. Some Android phones then add a DNS server of
// their own, which is why Pi-hole's DHCP server has dhcp.multiDNS.
const (
	soleSummary = "DHCP hands out Pi-hole as the only DNS server: some Android phones (Xiaomi and OnePlus have been reported) add their own DNS server, such as 8.8.8.8, when they are given only one, and those queries skip Pi-hole."
	soleFix     = "Hand out Pi-hole's address twice: put it in both the primary and secondary DNS fields in the router's LAN / DHCP settings, turn on dhcp.multiDNS if Pi-hole is the DHCP server, or hand out a second Pi-hole as the secondary. Never use a non-Pi-hole secondary."
)

// Evaluate4 turns the DHCPv4 offers into the result of check 3. forwards
// holds the DNS servers found to forward queries to Pi-hole.
func Evaluate4(offers []Offer, pihole []netip.Addr, forwards map[netip.Addr]bool, wait time.Duration) report.Result {
	res := report.Result{ID: 3, Name: "DNS handed out over DHCPv4"}
	if len(offers) == 0 {
		res.Status = report.Skipped
		res.Summary = fmt.Sprintf("No DHCPv4 server answered in %s (static addressing, or the DHCP server runs on this machine).", wait)
		return res
	}
	foreign, forwarded, empty, sole := judge(offers, pihole, forwards, &res, true)
	switch {
	case foreign:
		res.Status = report.Open
		res.Summary = "Devices get a DNS server from DHCP that is not Pi-hole, and may use it instead of Pi-hole at any time."
		res.Fix = Fix4Foreign
	case forwarded:
		res.Status = report.Warn
		res.Summary = forwardSummary
		res.Fix = forwardFix
	case empty:
		res.Status = report.Warn
		res.Summary = "A DHCP server hands out no DNS server at all."
		res.Fix = "Set Pi-hole's address as the DNS server in that DHCP server's settings."
	case sole:
		res.Status = report.Warn
		res.Summary = soleSummary
		res.Fix = soleFix
	default:
		res.Status = report.OK
		res.Summary = "Every DHCPv4 server hands out only Pi-hole."
	}
	if len(offers) > 1 {
		res.Details = append(res.Details, fmt.Sprintf("%d DHCP servers answered: devices take whichever answers first", len(offers)))
		if res.Status == report.OK {
			res.Status = report.Warn
			res.Summary = "Every DHCPv4 server hands out only Pi-hole, but there is more than one DHCP server on the network."
			res.Fix = "Keep a single DHCP server on the network unless the second one is intentional."
		}
	}
	return res
}

// Evaluate6 turns the DHCPv6 replies into the result of check 2. Clients only
// ask DHCPv6 for DNS when a router sets the M or O flag, so a foreign server
// nobody is told to use is a warning, not an open path. raKnown says whether
// check 1 could listen for Router Advertisements at all.
func Evaluate6(offers []Offer, pihole []netip.Addr, forwards map[netip.Addr]bool, raKnown, managedOrOther bool, wait time.Duration) report.Result {
	res := report.Result{ID: 2, Name: "DNS handed out over DHCPv6"}
	if len(offers) == 0 {
		res.Status = report.OK
		res.Summary = fmt.Sprintf("No DHCPv6 server answered in %s.", wait)
		return res
	}
	foreign, forwarded, _, _ := judge(offers, pihole, forwards, &res, false)
	if !foreign && forwarded {
		res.Status = report.Warn
		res.Summary = forwardSummary
		res.Fix = forwardFix
		return res
	}
	if !foreign {
		res.Status = report.OK
		res.Summary = "Every DHCPv6 server hands out only Pi-hole."
		return res
	}
	fix := Fix6Foreign
	if raKnown && !managedOrOther {
		res.Status = report.Warn
		res.Summary = "A DHCPv6 server hands out a DNS server that is not Pi-hole, but no router tells devices to use DHCPv6 right now."
		res.Fix = fix + " It becomes a bypass as soon as a router sets the M or O flag."
		return res
	}
	res.Status = report.Open
	res.Summary = "Devices that use DHCPv6 (Windows, macOS, Linux; not Android) get a DNS server that is not Pi-hole."
	res.Fix = fix
	return res
}

// judge appends the details for each server and reports whether any server
// hands out a DNS server that is not Pi-hole (foreign), one that forwards to
// Pi-hole (forwarded), or none at all (empty). With warnSole (check 3 only;
// whether IPv6 clients do the same is unknown) it also reports a server
// handing out Pi-hole as its only DNS server (sole): listing Pi-hole twice,
// or a second Pi-hole, is not sole.
func judge(offers []Offer, pihole []netip.Addr, forwards map[netip.Addr]bool, res *report.Result, warnSole bool) (foreign, forwarded, empty, sole bool) {
	isPihole := map[netip.Addr]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("")] = true
	}
	for _, o := range offers {
		var bad []netip.Addr
		var fwd []string
		for _, d := range o.DNS {
			d = d.WithZone("")
			switch {
			case isPihole[d]:
			case forwards[d]:
				if !contains(fwd, d.String()) {
					fwd = append(fwd, d.String())
				}
			default:
				bad = appendUnique(bad, d)
			}
		}
		switch {
		case len(o.DNS) == 0:
			empty = true
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out no DNS server", o.Server))
		case len(bad) > 0:
			foreign = true
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out %s, %s", o.Server, join(bad), report.NotPihole(len(bad))))
			res.Details = append(res.Details, report.ExplainUnusable(bad)...)
		case len(fwd) == 0 && warnSole && len(o.DNS) == 1:
			sole = true
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out Pi-hole as its only DNS server (%s)", o.Server, join(o.DNS)))
		case len(fwd) == 0:
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out only Pi-hole (%s)", o.Server, join(o.DNS)))
		}
		if len(fwd) > 0 {
			forwarded = true
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out %s, which forwards to Pi-hole: Pi-hole sees those queries as coming from it", o.Server, strings.Join(fwd, ", ")))
		}
	}
	return foreign, forwarded, empty, sole
}

// offerDNS converts the DNS servers of one DHCPv4 OFFER, keeping repeats:
// Pi-hole listed twice is the fix for a sole Pi-hole, so it must not look
// like Pi-hole listed once.
func offerDNS(ips []net.IP) []netip.Addr {
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func deadline(ctx context.Context, wait time.Duration) time.Time {
	d := time.Now().Add(wait)
	if c, ok := ctx.Deadline(); ok && c.Before(d) {
		return c
	}
	return d
}

func sorted(m map[string]*Offer) []Offer {
	out := make([]Offer, 0, len(m))
	for _, o := range m {
		out = append(out, *o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Server < out[j].Server })
	return out
}

func appendUnique(list []netip.Addr, a netip.Addr) []netip.Addr {
	for _, x := range list {
		if x == a {
			return list
		}
	}
	return append(list, a)
}

func join(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

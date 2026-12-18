// Package ra implements check 1: which DNS servers routers announce in IPv6
// Router Advertisements (RDNSS, RFC 8106).
//
// Android only learns IPv6 DNS servers this way (it has no DHCPv6 client), so
// a router that announces its own or the ISP's resolver here sends every
// Android device around Pi-hole as soon as IPv6 is up.
package ra

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

const (
	checkID   = 1
	checkName = "DNS advertised over IPv6 (Router Advertisements)"
)

var allRouters = netip.MustParseAddr("ff02::2")

// Advert is the part of a Router Advertisement this check cares about.
type Advert struct {
	Router netip.Addr
	// Managed and Other are the M and O flags: the router asks hosts to use
	// DHCPv6 for addresses (M) or for other settings such as DNS (O).
	Managed bool
	Other   bool
	// DNS lists the RDNSS servers announced with a non-zero lifetime.
	DNS []netip.Addr
}

// ErrNoIPv6 means the interface has no usable IPv6 link-local address,
// usually because IPv6 is turned off on it. The kernel then drops every IPv6
// packet on that interface, Router Advertisements included, so listening
// would hear nothing and wrongly report that no router announces DNS.
var ErrNoIPv6 = errors.New("no usable IPv6 link-local address")

// Collect sends a Router Solicitation on ifi and gathers the Router
// Advertisements that arrive within wait. Routers also send unsolicited
// advertisements, which are collected too. Duplicates from the same router
// are merged.
func Collect(ctx context.Context, ifi *net.Interface, wait time.Duration) ([]Advert, error) {
	// Right after an interface comes up its link-local address is still
	// tentative (duplicate address detection, about a second) and can't be
	// bound: retry for a while. Missing privileges won't go away, so don't
	// wait for them.
	conn, _, err := ndp.Listen(ifi, ndp.LinkLocal)
	for retry := time.Now().Add(3 * time.Second); err != nil && !errors.Is(err, os.ErrPermission) && time.Now().Before(retry); {
		time.Sleep(250 * time.Millisecond)
		conn, _, err = ndp.Listen(ifi, ndp.LinkLocal)
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, err
		}
		// Only listening is no substitute: routers send unsolicited
		// advertisements minutes apart, and none at all arrive when IPv6
		// is off on the interface.
		return nil, fmt.Errorf("%w on %s: %v", ErrNoIPv6, ifi.Name, err)
	}
	defer conn.Close()

	var filter ipv6.ICMPFilter
	filter.SetAll(true)
	filter.Accept(ipv6.ICMPTypeRouterAdvertisement)
	if err := conn.SetICMPFilter(&filter); err != nil {
		return nil, fmt.Errorf("setting ICMPv6 filter: %w", err)
	}

	rs := &ndp.RouterSolicitation{}
	if len(ifi.HardwareAddr) > 0 {
		rs.Options = []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      ifi.HardwareAddr,
		}}
	}
	if err := conn.WriteTo(rs, nil, allRouters); err != nil {
		return nil, fmt.Errorf("sending router solicitation: %w", err)
	}

	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}

	byRouter := map[netip.Addr]*Advert{}
	for {
		msg, _, from, err := conn.ReadFrom()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return nil, err
		}
		ra, ok := msg.(*ndp.RouterAdvertisement)
		if !ok {
			continue
		}
		from = from.WithZone("")
		ad := byRouter[from]
		if ad == nil {
			ad = &Advert{Router: from}
			byRouter[from] = ad
		}
		ad.Managed = ad.Managed || ra.ManagedConfiguration
		ad.Other = ad.Other || ra.OtherConfiguration
		for _, opt := range ra.Options {
			rdnss, ok := opt.(*ndp.RecursiveDNSServer)
			if !ok || rdnss.Lifetime == 0 {
				continue
			}
			for _, s := range rdnss.Servers {
				ad.DNS = appendUnique(ad.DNS, s.WithZone(""))
			}
		}
	}

	ads := make([]Advert, 0, len(byRouter))
	for _, ad := range byRouter {
		ads = append(ads, *ad)
	}
	sort.Slice(ads, func(i, j int) bool { return ads[i].Router.Less(ads[j].Router) })
	return ads, nil
}

// FixForeign is how to stop routers from advertising a DNS server that
// isn't Pi-hole.
const FixForeign = "In the router's IPv6 / LAN settings, stop announcing a DNS server in Router Advertisements (often called RDNSS or \"DNS via RA\"), or announce Pi-hole's IPv6 address instead. If the router allows neither, turn off its IPv6 Router Advertisements and let another device send them, or disable IPv6 on the LAN. If a listed address is a router that forwards to Pi-hole, its DNS rebind protection may hide that: allow pi.hole as an exception there and run the tool again. If a listed address is Pi-hole's IPv6 address (or a second Pi-hole), pass it with -pihole as well."

// Evaluate turns the collected advertisements into a result. pihole holds
// every address Pi-hole answers on; forwards holds the DNS servers found to
// forward queries to Pi-hole.
func Evaluate(ads []Advert, pihole []netip.Addr, forwards map[netip.Addr]bool, wait time.Duration) report.Result {
	res := report.Result{ID: checkID, Name: checkName}
	if len(ads) == 0 {
		res.Status = report.OK
		res.Summary = fmt.Sprintf("No IPv6 Router Advertisements received in %s, so no device can learn a DNS server this way.", wait)
		return res
	}

	isPihole := map[netip.Addr]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("")] = true
	}

	var foreign []string
	dhcpv6, forwarded := false, false
	for _, ad := range ads {
		dhcpv6 = dhcpv6 || ad.Managed || ad.Other
		var bad, good, fwd []netip.Addr
		for _, s := range ad.DNS {
			switch {
			case isPihole[s]:
				good = append(good, s)
			case forwards[s]:
				fwd = append(fwd, s)
			default:
				bad = append(bad, s)
			}
		}
		switch {
		case len(bad) > 0:
			foreign = append(foreign, fmt.Sprintf("router %s advertises %s, %s", ad.Router, joinAddrs(bad), report.NotPihole(len(bad))))
			foreign = append(foreign, report.ExplainUnusable(bad)...)
		case len(fwd) > 0:
		case len(good) > 0:
			res.Details = append(res.Details, fmt.Sprintf("router %s advertises only Pi-hole (%s)", ad.Router, joinAddrs(good)))
		default:
			res.Details = append(res.Details, fmt.Sprintf("router %s advertises no DNS server", ad.Router))
		}
		if len(fwd) > 0 {
			forwarded = true
			res.Details = append(res.Details, fmt.Sprintf("router %s advertises %s, which forwards to Pi-hole: Pi-hole sees those queries as coming from it", ad.Router, joinAddrs(fwd)))
		}
	}
	if dhcpv6 {
		res.Details = append(res.Details, "a router sets the DHCPv6 flags (M/O): DNS servers handed out over DHCPv6 are covered by check 2")
	}

	if len(foreign) > 0 {
		res.Status = report.Open
		res.Summary = "Devices that use IPv6 (every Android phone, most others) get a DNS server that is not Pi-hole."
		res.Details = append(foreign, res.Details...)
		res.Fix = FixForeign
		return res
	}
	if forwarded {
		res.Status = report.Warn
		res.Summary = "Devices that use IPv6 get a DNS server that forwards to Pi-hole: ads are blocked, but Pi-hole sees every query as coming from that server."
		res.Fix = "Nothing bypasses Pi-hole here. To see and filter each device separately (statistics, groups, per-client lists), announce Pi-hole's own IPv6 address instead, ideally its ULA (fd00::/8), if the router allows it."
		return res
	}
	res.Status = report.OK
	res.Summary = "No router advertises a DNS server other than Pi-hole over IPv6."
	return res
}

func appendUnique(list []netip.Addr, a netip.Addr) []netip.Addr {
	for _, x := range list {
		if x == a {
			return list
		}
	}
	return append(list, a)
}

func joinAddrs(addrs []netip.Addr) string {
	s := ""
	for i, a := range addrs {
		if i > 0 {
			s += ", "
		}
		s += a.String()
	}
	return s
}

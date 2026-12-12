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

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

// Offer is what one DHCP server answered.
type Offer struct {
	Server string // server identifier, or the source address
	DNS    []netip.Addr
}

// ErrPortInUse means another DHCP client on this machine holds the port.
var ErrPortInUse = errors.New("port in use")

// Discover4 broadcasts a DHCPDISCOVER on ifi and collects every OFFER that
// arrives within wait, so a second (rogue) DHCP server shows up too.
func Discover4(ctx context.Context, ifi *net.Interface, wait time.Duration) ([]Offer, error) {
	conn, err := nclient4.NewRawUDPConn(ifi.Name, dhcpv4.ClientPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	discover, err := dhcpv4.NewDiscovery(ifi.HardwareAddr,
		dhcpv4.WithBroadcast(true),
		dhcpv4.WithRequestedOptions(dhcpv4.OptionDomainNameServer),
	)
	if err != nil {
		return nil, err
	}
	dst := &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ServerPort}
	if _, err := conn.WriteTo(discover.ToBytes(), dst); err != nil {
		return nil, fmt.Errorf("sending DHCPDISCOVER: %w", err)
	}
	if err := conn.SetReadDeadline(deadline(ctx, wait)); err != nil {
		return nil, err
	}

	seen := map[string]*Offer{}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			return nil, err
		}
		pkt, err := dhcpv4.FromBytes(buf[:n])
		if err != nil || pkt.TransactionID != discover.TransactionID || pkt.MessageType() != dhcpv4.MessageTypeOffer {
			continue
		}
		server := ""
		if id := pkt.ServerIdentifier(); id != nil {
			server = id.String()
		} else if u, ok := from.(*net.UDPAddr); ok {
			server = u.IP.String()
		}
		o := seen[server]
		if o == nil {
			o = &Offer{Server: server}
			seen[server] = o
		}
		for _, ip := range pkt.DNS() {
			if a, ok := netip.AddrFromSlice(ip); ok {
				o.DNS = appendUnique(o.DNS, a.Unmap())
			}
		}
	}
	return sorted(seen), nil
}

var allDHCPv6 = &net.UDPAddr{IP: net.ParseIP("ff02::1:2"), Port: dhcpv6.DefaultServerPort}

// Inform6 multicasts a DHCPv6 Information-Request on ifi and collects every
// Reply that arrives within wait.
func Inform6(ctx context.Context, ifi *net.Interface, wait time.Duration) ([]Offer, error) {
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6.DefaultClientPort})
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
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
	for retry := time.Now().Add(3 * time.Second); errors.Is(err, syscall.EADDRNOTAVAIL) && time.Now().Before(retry); {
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

// Evaluate4 turns the DHCPv4 offers into the result of check 3.
func Evaluate4(offers []Offer, pihole []netip.Addr, wait time.Duration) report.Result {
	res := report.Result{ID: 3, Name: "DNS handed out over DHCPv4"}
	if len(offers) == 0 {
		res.Status = report.Skipped
		res.Summary = fmt.Sprintf("No DHCPv4 server answered in %s (static addressing, or the DHCP server runs on this machine).", wait)
		return res
	}
	foreign, empty := judge(offers, pihole, &res)
	switch {
	case foreign:
		res.Status = report.Open
		res.Summary = "Devices get a DNS server from DHCP that is not Pi-hole, and may use it instead of Pi-hole at any time."
		res.Fix = "In the router's LAN / DHCP settings, set Pi-hole's address as the only DNS server; a secondary one such as 8.8.8.8 is used whenever a device feels like it. If the router can't, turn its DHCP server off and enable Pi-hole's. If a listed address is a second Pi-hole, pass it with -pihole."
	case empty:
		res.Status = report.Warn
		res.Summary = "A DHCP server hands out no DNS server at all."
		res.Fix = "Set Pi-hole's address as the DNS server in that DHCP server's settings."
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
func Evaluate6(offers []Offer, pihole []netip.Addr, raKnown, managedOrOther bool, wait time.Duration) report.Result {
	res := report.Result{ID: 2, Name: "DNS handed out over DHCPv6"}
	if len(offers) == 0 {
		res.Status = report.OK
		res.Summary = fmt.Sprintf("No DHCPv6 server answered in %s.", wait)
		return res
	}
	foreign, _ := judge(offers, pihole, &res)
	if !foreign {
		res.Status = report.OK
		res.Summary = "Every DHCPv6 server hands out only Pi-hole."
		return res
	}
	fix := "In the router's IPv6 / DHCPv6 settings, hand out Pi-hole's IPv6 address as DNS server, or turn DHCPv6 off. If a listed address is a second Pi-hole, pass it with -pihole."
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

// judge appends one detail per server and reports whether any server hands
// out a non-Pi-hole DNS server or none at all.
func judge(offers []Offer, pihole []netip.Addr, res *report.Result) (foreign, empty bool) {
	isPihole := map[netip.Addr]bool{}
	for _, a := range pihole {
		isPihole[a.WithZone("")] = true
	}
	for _, o := range offers {
		var bad []string
		for _, d := range o.DNS {
			if !isPihole[d.WithZone("")] {
				bad = append(bad, d.String())
			}
		}
		switch {
		case len(o.DNS) == 0:
			empty = true
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out no DNS server", o.Server))
		case len(bad) > 0:
			foreign = true
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out %s, which is not Pi-hole", o.Server, strings.Join(bad, ", ")))
		default:
			res.Details = append(res.Details, fmt.Sprintf("server %s hands out only Pi-hole (%s)", o.Server, join(o.DNS)))
		}
	}
	return foreign, empty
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

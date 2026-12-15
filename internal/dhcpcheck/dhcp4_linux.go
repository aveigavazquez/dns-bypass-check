//go:build linux

package dhcpcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
)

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
		// Keep the list of one OFFER as handed out, repeats included:
		// Pi-hole twice is not Pi-hole once. A repeated OFFER from the
		// same server replaces it instead of piling up, so a sole
		// Pi-hole never turns into a doubled one by answering twice.
		if dns := offerDNS(pkt.DNS()); len(dns) > 0 || o.DNS == nil {
			o.DNS = dns
		}
	}
	return sorted(seen), nil
}

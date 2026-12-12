// Command dns-bypass-check reports the ways devices on the local network can
// resolve names without going through Pi-hole.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/egress"
	"github.com/aveigavazquez/dns-bypass-check/internal/ra"
	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

var version = "0.1.0-dev"

const (
	exitOK    = 0
	exitOpen  = 1
	exitError = 2
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		ifaceName = flag.String("iface", "", "network interface to check (default: the one with the default route)")
		piholeArg = flag.String("pihole", "", "comma-separated addresses Pi-hole answers on (default: this machine's addresses)")
		wait      = flag.Duration("wait", 4*time.Second, "how long to listen for IPv6 Router Advertisements")
		timeout   = flag.Duration("timeout", 3*time.Second, "how long to wait for each public DNS resolver")
		asJSON    = flag.Bool("json", false, "print the results as JSON")
		showVer   = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("dns-bypass-check", version)
		return exitOK
	}

	ifi, err := pickInterface(*ifaceName)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	pihole, err := piholeAddrs(*piholeArg, ifi)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}

	ctx := context.Background()
	onHost := egress.IsLocal(pihole)
	checks := []func() report.Result{
		func() report.Result { return checkRA(ctx, ifi, pihole, *wait) },
		func() report.Result {
			return egress.EvaluatePlain(egress.ProbePlain(ctx, egress.Resolvers, *timeout), onHost)
		},
		func() report.Result {
			return egress.EvaluateTLS(egress.ProbeTLS(ctx, egress.Resolvers, *timeout), onHost)
		},
	}
	results := make([]report.Result, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = c()
		}()
	}
	wg.Wait()

	if *asJSON {
		err = report.WriteJSON(os.Stdout, results)
	} else {
		fmt.Printf("dns-bypass-check %s - interface %s - Pi-hole: %s\n\n", version, ifi.Name, joinAddrs(pihole))
		err = report.WriteText(os.Stdout, results)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	if report.AnyOpen(results) {
		return exitOpen
	}
	return exitOK
}

func checkRA(ctx context.Context, ifi *net.Interface, pihole []netip.Addr, wait time.Duration) report.Result {
	ads, err := ra.Collect(ctx, ifi, wait)
	if err != nil {
		res := report.Result{ID: 1, Name: "DNS advertised over IPv6 (Router Advertisements)", Status: report.Skipped}
		if errors.Is(err, os.ErrPermission) {
			res.Summary = "Needs raw socket access: run as root or give the binary CAP_NET_RAW."
		} else {
			res.Summary = "Could not listen for Router Advertisements: " + err.Error()
		}
		return res
	}
	return ra.Evaluate(ads, pihole, wait)
}

// pickInterface returns the named interface, or the one that carries the
// default IPv4 route. Dialing UDP sends no packet; it only selects a route.
func pickInterface(name string) (*net.Interface, error) {
	if name != "" {
		return net.InterfaceByName(name)
	}
	c, err := net.Dial("udp4", "192.0.2.1:53")
	if err != nil {
		return nil, fmt.Errorf("no default route found, pass -iface: %w", err)
	}
	local := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				return &ifaces[i], nil
			}
		}
	}
	return nil, fmt.Errorf("could not find the interface for %s, pass -iface", local)
}

// piholeAddrs parses -pihole, or falls back to the addresses of the checked
// interface, which is right when the tool runs on the Pi-hole host. Addresses
// of other interfaces (Docker bridges, VPNs) are left out: devices on the LAN
// can't reach Pi-hole through them.
func piholeAddrs(arg string, ifi *net.Interface) ([]netip.Addr, error) {
	var out []netip.Addr
	if arg != "" {
		for _, s := range strings.Split(arg, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("invalid -pihole address %q", s)
			}
			out = append(out, a.WithZone(""))
		}
		return out, nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("interface %s has no addresses, pass -pihole", ifi.Name)
	}
	return out, nil
}

func joinAddrs(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

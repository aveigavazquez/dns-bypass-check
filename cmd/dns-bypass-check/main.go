// Command dns-bypass-check reports the ways devices on the local network can
// resolve names without going through Pi-hole.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aveigavazquez/dns-bypass-check/internal/apicheck"
	"github.com/aveigavazquez/dns-bypass-check/internal/canary"
	"github.com/aveigavazquez/dns-bypass-check/internal/dhcpcheck"
	"github.com/aveigavazquez/dns-bypass-check/internal/dnsreach"
	"github.com/aveigavazquez/dns-bypass-check/internal/egress"
	"github.com/aveigavazquez/dns-bypass-check/internal/ra"
	"github.com/aveigavazquez/dns-bypass-check/internal/report"
	"github.com/aveigavazquez/dns-bypass-check/internal/sysdns"
)

// version is set by release builds (-ldflags "-X main.version=0.1.0").
var version = ""

// toolVersion also covers go install, which records the module version.
func toolVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return "dev"
}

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
		ifaceName   = flag.String("iface", "", "network interface to check (default: the one with the default route)")
		piholeArg   = flag.String("pihole", "", "comma-separated addresses Pi-hole answers on (default: the interface's addresses)")
		wait        = flag.Duration("wait", 4*time.Second, "how long to listen for Router Advertisements and DHCP answers")
		timeout     = flag.Duration("timeout", 3*time.Second, "how long to wait for each DNS server and the API")
		apiURL      = flag.String("api", "", "Pi-hole API URL, e.g. https://pi.hole/api (enables check 7)")
		apiPassFile = flag.String("api-password-file", "", "file holding a Pi-hole app password (or set "+passwordEnv+")")
		apiInsecure = flag.Bool("api-insecure", false, "don't verify the API's TLS certificate")
		asJSON      = flag.Bool("json", false, "print the results as JSON")
		showVer     = flag.Bool("version", false, "print the version and exit")
		watch       = flag.Bool("watch", false, "instead of the checks, show each device that opens "+apicheck.PageURL+" (needs -api)")
		silent      = flag.Duration("silent", 0, "also list devices that sent Pi-hole no query for this long, e.g. 6h (check 8, needs -api)")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("dns-bypass-check", toolVersion())
		return exitOK
	}

	if *watch {
		password, err := apiPassword(*apiPassFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitError
		}
		return runWatch(apicheck.Config{URL: *apiURL, Password: password, Insecure: *apiInsecure, Timeout: *timeout}, *asJSON)
	}

	if *silent < 0 || *silent > 0 && *apiURL == "" {
		fmt.Fprintln(os.Stderr, "error: -silent takes a time such as 6h and reads Pi-hole's network table, so it needs -api (for example https://pi.hole/api) and an app password")
		return exitError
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
	password, err := apiPassword(*apiPassFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}

	ctx := context.Background()
	// Check 0 runs first: the other checks judge the network against these
	// addresses, which means nothing if Pi-hole doesn't answer on any of them.
	replies := dnsreach.Ask(ctx, pihole, ifi.Name, *timeout)
	reach := dnsreach.Evaluate(replies)
	if *piholeArg == "" {
		// Without -pihole the tool assumes it runs on the Pi-hole host: on
		// any other machine every result would be wrong.
		if err := checkDefaultPihole(pihole, replies); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitError
		}
	} else if !dnsreach.AnyAnswered(replies) {
		fmt.Fprintln(os.Stderr, "error:", unreachablePihole(reach))
		return exitError
	}
	onHost := egress.IsLocal(pihole)
	// Check 0 already reports the addresses that don't answer.
	var answering []netip.Addr
	for _, r := range replies {
		if r.Answered() {
			answering = append(answering, r.Addr)
		}
	}

	// Everything runs at once; the slowest part is listening for answers.
	var (
		wg                  sync.WaitGroup
		ads                 []ra.Advert
		raErr, v6Err, v4Err error
		offers6, offers4    []dhcpcheck.Offer
		plain, dot          []egress.Probe
		canaries            []canary.Answer
		api, silentDevices  report.Result
		sys                 sysdns.Config
		sysErr              error
	)
	parallel := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	parallel(func() {
		// Windows can't filter ICMPv6 on a raw socket, which listening needs.
		if runtime.GOOS == "windows" {
			raErr = errNotOnWindows
			return
		}
		ads, raErr = ra.Collect(ctx, ifi, *wait)
	})
	parallel(func() { offers6, v6Err = dhcpcheck.Inform6(ctx, ifi, *wait) })
	parallel(func() { offers4, v4Err = dhcpcheck.Discover4(ctx, ifi, *wait) })
	parallel(func() { sys, sysErr = sysdns.Read(ctx, ifi.Name) })
	parallel(func() { plain = egress.ProbePlain(ctx, egress.Resolvers, pihole, *timeout) })
	parallel(func() { dot = egress.ProbeTLS(ctx, egress.Resolvers, *timeout) })
	parallel(func() { canaries = canary.Query(ctx, answering, pihole, ifi.Name, canary.Names, *timeout) })
	apiCfg := apicheck.Config{URL: *apiURL, Password: password, Insecure: *apiInsecure, Timeout: *timeout, SeveralPiholes: severalPiholes(pihole)}
	parallel(func() { api = apicheck.Run(ctx, apiCfg, apicheck.SystemLookup) })
	if *silent > 0 {
		parallel(func() { silentDevices = apicheck.Silent(ctx, apiCfg, *silent, pihole) })
	}
	wg.Wait()

	// A DNS server that looks foreign may be Pi-hole on an address that
	// wasn't given, or a router that passes every query on to Pi-hole.
	// The system's own servers only matter when a probe couldn't run.
	var sysServers []netip.Addr
	if raErr != nil || v6Err != nil || v4Err != nil {
		sysServers = sys.Servers
	}
	found := dnsreach.Inspect(ctx, foreignServers(pihole, ads, offers6, offers4, []dhcpcheck.Offer{{DNS: sysServers}}), ifi.Name, pihole, *timeout)
	pihole = append(pihole, found.Pihole...)
	forwards := found.Forwarders

	results := make([]report.Result, 0, 8)
	results = append(results, reach)
	// When a probe can't run, the check reads the DNS servers this computer
	// already got. The OS doesn't say whether an IPv6 server came from a
	// Router Advertisement or DHCPv6: check 1 takes them, or check 2 when
	// check 1 could listen (minus what the advertisements already showed).
	if raErr != nil {
		res := skipped(1, "DNS advertised over IPv6 (Router Advertisements)", raErr)
		fix := ra.FixForeign + " The router may hand it out over DHCPv6 instead: then turn DHCPv6 off there, or hand out Pi-hole's IPv6 address."
		cfg := sys
		if v6Err == nil {
			cfg = sys.Without(handedOut(offers6), "check 2")
		}
		results = append(results, sysdns.Evaluate(res, true, cfg, sysErr, pihole, forwards, fix))
	} else {
		results = append(results, ra.Evaluate(ads, pihole, forwards, *wait))
	}
	if v6Err != nil {
		res := skipped(2, "DNS handed out over DHCPv6", v6Err)
		if raErr != nil {
			res.Summary += " IPv6 DNS servers in this computer's own settings are judged under check 1."
		} else {
			res = sysdns.Evaluate(res, true, sys.Without(advertised(ads), "check 1"), sysErr, pihole, forwards, dhcpcheck.Fix6Foreign)
		}
		results = append(results, res)
	} else {
		results = append(results, dhcpcheck.Evaluate6(offers6, pihole, forwards, raErr == nil, managedOrOther(ads), *wait))
	}
	if v4Err != nil {
		res := skipped(3, "DNS handed out over DHCPv4", v4Err)
		results = append(results, sysdns.Evaluate(res, false, sys, sysErr, pihole, forwards, dhcpcheck.Fix4Foreign))
	} else {
		results = append(results, dhcpcheck.Evaluate4(offers4, pihole, forwards, *wait))
	}
	results = append(results,
		egress.EvaluatePlain(plain, onHost),
		egress.EvaluateTLS(dot, onHost),
		canary.Evaluate(canaries),
		api,
	)
	if *silent > 0 {
		results = append(results, silentDevices)
	}
	for i := range results {
		if results[i].Source == "" && results[i].Status != report.Skipped {
			results[i].Source = report.SourceProbe
		}
	}

	var notes []string
	if hint := privilegeHint(runtime.GOOS, executablePath(), permissionSkips(raErr, v6Err, v4Err)); hint != "" {
		notes = append(notes, hint)
	}
	if *asJSON {
		err = report.WriteJSON(os.Stdout, report.Document{
			Version:   toolVersion(),
			Interface: ifi.Name,
			Pihole:    addrStrings(pihole),
			Results:   results,
			Notes:     notes,
		})
	} else {
		fmt.Printf("dns-bypass-check %s - interface %s - Pi-hole: %s\n\n", toolVersion(), ifi.Name, joinAddrs(pihole))
		err = report.WriteText(os.Stdout, results, notes...)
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

// runWatch prints a line for every device whose browser opens the test page
// and whose lookup reaches Pi-hole, until Ctrl+C.
func runWatch(cfg apicheck.Config, asJSON bool) int {
	if cfg.URL == "" {
		fmt.Fprintln(os.Stderr, "error: -watch reads Pi-hole's query log, so it needs -api (for example https://pi.hole/api) and an app password")
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	info := os.Stdout
	if asJSON {
		info = os.Stderr
	}
	if w := apicheck.PlainHTTPWarning(cfg.URL); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	fmt.Fprintf(info, "On each device you want to check (phone, tablet, TV, laptop), open this page in its browser:\n\n  %s\n\n", apicheck.PageURL)
	fmt.Fprintln(info, "The page shows a test id. If it shows up below, that browser's lookups reach Pi-hole.")
	fmt.Fprintln(info, "If it doesn't within a few seconds, that browser skips Pi-hole. Ctrl+C to stop.")
	fmt.Fprintln(info)

	enc := json.NewEncoder(os.Stdout)
	err := apicheck.Watch(ctx, cfg, 2*time.Second, func(s apicheck.Sighting) {
		if asJSON {
			_ = enc.Encode(s)
			return
		}
		fmt.Println(watchLine(s))
	}, func(err error) {
		fmt.Fprintln(os.Stderr, "warning:", err, "(trying again)")
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitError
	}
	return exitOK
}

// watchLine is how -watch reports one device.
func watchLine(s apicheck.Sighting) string {
	from := s.Client
	if s.Name != "" {
		from += " (" + s.Name + ")"
	}
	return fmt.Sprintf("%s  %s  reached Pi-hole from %s", s.Time.Local().Format("15:04:05"), s.ID, from)
}

const passwordEnv = "DNS_BYPASS_CHECK_PASSWORD"

var errNotOnWindows = errors.New("not available on Windows")

// apiPassword reads the app password from the environment or a file, never
// from a flag: command lines are visible to every user on the machine.
func apiPassword(file string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("reading -api-password-file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return os.Getenv(passwordEnv), nil
}

func skipped(id int, name string, err error) report.Result {
	return skippedOn(runtime.GOOS, id, name, err)
}

func skippedOn(goos string, id int, name string, err error) report.Result {
	res := report.Result{ID: id, Name: name, Status: report.Skipped}
	switch {
	case errors.Is(err, os.ErrPermission) && goos == "windows":
		// No privilege hint is printed on Windows (see privilegeHint),
		// so don't point at a note that isn't there.
		res.Summary = "Needs raw network access."
	case errors.Is(err, os.ErrPermission):
		res.Summary = "Needs raw network access, see the note below."
	case errors.Is(err, ra.ErrNoIPv6):
		res.Summary = "IPv6 is off on this interface (no usable link-local address), so this computer can't hear Router Advertisements. Run the tool on a machine with IPv6 on to check what routers announce."
	case errors.Is(err, errNotOnWindows):
		res.Summary = "Not available on Windows; run the tool on Linux (the Pi-hole host works) for this check."
	case errors.Is(err, dhcpcheck.ErrUnsupported):
		res.Summary = "Only runs on Linux; run the tool on a Linux machine (the Pi-hole host works) for this check."
	case errors.Is(err, dhcpcheck.ErrPortInUse):
		res.Summary = "A DHCPv6 client on this machine holds port 546; run the tool on a machine without one."
	default:
		res.Summary = "Could not run: " + err.Error()
	}
	return res
}

// permissionSkips counts the checks that were skipped for missing
// privileges, which is what the once-only privilege hint refers to.
func permissionSkips(errs ...error) int {
	n := 0
	for _, err := range errs {
		if errors.Is(err, os.ErrPermission) {
			n++
		}
	}
	return n
}

// executablePath is the path the setcap hint names: the running binary,
// so the printed command works when copied as-is.
func executablePath() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return os.Args[0]
}

// privilegeHint explains, once, how to run the checks that couldn't probe
// the network for missing privileges. On Linux granting the two file capabilities
// to the binary is enough and every later run stays unprivileged; other
// Unix systems have no file capabilities, so sudo is the way. On Windows
// the skipped checks don't run either way, so nothing is suggested.
func privilegeHint(goos, exe string, skipped int) string {
	if skipped == 0 || goos == "windows" {
		return ""
	}
	head := fmt.Sprintf("%d checks couldn't probe the network because they need raw network access; they only read this computer's own DNS settings.", skipped)
	pronoun := "them"
	if skipped == 1 {
		head = "1 check couldn't probe the network because it needs raw network access; it only read this computer's own DNS settings."
		pronoun = "it"
	}
	if goos != "linux" {
		return head + "\nRun the tool with sudo to run " + pronoun + " in full."
	}
	return head + "\n" +
		"To run " + pronoun + " in full without root, grant only those permissions once:\n" +
		"  sudo setcap cap_net_raw,cap_net_bind_service+ep " + shellQuote(exe) + "\n" +
		"or run the tool with sudo. If setcap has no effect, the filesystem " +
		"holding the binary may be mounted nosuid, which ignores file capabilities."
}

// shellQuote quotes a path for copy-pasting into a shell command, but
// only when it needs it: an ordinary path stays readable.
func shellQuote(path string) string {
	if path != "" && !strings.ContainsAny(path, " \t\n'\"\\$`!#&;|<>*?()[]{}~") {
		return path
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

// foreignServers lists, once each, the DNS servers that Router Advertisements
// and DHCP hand out and that are not Pi-hole.
func foreignServers(pihole []netip.Addr, ads []ra.Advert, offers ...[]dhcpcheck.Offer) []netip.Addr {
	seen := map[netip.Addr]bool{}
	for _, a := range pihole {
		seen[a.WithZone("")] = true
	}
	var out []netip.Addr
	add := func(addrs []netip.Addr) {
		for _, a := range addrs {
			a = a.WithZone("")
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	for _, ad := range ads {
		add(ad.DNS)
	}
	for _, list := range offers {
		for _, o := range list {
			add(o.DNS)
		}
	}
	return out
}

// advertised lists the DNS servers the Router Advertisements carried.
func advertised(ads []ra.Advert) []netip.Addr {
	var out []netip.Addr
	for _, a := range ads {
		out = append(out, a.DNS...)
	}
	return out
}

// handedOut lists the DNS servers the DHCP servers handed out.
func handedOut(offers []dhcpcheck.Offer) []netip.Addr {
	var out []netip.Addr
	for _, o := range offers {
		out = append(out, o.DNS...)
	}
	return out
}

func managedOrOther(ads []ra.Advert) bool {
	for _, a := range ads {
		if a.Managed || a.Other {
			return true
		}
	}
	return false
}

// pickInterface returns the named interface, or the one that carries the
// default IPv4 route. Dialing UDP sends no packet; it only selects a route.
func pickInterface(name string) (*net.Interface, error) {
	if name != "" {
		return net.InterfaceByName(name)
	}
	c, err := net.Dial("udp4", "192.0.2.1:53")
	if err != nil {
		// An IPv6-only host.
		c, err = net.Dial("udp6", "[2001:db8::1]:53")
	}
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

// severalPiholes tells whether the addresses belong to more than one Pi-hole.
// Only IPv4 ones count: a single Pi-hole often has several IPv6 addresses.
func severalPiholes(addrs []netip.Addr) bool {
	n := 0
	for _, a := range addrs {
		if a.Is4() {
			n++
		}
	}
	return n > 1
}

// checkDefaultPihole returns an error when none of this machine's addresses,
// used as Pi-hole's because -pihole was not given, answers DNS: Pi-hole
// doesn't run here, and the checks would report the real Pi-hole as foreign.
func checkDefaultPihole(addrs []netip.Addr, replies []dnsreach.Reply) error {
	if dnsreach.AnyAnswered(replies) {
		return nil
	}
	return fmt.Errorf("nothing answers DNS on this machine (%s), so Pi-hole doesn't run here.\n"+
		"Run the tool on the Pi-hole host, or tell it where Pi-hole is: -pihole <address>[,<address>...]", joinAddrs(addrs))
}

// unreachablePihole explains why the run stops when none of the addresses
// given with -pihole answers DNS.
func unreachablePihole(reach report.Result) error {
	var b strings.Builder
	b.WriteString("Pi-hole doesn't answer DNS on any address given with -pihole, so the other checks can't run.")
	for _, d := range reach.Details {
		b.WriteString("\n  - " + d)
	}
	if reach.Fix != "" {
		b.WriteString("\nFix: " + reach.Fix)
	}
	return errors.New(b.String())
}

func addrStrings(addrs []netip.Addr) []string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return s
}

func joinAddrs(addrs []netip.Addr) string {
	return strings.Join(addrStrings(addrs), ", ")
}

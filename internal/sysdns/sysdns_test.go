package sysdns

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

func TestParsers(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  []netip.Addr
		want []netip.Addr
	}{
		{
			"resolvectl",
			ParseResolvectl("Link 2 (eth0): 192.168.1.1 fe80::1%eth0 1.1.1.1#cloudflare-dns.com\nLink 3 (wlan0): 10.0.0.1\n", "eth0"),
			addrs("192.168.1.1", "fe80::1%eth0", "1.1.1.1"),
		},
		{
			"resolvectl with a port",
			ParseResolvectl("Link 2 (eth0): 192.168.1.1:5353 [fd00::1]:53\n", "eth0"),
			addrs("192.168.1.1", "fd00::1"),
		},
		{
			"resolvectl other interface only",
			ParseResolvectl("Global:\nLink 3 (wlan0): 10.0.0.1\n", "eth0"),
			nil,
		},
		{
			"nmcli device",
			ParseNmcliDevice("IP4.DNS[1]:192.168.1.2\nIP4.DNS[2]:8.8.8.8\nIP6.DNS[1]:fe80::1\n"),
			addrs("192.168.1.2", "8.8.8.8", "fe80::1"),
		},
		{
			"nmcli escaped colons",
			ParseNmcliDevice(`IP6.DNS[1]:fd00\:\:2` + "\n"),
			addrs("fd00::2"),
		},
		{
			"nmcli -g list",
			ParseList(`8.8.8.8,fd00\:\:53`),
			addrs("8.8.8.8", "fd00::53"),
		},
		{
			"windows registry list",
			ParseList("1.1.1.1 9.9.9.9"),
			addrs("1.1.1.1", "9.9.9.9"),
		},
		{
			"resolv.conf without the local stub",
			ParseResolvConf("# generated\nnameserver 127.0.0.53\nnameserver 192.168.1.2\nnameserver fe80::1%eth0\nsearch lan\n"),
			addrs("192.168.1.2", "fe80::1%eth0"),
		},
		{
			"windows placeholders dropped",
			ParseList("fec0:0:0:ffff::1,fec0:0:0:ffff::2,fd00::2"),
			addrs("fd00::2"),
		},
		{
			"scutil scoped to the interface",
			ParseScutil(scutilOut, "en0"),
			addrs("192.168.1.2", "fd00::2"),
		},
		{
			"scutil without a scoped resolver falls back to the first one",
			ParseScutil(scutilOut, "en7"),
			addrs("192.168.1.2"),
		},
	} {
		if !reflect.DeepEqual(tt.got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, tt.got, tt.want)
		}
	}
}

const scutilOut = `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.2
  if_index : 6 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.2
  nameserver[1] : fd00::2
  if_index : 6 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  nameserver[0] : 10.8.0.1
  if_index : 12 (utun3)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)
`

func TestEvaluate(t *testing.T) {
	base := report.Result{ID: 3, Name: "DNS handed out over DHCPv4", Status: report.Skipped, Summary: "Needs raw network access, see the note below."}
	pihole := addrs("192.168.1.2", "fd00::2")
	forwards := map[netip.Addr]bool{netip.MustParseAddr("192.168.1.1"): true}
	perIface := func(s ...string) Config { return Config{Servers: addrs(s...), Source: "NetworkManager"} }

	for _, tt := range []struct {
		name    string
		v6      bool
		cfg     Config
		err     error
		status  report.Status
		source  string
		summary string // substring
		detail  string // substring of some detail line
	}{
		{"foreign IPv4 server", false, perIface("192.168.1.2", "8.8.8.8"), nil, report.Open, report.SourceSystem, "most likely from DHCP", "this computer uses 8.8.8.8, which is not Pi-hole"},
		{"two foreign servers", false, perIface("8.8.8.8", "1.1.1.1"), nil, report.Open, report.SourceSystem, "", "8.8.8.8, 1.1.1.1, which are not Pi-hole"},
		{"foreign IPv6 server", true, perIface("192.168.1.2", "fe80::1"), nil, report.Open, report.SourceSystem, "Router Advertisement or DHCPv6", "fe80::1"},
		{"the other family doesn't count", true, perIface("8.8.8.8", "fd00::2"), nil, report.Skipped, "", "only Pi-hole (fd00::2)", ""},
		{"only Pi-hole", false, perIface("192.168.1.2"), nil, report.Skipped, "", "only covers what this computer accepted", ""},
		{"forwarder", false, perIface("192.168.1.1"), nil, report.Skipped, "", "forward to it", ""},
		{"no server of the family", true, perIface("192.168.1.2"), nil, report.Skipped, "", "no IPv6 DNS server", ""},
		{"read error", false, Config{}, ErrNotFound, report.Skipped, "", "couldn't be read either", ""},
		{"set by hand", false, Config{Servers: addrs("8.8.8.8"), Ignores4: true, Source: "NetworkManager"}, nil, report.Skipped, "", "set by hand", ""},
		{"manual extra server", false, Config{Servers: addrs("192.168.1.2", "8.8.8.8"), Manual: addrs("8.8.8.8"), Source: "NetworkManager"}, nil, report.Skipped, "", "only Pi-hole", ""},
		{"already shown by another check", true, Config{Servers: addrs("fd00::99"), Source: "Windows adapter settings"}.Without(addrs("fd00::99"), "check 2"), nil, report.Skipped, "", "(fd00::99) are covered by check 2", ""},
		{"global list", false, Config{Servers: addrs("8.8.8.8"), Source: "/etc/resolv.conf", Unsure: true}, nil, report.Warn, report.SourceSystem, "set by hand or by a VPN", "because the network probe couldn't run: Needs raw network access, see the note below"},
	} {
		got := Evaluate(base, tt.v6, tt.cfg, tt.err, pihole, forwards, "the fix")
		if got.Status != tt.status || got.Source != tt.source {
			t.Errorf("%s: status %s source %q, want %s %q (%+v)", tt.name, got.Status, got.Source, tt.status, tt.source, got)
			continue
		}
		if !strings.Contains(got.Summary, tt.summary) {
			t.Errorf("%s: summary %q does not contain %q", tt.name, got.Summary, tt.summary)
		}
		if tt.status == report.Skipped && !strings.HasPrefix(got.Summary, base.Summary) {
			t.Errorf("%s: skipped summary %q lost the reason %q", tt.name, got.Summary, base.Summary)
		}
		if tt.status != report.Skipped && !strings.Contains(got.Fix, "the fix") {
			t.Errorf("%s: fix %q", tt.name, got.Fix)
		}
		if tt.detail != "" && !strings.Contains(strings.Join(got.Details, "\n"), tt.detail) {
			t.Errorf("%s: details %q do not contain %q", tt.name, got.Details, tt.detail)
		}
	}
}

func TestWithout(t *testing.T) {
	cfg := Config{Servers: addrs("fe80::1%eth0", "fd00::99", "8.8.8.8")}
	got := cfg.Without(addrs("fe80::1"), "check 1").Servers
	if want := addrs("fd00::99", "8.8.8.8"); !reflect.DeepEqual(got, want) {
		t.Errorf("Without = %v, want %v", got, want)
	}
	if len(cfg.Servers) != 3 {
		t.Errorf("Without changed the original: %v", cfg.Servers)
	}
}

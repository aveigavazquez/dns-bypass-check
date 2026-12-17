package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/aveigavazquez/dns-bypass-check/internal/dhcpcheck"
	"github.com/aveigavazquez/dns-bypass-check/internal/dnsreach"
	"github.com/aveigavazquez/dns-bypass-check/internal/ra"
	"github.com/aveigavazquez/dns-bypass-check/internal/report"
)

func TestCheckDefaultPihole(t *testing.T) {
	v4 := netip.MustParseAddr("192.168.1.141")
	ll := netip.MustParseAddr("fe80::1")
	addrs := []netip.Addr{v4, ll}
	refused := errors.New("connection refused")

	tests := []struct {
		name    string
		replies []dnsreach.Reply
		wantErr bool
	}{
		{"Pi-hole answers on IPv4", []dnsreach.Reply{{Addr: v4}, {Addr: ll, Err: refused}}, false},
		{"answers only on the link-local address", []dnsreach.Reply{{Addr: v4, Err: refused}, {Addr: ll}}, false},
		{"nothing answers: not the Pi-hole host", []dnsreach.Reply{{Addr: v4, Err: refused}, {Addr: ll, Err: refused}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkDefaultPihole(addrs, tt.replies)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil {
				return
			}
			for _, want := range []string{"192.168.1.141", "fe80::1", "-pihole"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestUnreachablePihole(t *testing.T) {
	reach := dnsreach.Evaluate([]dnsreach.Reply{{Addr: netip.MustParseAddr("192.168.1.145"), Err: errors.New("boom")}})
	msg := unreachablePihole(reach).Error()
	for _, want := range []string{"-pihole", "192.168.1.145: no answer (boom)", "Fix: "} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q does not mention %q", msg, want)
		}
	}
}

func TestForeignServers(t *testing.T) {
	ph := netip.MustParseAddr("192.168.1.145")
	router := netip.MustParseAddr("192.168.1.1")
	fritz := netip.MustParseAddr("fd00::1")
	google := netip.MustParseAddr("8.8.8.8")
	ads := []ra.Advert{{DNS: []netip.Addr{fritz}}}
	v6 := []dhcpcheck.Offer{{DNS: []netip.Addr{fritz.WithZone("eth0")}}}
	v4 := []dhcpcheck.Offer{{DNS: []netip.Addr{ph, router}}, {DNS: []netip.Addr{router, google}}}

	got := foreignServers([]netip.Addr{ph}, ads, v6, v4)
	want := []netip.Addr{fritz, router, google}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestPrivilegeHint(t *testing.T) {
	linux := privilegeHint("linux", "/usr/local/bin/dns-bypass-check", 3)
	for _, want := range []string{
		"3 checks couldn't probe the network because they need raw network access;",
		"sudo setcap cap_net_raw,cap_net_bind_service+ep /usr/local/bin/dns-bypass-check",
		"or run the tool with sudo.",
		"nosuid",
	} {
		if !strings.Contains(linux, want) {
			t.Errorf("linux hint %q does not contain %q", linux, want)
		}
	}
	if strings.Count(linux, "setcap") != 2 { // the command and the nosuid sentence
		t.Errorf("linux hint mentions setcap %d times, want the command plus nosuid note: %q", strings.Count(linux, "setcap"), linux)
	}

	one := privilegeHint("linux", "/opt/my tools/dns-bypass-check", 1)
	if !strings.Contains(one, "1 check couldn't probe the network because it needs raw network access;") {
		t.Errorf("singular hint = %q", one)
	}
	if !strings.Contains(one, "setcap cap_net_raw,cap_net_bind_service+ep '/opt/my tools/dns-bypass-check'") {
		t.Errorf("path with a space is not quoted for copy-pasting: %q", one)
	}

	darwin := privilegeHint("darwin", "/usr/local/bin/dns-bypass-check", 2)
	if strings.Contains(darwin, "setcap") || !strings.Contains(darwin, "Run the tool with sudo to run them in full.") {
		t.Errorf("darwin hint = %q, want sudo wording and no setcap", darwin)
	}
	if got := privilegeHint("windows", `C:\dns-bypass-check.exe`, 3); got != "" {
		t.Errorf("windows hint = %q, want none", got)
	}
	if got := privilegeHint("linux", "/usr/local/bin/dns-bypass-check", 0); got != "" {
		t.Errorf("hint with nothing skipped = %q, want none", got)
	}
}

func TestSkippedPermissionSummary(t *testing.T) {
	perm := fmt.Errorf("listen: %w", os.ErrPermission)
	for _, tt := range []struct{ goos, want string }{
		{"linux", "Needs raw network access, see the note below."},
		{"darwin", "Needs raw network access, see the note below."},
		{"windows", "Needs raw network access."},
	} {
		got := skippedOn(tt.goos, 1, "check", perm)
		if got.Summary != tt.want {
			t.Errorf("skippedOn(%q) summary = %q, want %q", tt.goos, got.Summary, tt.want)
		}
	}
	noIPv6 := fmt.Errorf("%w on eth0: no suitable address", ra.ErrNoIPv6)
	if got := skippedOn("linux", 1, "check", noIPv6); got.Status != report.Skipped || !strings.HasPrefix(got.Summary, "IPv6 is off on this interface") {
		t.Errorf("skippedOn(ErrNoIPv6) = %s %q, want SKIPPED saying IPv6 is off", got.Status, got.Summary)
	}
	if n := permissionSkips(perm, noIPv6, errors.New("boom"), nil, perm); n != 2 {
		t.Errorf("permissionSkips = %d, want 2", n)
	}
}

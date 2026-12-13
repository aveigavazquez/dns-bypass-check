package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/aveigavazquez/dns-bypass-check/internal/dhcpcheck"
	"github.com/aveigavazquez/dns-bypass-check/internal/dnsreach"
	"github.com/aveigavazquez/dns-bypass-check/internal/ra"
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

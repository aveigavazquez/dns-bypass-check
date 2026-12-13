package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/aveigavazquez/dns-bypass-check/internal/dnsreach"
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

package sysdns

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Read returns the DNS servers Linux uses on iface. It asks systemd-resolved
// first, then NetworkManager, both per interface, and falls back to
// /etc/resolv.conf, which covers every interface. A missing tool just moves
// on to the next source.
func Read(ctx context.Context, iface string) (Config, error) {
	if out, err := run(ctx, "resolvectl", "dns", iface); err == nil {
		if addrs := ParseResolvectl(out, iface); len(addrs) > 0 {
			// On desktops NetworkManager feeds systemd-resolved, and only it
			// knows which servers were set by hand.
			// Without it (netplan, systemd-networkd) nothing tells them
			// apart from the network's.
			cfg := Config{Servers: addrs, Source: "systemd-resolved"}
			cfg.Unsure = !nmManual(ctx, iface, &cfg)
			return cfg, nil
		}
	}
	if out, err := run(ctx, "nmcli", "-t", "-f", "IP4.DNS,IP6.DNS", "device", "show", iface); err == nil {
		if addrs := ParseNmcliDevice(out); len(addrs) > 0 {
			cfg := Config{Servers: addrs, Source: "NetworkManager"}
			nmManual(ctx, iface, &cfg)
			return cfg, nil
		}
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		return Config{Servers: ParseResolvConf(string(b)), Source: "/etc/resolv.conf", Unsure: true}, nil
	}
	return Config{}, ErrNotFound
}

// nmManual adds what NetworkManager says was set by hand on the interface's
// connection: extra DNS servers, and whether it ignores the network's. It
// reports whether NetworkManager manages the interface at all.
func nmManual(ctx context.Context, iface string, cfg *Config) bool {
	conn, err := run(ctx, "nmcli", "-t", "-g", "GENERAL.CONNECTION", "device", "show", iface)
	if conn = strings.TrimSpace(conn); err != nil || conn == "" {
		return false
	}
	get := func(field string) string {
		out, _ := run(ctx, "nmcli", "-t", "-g", field, "connection", "show", conn)
		return strings.TrimSpace(out)
	}
	cfg.Ignores4 = get("ipv4.ignore-auto-dns") == "yes"
	cfg.Ignores6 = get("ipv6.ignore-auto-dns") == "yes"
	cfg.Manual = append(ParseList(get("ipv4.dns")), ParseList(get("ipv6.dns"))...)
	return true
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	return string(out), err
}

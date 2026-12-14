package sysdns

import (
	"context"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Read returns the DNS servers Windows uses on the adapter named iface (its
// friendly name, as Go's net package reports it), the same list as
// Get-DnsClientServerAddress. A NameServer value in the adapter's TCP/IP
// registry key means the servers were set by hand, and Windows then ignores
// the ones from DHCP for that family.
func Read(_ context.Context, iface string) (Config, error) {
	size := uint32(15 << 10)
	var buf []byte
	for {
		buf = make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_UNICAST|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return Config{}, ErrNotFound
		}
		for a := first; a != nil; a = a.Next {
			if windows.UTF16PtrToString(a.FriendlyName) != iface {
				continue
			}
			cfg := Config{Source: "Windows adapter settings"}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
					if ip = ip.Unmap(); usable(ip) {
						cfg.Servers = appendUnique(cfg.Servers, ip)
					}
				}
			}
			guid := windows.BytePtrToString(a.AdapterName)
			if m := ParseList(nameServer(`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\` + guid)); len(m) > 0 {
				cfg.Ignores4, cfg.Manual = true, append(cfg.Manual, m...)
			}
			if m := ParseList(nameServer(`SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\` + guid)); len(m) > 0 {
				cfg.Ignores6, cfg.Manual = true, append(cfg.Manual, m...)
			}
			return cfg, nil
		}
		return Config{}, ErrNotFound
	}
}

func nameServer(path string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("NameServer")
	if err != nil {
		return ""
	}
	return v
}

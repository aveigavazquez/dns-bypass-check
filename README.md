# dns-bypass-check

Finds the ways devices on your network can resolve names **without going
through Pi-hole**, and tells you how to close each one.

> Work in progress. Check 1 (DNS advertised over IPv6) works; the rest of the
> checks in [SPEC.md](SPEC.md) are coming.

## Usage

Run it on the Pi-hole host (or pass Pi-hole's addresses with `-pihole`):

```
sudo ./dns-bypass-check
sudo ./dns-bypass-check -pihole 192.168.1.2,fd00::2 -json
```

Root (or `CAP_NET_RAW`) is needed to listen for IPv6 Router Advertisements.
The tool only reads: it never changes your network, router or Pi-hole.

Exit codes: `0` nothing open, `1` at least one bypass found, `2` error.

## Build

```
go build ./cmd/dns-bypass-check
```

## Development

Built with Go and
[`mdlayher/ndp`](https://github.com/mdlayher/ndp) for IPv6 Router
Advertisements. Upcoming checks will use
[`miekg/dns`](https://github.com/miekg/dns) and
[`insomniacslk/dhcp`](https://github.com/insomniacslk/dhcp).

The checks that need a router are tested against `radvd` (and, for DHCP,
`dnsmasq`) in an isolated network namespace, so nothing touches the real
network.

## License

MIT

# dns-bypass-check — v0.1 specification

Working name. A command-line tool that runs on a machine on the local network
(usually the one running Pi-hole) and answers one question: **can the devices
on this network resolve names without going through Pi-hole?** For each way
around it, the tool explains how to close it.

## Principles

- **Read-only.** It never changes the network, the router or Pi-hole.
- **A single binary with no dependencies** for linux/amd64, arm64 and armv7
  (Raspberry Pi).
- **Harmless to the network.** A handful of packets; no port sweeps and no
  device scanning.
- **Every finding comes with its fix**, explained for someone who is not a
  network engineer.
- Human-readable output by default and `--json` for automation. Non-zero exit
  code when any way around Pi-hole is open.

## Input

- `--pihole <ip>[,<ip6>...]`: Pi-hole's addresses. Defaults to the addresses of
  the checked interface on this machine.
- `--api <url>` (optional): enables check 7. The app password comes from the
  `DNS_BYPASS_CHECK_PASSWORD` environment variable or `--api-password-file`,
  never from a flag, because command lines are visible to every local user.
- `--iface <name>`: interface to run the IPv6 and DHCP checks on. Defaults to
  the one carrying the default route.

## v0.1 checks

| # | Check | How | Fails when | Privileges |
|---|---|---|---|---|
| 0 | Pi-hole answers DNS | Asks `pi.hole` on each of Pi-hole's addresses | An address gives no answer or REFUSED: devices given it fall back to their other DNS server | No |
| 1 | DNS advertised over IPv6 (RA/RDNSS) | Sends a Router Solicitation and collects Router Advertisements for a few seconds; reads the RDNSS option and the M/O flags | Any RDNSS server is not a Pi-hole address | CAP_NET_RAW |
| 2 | DNS over DHCPv6 | If an RA carries M or O: Information-Request and option 23 | Any DNS server is not Pi-hole | CAP_NET_RAW |
| 3 | DNS over DHCPv4 | DHCPDISCOVER without requesting an address; reads option 6 from every OFFER (also spots a second DHCP server) | Any DNS server is not Pi-hole | CAP_NET_RAW |
| 4 | Outbound plain DNS (port 53) | Queries a test name at Cloudflare, Google and Quad9 (IPv4 and IPv6), and at the resolvers some devices hardcode instead (114DNS, AliDNS, OpenDNS, Level 3 4.2.2.1/4.2.2.2), over UDP and TCP | Any of them answers: a device with hardcoded DNS bypasses Pi-hole | No |
| 5 | Encrypted DNS over TLS (port 853) | TLS handshake on port 853 with every resolver of check 4 that offers DNS over TLS, validating its certificate | The handshake completes | No |
| 6 | DNS over HTTPS and canary domains | Asks Pi-hole for `use-application-dns.net` (Firefox's canary), `mask.icloud.com` and `mask-h2.icloud.com` (iCloud Private Relay) | Pi-hole resolves them normally: Firefox and Apple devices may switch to their own DNS | No |
| 7 | Pi-hole sees the queries (optional) | Sends a unique name through Pi-hole and checks with the v6 API that it shows up in the query log | It doesn't show up | No |

Each check ends as `OK`, `OPEN` (a way around Pi-hole), `WARN` or `SKIPPED`
(missing privileges or not applicable, for example a network without IPv6).

## Out of scope for v0.1

- Checking device by device (the tool looks at the network, not at each client).
- Blocking or redirecting anything; at most, explaining how to.
- AdGuard Home and other filters (possible v0.2: checks 1–6 don't depend on
  Pi-hole).
- Windows and macOS.
- Configuring routers automatically.

## Example output

```
dns-bypass-check 0.1.0 - interface eth0 - Pi-hole: 192.168.1.145, fd00::145

[OPEN]    1  DNS advertised over IPv6 (Router Advertisements)
            Devices that use IPv6 (every Android phone, most others) get a DNS server that is not Pi-hole.
            - router fe80::1 advertises 2001:db8::53, which is not Pi-hole
            Fix: In the router's IPv6 / LAN settings, stop announcing a DNS server ...

[OK]      3  DNS over DHCPv4
            Every DHCP server hands out 192.168.1.145.

[OPEN]    4  Outbound plain DNS (port 53)
            ...

Summary: 2 open, 0 warning, 4 OK, 1 skipped.
```

## Status

All checks are implemented.

Check 0 runs before the others and tells apart why an address doesn't
answer: connection refused (nothing listens on port 53: FTL is down or another
service holds the port), a timeout (a firewall), REFUSED (rate limit or
listening mode). An address this machine has no route to is not tested. If no
address answers, the tool stops: the other checks judge the network against
those addresses.

Checks 2 and 3 never take a lease: check 3 stops after DHCPDISCOVER/OFFER and
check 2 sends an Information-Request. A DHCPv6 server handing out a foreign
DNS server is OPEN only when a router sets the M or O flag (or check 1 could
not listen); otherwise no client asks it, and it is a warning. More than one
DHCPv4 server is a warning even when all of them hand out Pi-hole. Check 3
also warns when a DHCPv4 server hands out exactly one DNS server and it is
Pi-hole: some Android phones (Xiaomi and OnePlus have been reported) add
their own DNS server then, so the fix is to hand Pi-hole out twice
(`dhcp.multiDNS`, or both DNS fields on the router) or hand out a second
Pi-hole, never a non-Pi-hole secondary. Checks 1 and 2 do not warn about a
single Pi-hole: whether IPv6 clients do the same is unknown.

Every DNS server that checks 1 to 3 find and that is not Pi-hole is asked for
`pi.hole`, which only Pi-hole answers, with its own addresses. If the answer
holds one of Pi-hole's addresses and the server's own, the server is Pi-hole
on an address that wasn't given, and it counts as Pi-hole. If it holds one of
Pi-hole's addresses only, the server forwards to Pi-hole, like a router set up
with Pi-hole as its upstream DNS server: the check is then a warning instead
of OPEN, since nothing bypasses Pi-hole, but Pi-hole sees all those queries as
coming from the router. A router whose DNS rebind protection drops private
addresses hides this and stays OPEN; the fix says so.

Check 6 treats NXDOMAIN, SERVFAIL and an empty answer as negative. A canary
blocked to `0.0.0.0` by a list is a warning: clients only respect a negative
answer. Any other error code, usually REFUSED from Pi-hole's rate limit or
listening mode, is a warning too: clients take it as negative, but Pi-hole
should answer the query. Besides the three names above it asks
`_dns.resolver.arpa` (SVCB), used by Windows 11 and Apple devices to discover
encrypted DNS. It also asks for the hostnames of well-known public DNS
over HTTPS resolvers (`dns.google`, `cloudflare-dns.com`,
`mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`,
`dns.nextdns.io`): DoH runs on port 443 and cannot be blocked by port, so
blocking these names in Pi-hole is how a network stops a client that looks
its resolver up by name. Any blocking answer counts (NXDOMAIN, an empty
answer, `0.0.0.0` / `::`, or Pi-hole's own address / a private blocking
reply under `dns.blocking.mode = IP`); a hostname that resolves to a
public address is a warning, not
OPEN, since it only shows that a client set to that provider can find it,
and apps that use the resolver's address directly are unaffected either
way.

Check 7 resolves a random name under `.test` through the system resolver and
looks for it in Pi-hole's query log.

Check 4 asks each public resolver for `pi.hole`, a name only Pi-hole answers
with an address: an answer with one of Pi-hole's addresses means the network
redirects port 53 to Pi-hole, which counts as OK. Any other answer, such as an
ISP that rewrites unknown names to its own search page, means the resolver was
reached. A resolver this machine has no route to (for
example IPv6 on an IPv4-only host) is reported as not tested, while an ICMP
unreachable from a router on the way counts as blocked.

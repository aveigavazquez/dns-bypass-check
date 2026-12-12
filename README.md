# dns-bypass-check

**Is Pi-hole not blocking ads on some of your devices?** Ads still showing on
your Android phone, smart TV or Chromecast, queries missing from Pi-hole's
log, or Pi-hole working on IPv4 but not with IPv6? Then something on your
network is letting devices use another DNS server and **bypass Pi-hole**.

`dns-bypass-check` runs seven read-only checks on your network, finds each
way around Pi-hole, and tells you **why** it is open and **how to close it**.

> Early version: tested on a few home networks so far. Reports of wrong
> results are very welcome.

## What it finds

| # | Bypass | Typical symptom |
|---|---|---|
| 1 | The router advertises its own DNS server over **IPv6** (RDNSS in Router Advertisements) | Ads on Android phones even though DHCP hands out Pi-hole |
| 2 | **DHCPv6** hands out a DNS server that is not Pi-hole | Windows or macOS laptops skip Pi-hole on IPv6 |
| 3 | **DHCP** hands out a second DNS server (often 8.8.8.8 or the router), or there are two DHCP servers | Blocking works only some of the time |
| 4 | Devices can reach public DNS servers (8.8.8.8, 1.1.1.1, 9.9.9.9) on **port 53** | Smart TVs, Chromecast and some apps with a hardcoded DNS server ignore Pi-hole |
| 5 | Devices can use **DNS over TLS** (port 853) | Android "Private DNS" bypasses Pi-hole and encrypts its queries |
| 6 | Pi-hole doesn't stop browsers and OSes from switching to **encrypted DNS** (Firefox DNS over HTTPS, iCloud Private Relay, Windows 11 resolver discovery) | Firefox or iPhones show ads; their queries vanish from the log |
| 7 | A test query from this device **never reaches Pi-hole** (through the Pi-hole API) | The device simply doesn't use Pi-hole |

Example (a network with two of these problems):

```
[OK]      1  DNS advertised over IPv6 (Router Advertisements)
            No IPv6 Router Advertisements received in 4s, so no device can learn a DNS server this way.

[OPEN]    3  DNS handed out over DHCPv4
            Devices get a DNS server from DHCP that is not Pi-hole, and may use it instead of Pi-hole at any time.
            - server 192.168.1.1 hands out 8.8.8.8, which is not Pi-hole
            Fix: In the router's LAN / DHCP settings, set Pi-hole's address as the only DNS server; ...

[OPEN]    5  DNS over TLS (port 853)
            Devices can send encrypted DNS over TLS to public resolvers, which Pi-hole can neither see nor filter (Android's Private DNS uses this).
            - 1.1.1.1 (Cloudflare) answers over TLS
            Fix: Block outgoing TCP port 853 on the router or firewall. ...
```

## Usage

It runs on Linux (Raspberry Pi OS, Debian, Ubuntu, ...). Run it on the
Pi-hole machine, or on any other Linux device on the same network and tell it
where Pi-hole is:

```
sudo ./dns-bypass-check
sudo ./dns-bypass-check -pihole 192.168.1.2,fd00::2
sudo ./dns-bypass-check -api http://pi.hole/api -api-password-file ~/pihole-app-password
```

- List every Pi-hole you run with `-pihole`; otherwise a second Pi-hole is
  reported as a foreign DNS server.
- Run it from a regular device too: firewalls often let the Pi-hole machine
  itself reach the internet's DNS servers, so checks 4 and 5 may look open on
  the Pi-hole host only.
- Check 7 needs the Pi-hole v6 API and an app password (Settings > Web
  interface / API, expert mode, "Configure app password"). Put it in a file
  or the `DNS_BYPASS_CHECK_PASSWORD` environment variable, never on the
  command line, where every user of the machine can see it.
- `sudo` (or `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`) is needed for the IPv6
  and DHCP checks; the rest run as any user.
- `-json` prints machine-readable results. Exit codes: `0` nothing open, `1`
  at least one bypass found, `2` error.

The tool only reads: it never changes your network, router or Pi-hole, and
the DHCP checks never take an address.

## Install

With Go 1.26 or newer:

```
go install github.com/aveigavazquez/dns-bypass-check/cmd/dns-bypass-check@latest
```

or from a clone: `go build ./cmd/dns-bypass-check`.

## How it compares

- `sudo pihole-FTL dhcp-discover`, built into Pi-hole, lists the DHCP
  servers and IPv6 Router Advertisements on the network, which covers checks
  1 and 3. This tool adds DHCPv6, outbound port 53 and 853, the encrypted DNS
  canary names and an end-to-end test through the Pi-hole API, and explains
  how to fix each finding.
- Traffic analysers such as [iotaudit](https://github.com/emirmrkaljevic/iotaudit)
  read a packet capture and tell you **which device** skipped Pi-hole. This
  tool needs no capture: it checks **what your network allows**, so you can
  close the gaps before any device uses them. They work well together.

## How it works

See [SPEC.md](SPEC.md) for what each check sends and how it decides. Built
with Go, [`mdlayher/ndp`](https://github.com/mdlayher/ndp) for IPv6 Router
Advertisements, [`insomniacslk/dhcp`](https://github.com/insomniacslk/dhcp)
for DHCP and [`miekg/dns`](https://github.com/miekg/dns) for DNS.

The checks that need a router are tested against `radvd` and `dnsmasq` in
isolated network namespaces, so tests never touch a real network.

## License

MIT

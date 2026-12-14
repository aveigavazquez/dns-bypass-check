# dns-bypass-check

**Is Pi-hole not blocking ads on some of your devices?** Ads still showing on
your Android phone, smart TV or Chromecast, queries missing from Pi-hole's
log, or Pi-hole working on IPv4 but not with IPv6? Then something on your
network is letting devices use another DNS server and **bypass Pi-hole**.

`dns-bypass-check` runs eight read-only checks on your network, finds each
way around Pi-hole, and tells you **why** it is open and **how to close it**.

> Early version: tested on a few home networks so far. Reports of wrong
> results are very welcome.

## What it finds

| # | Bypass | Typical symptom |
|---|---|---|
| 0 | **Pi-hole doesn't answer** on one of its addresses (another service holds port 53, a firewall, its listening mode) | "DNS server failure" in the web interface; devices fall back to their other DNS server |
| 1 | The router advertises its own DNS server over **IPv6** (RDNSS in Router Advertisements) | Ads on Android phones even though DHCP hands out Pi-hole |
| 2 | **DHCPv6** hands out a DNS server that is not Pi-hole | Windows or macOS laptops skip Pi-hole on IPv6 |
| 3 | **DHCP** hands out a second DNS server (often 8.8.8.8 or the router), or there are two DHCP servers | Blocking works only some of the time |
| 4 | Devices can reach public DNS servers (8.8.8.8, 1.1.1.1, 9.9.9.9, and the ones some IoT devices hardcode: 114.114.114.114, 223.5.5.5, 208.67.222.222, 4.2.2.x) on **port 53** | Smart TVs, Chromecast, cameras and some apps with a hardcoded DNS server ignore Pi-hole |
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

Run it on the Pi-hole machine, or on any other computer on the same network
and tell it where Pi-hole is:

```
sudo ./dns-bypass-check
sudo ./dns-bypass-check -pihole 192.168.1.2,fd00::2
sudo ./dns-bypass-check -api https://pi.hole/api -api-insecure -api-password-file ~/pihole-app-password
```

- Without `-pihole` the tool takes this machine's addresses as Pi-hole's, and
  stops with an error if nothing answers DNS on them: on any other machine,
  pass Pi-hole's addresses.
- List every Pi-hole you run with `-pihole`; otherwise a second Pi-hole is
  reported as a foreign DNS server.
- Run it from a regular device too: firewalls often let the Pi-hole machine
  itself reach the internet's DNS servers, so checks 4 and 5 may look open on
  the Pi-hole host only.
- Check 7 needs the Pi-hole v6 API and an app password (Settings > Web
  interface / API, expert mode, "Configure app password"). Put it in a file
  or the `DNS_BYPASS_CHECK_PASSWORD` environment variable, never on the
  command line, where every user of the machine can see it. Pi-hole v6
  serves HTTPS with a self-signed certificate, hence `-api-insecure` above;
  plain `http://` to another machine sends the password in clear text, so
  the tool warns about it (on the Pi-hole host itself,
  `-api http://127.0.0.1:<port>/api` is fine).
- `sudo` is needed for the IPv6 and DHCP checks; the rest run as any user.
  On Linux you can instead grant just those permissions to the binary once,
  and every later run is a normal user:
  `sudo setcap cap_net_raw,cap_net_bind_service+ep /path/to/dns-bypass-check`
  (the tool prints this command with the real path when checks are skipped
  for missing privileges). Replacing the binary with a new release drops the
  capabilities, so re-run `setcap` after updating; file capabilities are
  also ignored on filesystems mounted `nosuid`.
- `-json` prints machine-readable results: an object with `version`,
  `interface`, `pihole` (the addresses checked against) and `results`.
  Exit codes: `0` nothing open, `1` at least one bypass found, `2` error.

The tool only reads: it never changes your network, router or Pi-hole, and
the DHCP checks never take an address.

## Install

Download the file for your system from the
[latest release](https://github.com/aveigavazquez/dns-bypass-check/releases/latest),
unpack it and run `dns-bypass-check` from that folder. On a Raspberry Pi:

| Raspberry Pi OS | File |
|---|---|
| 64-bit (Pi 3, 4, 5; `uname -m` says `aarch64`) | `linux_arm64` |
| 32-bit (any Pi; `uname -m` says `armv6l` or `armv7l`) | `linux_armv6` |

```
tar xzf dns-bypass-check_*_linux_arm64.tar.gz
cd dns-bypass-check_*_linux_arm64
sudo ./dns-bypass-check
```

`SHA256SUMS` lets you verify the download (`sha256sum -c SHA256SUMS --ignore-missing`).

With Go 1.26 or newer you can also build it yourself:

```
go install github.com/aveigavazquez/dns-bypass-check/cmd/dns-bypass-check@latest
```

### Operating systems

Linux runs every check. On other systems the checks that need raw network
access are skipped:

| | Linux | macOS | Windows |
|---|---|---|---|
| 1 IPv6 Router Advertisements | ✅ | untested | ❌ |
| 2 DHCPv6 | ✅ | untested | ✅ |
| 3 DHCPv4 | ✅ | ❌ | ❌ |
| 4–6 Ports 53 and 853, canary names | ✅ | untested | ✅ |
| 7 Pi-hole API | ✅ | untested | untested |

### Pi-hole versions

Built for Pi-hole v6. With Pi-hole v5, checks 1 to 6 work (check 6 suggests
the v5 settings) and check 7 is skipped, since v5's API is different.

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

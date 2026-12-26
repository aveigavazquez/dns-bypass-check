# dns-bypass-check

[![CI](https://github.com/aveigavazquez/dns-bypass-check/actions/workflows/ci.yml/badge.svg)](https://github.com/aveigavazquez/dns-bypass-check/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/aveigavazquez/dns-bypass-check)](https://github.com/aveigavazquez/dns-bypass-check/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/aveigavazquez/dns-bypass-check)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Is Pi-hole not blocking ads on some of your devices?** Ads still showing on
your Android phone, smart TV or Chromecast, queries missing from Pi-hole's
log, or Pi-hole working on IPv4 but not with IPv6? Then something on your
network is letting devices use another DNS server and **bypass Pi-hole**.

`dns-bypass-check` runs eight read-only checks on your network, finds each
way around Pi-hole, and tells you **why** it is open and **how to close it**.

<p align="center">
  <img src="docs/summary.svg" alt="dns-bypass-check on a test network: checks 1, 3, 4 and 5 open; 6 warning; 0 and 2 OK; 7 skipped" width="655">
</p>

> Early version: tested on a few home networks so far. Reports of wrong
> results are very welcome.

## Quick start

On the Pi-hole machine, download the
[latest release](https://github.com/aveigavazquez/dns-bypass-check/releases/latest)
for your system (`linux_arm64` on a 64-bit Raspberry Pi OS), then:

```
tar xzf dns-bypass-check_*_linux_arm64.tar.gz
cd dns-bypass-check_*_linux_arm64
sudo ./dns-bypass-check
```

It only reads, and changes nothing. It also works
[without `sudo`](#usage), with less certainty in checks 1 to 3. On another
computer, or if you run more than one Pi-hole, list the addresses of all of
them: `-pihole 192.168.1.2,fd00::2`. Other systems are under
[Install](#install).

## How devices get around Pi-hole

```mermaid
flowchart LR
    dev["Phones, TVs,<br/>laptops"]
    pihole["Pi-hole"]
    up["Upstream DNS"]
    other["Another DNS server<br/>router, ISP, 8.8.8.8"]
    pub["Public resolvers<br/>8.8.8.8, 1.1.1.1, 9.9.9.9 ..."]
    dev ==>|"the path you want"| pihole --> up
    dev -.->|"1, 2, 3: handed out by<br/>IPv6 RA, DHCPv6 or DHCP"| other
    dev -.->|"4, 5, 6: hardcoded DNS,<br/>DNS over TLS or HTTPS"| pub
    linkStyle 0 stroke:#3fb950,stroke-width:3px
    linkStyle 2,3 stroke:#e5534b,stroke-width:2px
```

The numbers are the checks below. Check 0 makes sure Pi-hole answers at all (if
it doesn't, devices fall back to their other server), and check 7 sends a
test query and asks Pi-hole's API whether it arrived.

**"But my dashboard shows every device and thousands of blocked queries."**
The dashboard and ad-block test pages only show what goes *through* Pi-hole. A
query sent to 8.8.8.8 doesn't show up as "not blocked": it isn't there at all.

## What it finds

| # | Bypass | Typical symptom |
|---|---|---|
| 0 | **Pi-hole doesn't answer** on one of its addresses (another service holds port 53, a firewall, its listening mode) | "DNS server failure" in the web interface; devices fall back to their other DNS server |
| 1 | The router advertises its own DNS server over **IPv6** (RDNSS in Router Advertisements) | Ads on Android phones even though DHCP hands out Pi-hole |
| 2 | **DHCPv6** hands out a DNS server that is not Pi-hole | Windows or macOS laptops skip Pi-hole on IPv6 |
| 3 | **DHCP** hands out a second DNS server (often 8.8.8.8 or the router), or there are two DHCP servers | Blocking works only some of the time |
| 4 | Devices can reach public DNS servers (8.8.8.8, 1.1.1.1, 9.9.9.9, and the ones some IoT devices hardcode: 114.114.114.114, 223.5.5.5, 208.67.222.222, 4.2.2.x) on **port 53** | Smart TVs, Chromecast, cameras and some apps with a hardcoded DNS server ignore Pi-hole |
| 5 | Devices can use **DNS over TLS** (port 853) | A phone with Android's "Private DNS" set by hand to a provider, or an app with its own DNS over TLS, never shows up in the log |
| 6 | Pi-hole doesn't stop browsers and OSes from switching to **encrypted DNS** (Firefox DNS over HTTPS, iCloud Private Relay, Windows 11 resolver discovery) | Firefox or iPhones show ads; their queries vanish from the log |
| 7 | A test query from this device **never reaches Pi-hole** (through the Pi-hole API) | The device simply doesn't use Pi-hole |
| 8 | Devices that are on the network but **stopped asking Pi-hole** (only with `-silent`, through the Pi-hole API) | A TV or phone that used to show up in the dashboard no longer does |

### Example

A test network with a real Pi-hole v6 and a router that announces its own DNS
server over IPv6 and hands out 8.8.8.8 as a second DNS server. Every finding
comes with its fix (shortened to the first sentence here):

<p align="center">
  <img src="docs/example.svg" alt="Full output of dns-bypass-check on the test network, with the reason and the fix for every open check">
</p>

<details>
<summary>The same output as text</summary>

```
dns-bypass-check 0.2.0 - interface vtest1 - Pi-hole: 192.168.50.2, fd50::2

[OK]      0  Pi-hole answers DNS
            Pi-hole answers DNS on 192.168.50.2, fd50::2.

What your network allows

[OPEN]    1  DNS advertised over IPv6 (Router Advertisements)
            Devices that use IPv6 (every Android phone, most others) get a DNS server that is not Pi-hole.
            - router fe80::1066:50ff:fe0f:754b advertises fd50::1, which is not Pi-hole
            Fix: In the router's IPv6 / LAN settings, stop announcing a DNS server in Router Advertisements (often called RDNSS or "DNS via RA"), or announce Pi-hole's IPv6 address instead. ...

[OK]      2  DNS handed out over DHCPv6
            No DHCPv6 server answered in 6s.

[OPEN]    3  DNS handed out over DHCPv4
            Devices get a DNS server from DHCP that is not Pi-hole, and may use it instead of Pi-hole at any time.
            - server 192.168.50.1 hands out 8.8.8.8, which is not Pi-hole
            Fix: In the router's LAN / DHCP settings, set Pi-hole's address as the only DNS server, in both the primary and secondary fields if the router has two; a different secondary one such as 8.8.8.8 is used whenever a device feels like it. ...

[OPEN]    4  Outbound plain DNS (port 53)
            Devices with a hardcoded DNS server (smart TVs, Chromecast, some apps) can skip Pi-hole and ask public resolvers directly.
            - 1.1.1.1 (Cloudflare) answers over TCP, UDP
            - 8.8.8.8 (Google) answers over TCP, UDP
            - ...
            Fix: On the router or firewall, block outgoing DNS (UDP and TCP port 53) from every device except Pi-hole, or better, redirect it to Pi-hole with a NAT rule so hardcoded devices keep working. ...

[OPEN]    5  DNS over TLS (port 853)
            Devices can send encrypted DNS over TLS to public resolvers, which Pi-hole can neither see nor filter (for example Android's Private DNS set to a provider).
            - 1.1.1.1 (Cloudflare) answers over TLS
            - ...
            Fix: Block outgoing port 853 (TCP, and UDP for DNS over QUIC) on the router or firewall. ...

[WARN]    6  Encrypted DNS canary names
            Pi-hole resolves the hostnames of some public DNS over HTTPS resolvers, so a client set to one of them can find it and bypass Pi-hole.
            - dns.google (Google Public DNS over HTTPS): answered with 2 record(s): a client set to this provider can find it by name
            - cloudflare-dns.com (Cloudflare DNS over HTTPS): answered with 2 record(s): a client set to this provider can find it by name
            - ...
            Fix: Add a DNS over HTTPS blocklist to Pi-hole (or block the hostnames above) so clients cannot look these resolvers up by name. ...

What reached Pi-hole

[SKIPPED] 7  Pi-hole sees this device's queries
            Pass -api (for example https://pi.hole/api) and an app password to enable this check.

Summary: 4 open, 1 warning, 2 OK, 1 skipped.
```

</details>

## Limitations

The checks don't all prove the same thing, so don't over-read a result:

- **Checks 1–6 show what the network allows**, not what any device
  actually does. An OPEN check means a device *can* get a foreign DNS
  server from Router Advertisements, DHCPv6 or DHCP (checks 1–3), *can*
  reach a public resolver on port 53 or DNS over TLS on port 853
  (checks 4–5), or *may* switch to encrypted DNS because a canary name
  isn't answered negatively (check 6). It doesn't show that a device
  really uses that way around Pi-hole.
- **Check 7 is the only proof for this device**: its test query reached
  Pi-hole. It says nothing about the other devices on the network;
  `-watch` covers those by checking them from their browser. (Check 0
  only shows that Pi-hole answers DNS on the addresses checked.)
- **Encrypted DNS can still hide on port 443.** Check 6 covers the
  canary names (Firefox's default DNS over HTTPS, iCloud Private Relay,
  and Discovery of Designated Resolvers on Windows 11 and Apple
  devices) and also looks at the common DNS over HTTPS hostnames, so a
  client that honours the canaries or looks its provider up by name can
  be stopped in Pi-hole. A browser or app with a hardcoded provider
  address ignores both, and DNS over HTTPS runs on port 443, where it
  can't be told apart from normal HTTPS traffic — so this tool can't
  detect it.
- **Closing port 853 doesn't stop DNS over HTTP/3.** Check 5 only tests DNS
  over TLS. Recent Android versions with Private DNS set by hand to
  `dns.google` or `cloudflare-dns.com`
  [also use HTTP/3](https://security.googleblog.com/2022/07/dns-over-http3-in-android.html),
  on UDP port 443. Blocking those names in Pi-hole is what covers them
  (check 6). Private DNS on "Automatic", the default, uses the DNS server the
  network hands out, so checks 1 to 3 are the ones that matter there.
- **A firewall can treat devices differently.** The results are measured
  from the machine the tool runs on; a rule that lets that machine reach
  port 53 or 853 may block the TV, or the other way round. Run it from
  another computer too before trusting an OK.

## Usage

Run it on the Pi-hole machine, or on another computer on the same network
(Linux, macOS or Windows) and tell it where Pi-hole is. It checks what the
network lets any device do, not the settings of one device; for a phone or TV,
see [below](#check-a-phone-tablet-or-tv).

```
./dns-bypass-check
./dns-bypass-check -pihole 192.168.1.2,fd00::2
./dns-bypass-check -api https://pi.hole/api -api-insecure -api-password-file ~/pihole-app-password
```

- Without `-pihole` the tool takes this machine's addresses as Pi-hole's, and
  stops with an error if nothing answers DNS on them: on any other machine,
  pass Pi-hole's addresses.
- It runs as a normal user, no `sudo` needed. Without privileges, checks 1
  to 3 (IPv6 and DHCP) read the DNS servers this computer already got from
  the network instead of asking the network itself. A server there that
  isn't Pi-hole is a real bypass and is reported as OPEN (as WARN when it
  only shows up in `/etc/resolv.conf`, which may also hold a VPN's or a
  hand-set server). Finding none
  proves less: it only covers what this computer accepted, so those checks
  stay SKIPPED instead of OK. A static DNS setup or IPv6 turned off on this
  computer hides what other devices get, and only the full probe finds a
  second DHCP server.
- What the privileges are for:
  - Check 1 asks routers for their IPv6 announcements and listens for them:
    raw ICMPv6 (`CAP_NET_RAW`).
  - Check 2 sends a DHCPv6 Information-Request from port 546, below 1024
    (`CAP_NET_BIND_SERVICE`).
  - Check 3 sends a DHCP Discover from port 68 on a raw socket
    (`CAP_NET_RAW`).
- For the full probe, run it once with `sudo`, or on Linux grant just the
  two permissions it needs to the binary, and every later run is a normal
  user again:
  `sudo setcap cap_net_raw,cap_net_bind_service+ep /path/to/dns-bypass-check`
  (the tool prints this command with the real path when it couldn't probe
  for missing privileges). Replacing the binary with a new release drops the
  capabilities, so re-run `setcap` after updating; file capabilities are
  also ignored on filesystems mounted `nosuid`.
- The tool only reads: it never changes your network, router or Pi-hole, and
  the DHCP checks never take an address.
- No telemetry. What leaves your network is the test queries and connections
  to public DNS resolvers (checks 4 and 5), and the names that check 6 asks
  Pi-hole for and Pi-hole passes on to its upstream when it doesn't block
  them.

<details>
<summary>More options and notes</summary>

- List every Pi-hole you run with `-pihole`; otherwise a second Pi-hole is
  reported as a foreign DNS server.
- Run it from another computer too: firewalls often let the Pi-hole machine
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
- `-silent 6h`, together with `-api`, adds check 8: the devices Pi-hole's host
  has seen in the last hour that haven't sent Pi-hole a query for six hours.
  It's a hint and never more than a warning, since a device may just be idle.
  It only knows devices that asked Pi-hole at least once.
- `-json` prints machine-readable results: an object with `version`,
  `interface`, `pihole` (the addresses checked against) and `results`. Each
  result has a `source`: `probe` when the check measured the network,
  `system` when it read this computer's DNS settings. With `-watch`, it
  prints one JSON object per device instead. Exit codes: `0` nothing open, `1` at least one bypass found, `2` error.

</details>

### Periodic checks with alerts

For scheduled checks, let a scheduler do the watching: the exit codes
(`0` nothing open, `1` a bypass found, `2` error) and `-json` are all it
needs. Save this as
`~/.local/bin/dns-bypass-check-alert` and make it executable
(`chmod +x ~/.local/bin/dns-bypass-check-alert`). It needs `curl` and `jq`,
and sends an [ntfy](https://ntfy.sh) notification naming the open checks:

```sh
#!/bin/sh
# Adjust the path to where you installed the binary, and add
# -pihole <addresses> if this machine is not the Pi-hole host.
out="$("$HOME/.local/bin/dns-bypass-check" -json)"
code=$?
case "$code" in
  0) ;; # nothing open
  1)
    open="$(printf '%s' "$out" | jq -r \
      '.results[] | select(.status == "OPEN") | "- \(.id) \(.name)"')"
    curl -fsS -H "Title: Pi-hole bypass found" \
      --data-binary "Open checks:
$open" https://ntfy.sh/your-unguessable-topic >/dev/null
    # Or by email instead of the curl line, if mail is set up:
    # printf 'Open checks:\n%s\n' "$open" | mail -s "Pi-hole bypass found" you@example.com
    ;;
  *)
    curl -fsS -H "Title: dns-bypass-check failed" \
      --data-binary "dns-bypass-check exited with code $code" \
      https://ntfy.sh/your-unguessable-topic >/dev/null
    ;;
esac
```

Pick a topic name nobody can guess (anyone who knows it can read and post
to it), or point the URL at your own ntfy server. The alert repeats on
every run while a bypass stays open.

Run it every six hours with a systemd user timer. Put this in
`~/.config/systemd/user/dns-bypass-check.service`:

```ini
[Unit]
Description=Check for ways around Pi-hole and alert if one is open

[Service]
Type=oneshot
ExecStart=%h/.local/bin/dns-bypass-check-alert
```

and this in `~/.config/systemd/user/dns-bypass-check.timer`:

```ini
[Unit]
Description=Run dns-bypass-check every six hours

[Timer]
OnCalendar=*-*-* 00/6:00:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
```

(`Persistent=true` catches up a run missed while the machine was off,
which only works with `OnCalendar=`.) Running as a user service, checks
1–3 still need the `setcap` step from Usage above, otherwise they can't
probe.

Then enable it:

```
systemctl --user daemon-reload
systemctl --user enable --now dns-bypass-check.timer
```

On a headless machine, also run `loginctl enable-linger "$USER"` so the
timer runs while you are not logged in. With cron instead, one line in
`crontab -e` does the same:

```
17 */6 * * * ~/.local/bin/dns-bypass-check-alert
```

## Check a phone, tablet or TV

Checks 1 to 6 look at what the network allows. To see whether one particular
device really uses Pi-hole, open a page in its browser. Nothing to install on
the device.

1. On the Pi-hole machine (or any computer that can reach its API), run:

   ```
   ./dns-bypass-check -watch -api https://pi.hole/api -api-insecure -api-password-file ~/pihole-app-password
   ```

2. On the device, open **https://aveigavazquez.github.io/dns-bypass-check/**.
   It shows a test id and makes the browser look up a name that doesn't exist.
3. If the id shows up in the terminal, that browser's lookups reach Pi-hole:

   ```
   21:08:34  a3f9c2d1  reached Pi-hole from 192.168.1.50 (phone)
   ```

   If the address is your router's, the device asks the router, which
   forwards to Pi-hole. If nothing shows up within a few seconds, that
   browser skips Pi-hole; run the checks to find out why.

Like check 7, it needs Pi-hole v6 and an app password. The page is static and
only sends that one DNS lookup. It tests the browser: one with its own secure
DNS setting (DNS over HTTPS) can behave differently from the device's apps.
Tested with Chrome, Brave and Samsung Internet on Android and with desktop
Chrome; reports from iPhones and other browsers are welcome.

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
./dns-bypass-check
```

`SHA256SUMS` lets you verify the download (`sha256sum -c SHA256SUMS --ignore-missing`).

**Windows 11:** the `.exe` isn't signed, so
[Smart App Control](https://support.microsoft.com/windows/smart-app-control-faq-285ea03d-fa88-4d56-882e-6698afdb7003)
may block it, and Windows has no exception for a single app. You don't need to
turn it off: run the tool on the Pi-hole machine or another Linux computer
instead, which also runs more of the checks.

With Go 1.26 or newer you can also build it yourself:

```
go install github.com/aveigavazquez/dns-bypass-check/cmd/dns-bypass-check@latest
```

### Operating systems

Linux runs every check. Where a probe can't run, checks 1 to 3 read this
computer's DNS settings instead (see [Usage](#usage)):

| | Linux | macOS | Windows |
|---|---|---|---|
| 1 IPv6 Router Advertisements | ✅ | untested | settings only |
| 2 DHCPv6 | ✅ | untested | ✅ |
| 3 DHCPv4 | ✅ | settings only, untested | settings only |
| 4–6 Ports 53 and 853, canary names | ✅ | untested | ✅ |
| 7–8 Pi-hole API | ✅ | untested | untested |

The settings come from systemd-resolved, NetworkManager or `/etc/resolv.conf`
on Linux, `scutil --dns` on macOS and the adapter settings on Windows.

### Pi-hole versions

Built for Pi-hole v6. With Pi-hole v5, checks 1 to 6 work (check 6 suggests
the v5 settings) and checks 7 and 8 are skipped, since v5's
API is different.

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

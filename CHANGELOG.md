# Changelog

## Unreleased

- Check 4 says "redirected to your DNS filter" instead of "to Pi-hole", since
  it also recognises redirects to other filters.

## v0.4.1 (2026-12-26)

- Check 4 recognises a redirect to filters other than Pi-hole. When the
  filter doesn't answer `pi.hole` with its own address (AdGuard Home, for
  one), it is asked for a few commonly blocked ad domains, and a public
  resolver that returns the filter's exact block answer for one of them counts
  as redirected. Before, such a redirect was reported as OPEN (#58).

## v0.4.0 (2026-12-18)

- `-silent 6h` adds check 8: devices that are on the network but haven't sent
  Pi-hole a query for that long, read from Pi-hole's network table. It needs
  `-api` and is a warning, never OPEN (#18).
- The fix of check 3 says what to do when the router can't change its DNS
  server or turn DHCP off (#23).
- Check 5 no longer suggests that Android's Private DNS skips Pi-hole by
  default, and its fix covers `dns.google` and `cloudflare-dns.com`, which
  Android also reaches over HTTP/3 (#34).

## v0.3.0 (2026-12-18)

- **Breaking:** `-json` now prints an object with `version`, `interface`,
  `pihole` and `results` instead of a bare array of results. Scripts that read
  the array need `.results` now, e.g. `jq '.results[]'` instead of `jq '.[]'`
  (#35).
- Check 6 asks every Pi-hole address that answers, not only the first one:
  with two Pi-holes it said OK when the second one answered the canary names
  normally. When they differ, each finding starts with the address (#64).
- Checks 0 and 6 ask again when a query gets no answer, so one lost packet
  no longer counts as Pi-hole not answering. If some names still get none,
  check 6 says which (#52, #69).
- Check 6 also asks Pi-hole for the hostnames of well-known public DNS
  over HTTPS resolvers (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`
  and a few more). One that resolves is a warning, not OPEN: it only shows
  that a client set to that provider can find it by name. Blocking them
  with a DoH blocklist is the fix (#39).
- The text output groups the checks under "What your network allows"
  (checks 1 to 6) and "What reached Pi-hole" (check 7), and the README
  gains a Limitations section saying what each check can and can't prove
  (#17).
- Check 3 warns when a DHCPv4 server hands out Pi-hole as its only DNS
  server: some Android phones then add a DNS server of their own. Hand out
  Pi-hole twice (`dhcp.multiDNS`, or both DNS fields on the router) or a
  second Pi-hole instead (#40).
- Checks 1, 2 and 3 explain why a loopback (`::1`, `127.0.0.1`), unspecified
  or multicast address can't work as a DNS server (#36, #38).
- The default interface is also found on hosts with only IPv6 (#8).
- Windows: check 0 says "not tested" for an address without a route instead
  of "no answer", and check 2 says that a DHCPv6 client holds port 546
  instead of printing the raw error (#70).
- Checks skipped for missing privileges print the `setcap` command once, with
  the binary's real path; `-json` carries it in a new `notes` field, left out
  when empty (#44).
- Checks 1, 2 and 3 work without root: when they can't probe the network
  (no privileges, a DHCPv6 client holding port 546, Windows, macOS), they
  read the DNS servers this computer already got. A foreign server there is
  OPEN (WARN when it comes from `/etc/resolv.conf`, or from systemd-resolved
  without NetworkManager, which may hold VPN or hand-set servers, #66);
  nothing found stays SKIPPED. Each result in `-json` has a new `source`
  field, `probe` or `system` (#32).
- Checks 4 and 5 are SKIPPED, not OK, when this machine has no route to any
  public resolver (#65). Check 5 is also SKIPPED when the system has no CA
  certificates: it took the failed verification for a blocked port (#63).
- Check 4 no longer takes a REFUSED answer for a reachable resolver: a device
  can't resolve through it. It's listed in the details (#53).
- Check 1 no longer says OK when IPv6 is off on the checked interface: it
  heard nothing because the kernel drops every IPv6 packet there. It is now
  SKIPPED and says why. It also stopped falling back to only listening,
  which waited 4 s for advertisements that routers send minutes apart (#50).
- `-watch`: check a phone, tablet or TV from its browser. Open
  https://aveigavazquez.github.io/dns-bypass-check/ on the device, and the
  tool shows its test id once the lookup reaches Pi-hole (needs `-api`, like
  check 7) (#48). It keeps trying when the API stops answering for a while
  (#68).
- Check 7 is SKIPPED and `-watch` stops with an error when Pi-hole hides the
  domains in its query log (`misc.privacylevel` above 0): the test name can't
  be found there, which looked like a bypass (#51, #71).
- Check 7 warns instead of saying OPEN when `-pihole` has more than one IPv4
  address and the test query isn't in the log of the Pi-hole given with
  `-api`: it may have gone to the other one (#67).
- Releases are built with the latest stable Go, with its security fixes (#62).

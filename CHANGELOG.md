# Changelog

## Unreleased

- Check 3 warns when a DHCPv4 server hands out Pi-hole as its only DNS
  server: some Android phones then add a DNS server of their own. Hand out
  Pi-hole twice (`dhcp.multiDNS`, or both DNS fields on the router) or a
  second Pi-hole instead (#40).

- **Breaking:** `-json` now prints an object with `version`, `interface`,
  `pihole` and `results` instead of a bare array of results. Scripts that read
  the array need `.results` now, e.g. `jq '.results[]'` instead of `jq '.[]'`
  (#35).
- Checks 1, 2 and 3 explain why a loopback (`::1`, `127.0.0.1`), unspecified
  or multicast address can't work as a DNS server (#36, #38).
- Checks skipped for missing privileges print the `setcap` command once, with
  the binary's real path; `-json` carries it in a new `notes` field, left out
  when empty (#44).
- Checks 1, 2 and 3 work without root: when they can't probe the network
  (no privileges, a DHCPv6 client holding port 546, Windows, macOS), they
  read the DNS servers this computer already got. A foreign server there is
  OPEN (WARN when it comes from `/etc/resolv.conf`, which may hold VPN or
  hand-set servers); nothing found stays SKIPPED. Each result in `-json` has
  a new `source` field, `probe` or `system` (#32).

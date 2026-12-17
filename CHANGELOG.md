# Changelog

## Unreleased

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
<<<<<<< HEAD
- `-watch`: check a phone, tablet or TV from its browser. Open
  https://aveigavazquez.github.io/dns-bypass-check/ on the device, and the
  tool shows its test id once the lookup reaches Pi-hole (needs `-api`, like
  check 7) (#48).
=======
- Check 1 no longer says OK when IPv6 is off on the checked interface: it
  heard nothing because the kernel drops every IPv6 packet there. It is now
  SKIPPED and says why. It also stopped falling back to only listening,
  which waited 4 s for advertisements that routers send minutes apart (#50).
>>>>>>> origin/main

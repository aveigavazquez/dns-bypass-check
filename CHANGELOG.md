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

# Contributing

Thanks for wanting to help. Bug reports, ideas and pull requests are all welcome.

## Reporting a problem

Open an issue and include:

- the version (`dns-bypass-check -version`) and how you installed it
- the OS and architecture (e.g. Raspberry Pi OS, `aarch64`)
- the command you ran and its output (`-json` is fine too)
- what you expected instead

Before pasting output, remove anything you'd rather not share: public IPs,
hostnames, your ISP's DNS servers. Nobody needs your real addresses to
understand the problem.

## Before you write code

For anything bigger than a typo or a small fix, open an issue first (or comment
on an existing one) so we can agree on the approach. That saves you from
writing something that doesn't fit.

Some things the tool will always keep, so PRs against them won't be merged:

- **Read-only.** It never changes the network, the router or Pi-hole.
- **Harmless to the network.** A handful of packets, no port sweeps, no
  scanning devices.
- **One binary, no runtime dependencies.**
- **Every finding says how to fix it**, in words someone who isn't a network
  engineer can follow.

[SPEC.md](SPEC.md) has the details.

## Setting up

You need Go (the version in `go.mod`) and Linux to run the checks that send raw
packets.

```sh
git clone https://github.com/aveigavazquez/dns-bypass-check
cd dns-bypass-check
go build ./cmd/dns-bypass-check
sudo ./dns-bypass-check
```

Code lives in `cmd/dns-bypass-check` (the CLI) and `internal/`, one package per
check plus `report` for the output.

## Before opening a PR

Run what CI runs:

```sh
gofmt -l .        # should print nothing
go vet ./...
go test -race ./...
```

CI also builds every release target listed in `.github/targets.txt`. If you
touch anything platform-specific, try a cross-build, e.g.
`GOOS=linux GOARCH=arm GOARM=6 go build ./cmd/dns-bypass-check`.

If your change is something users will notice (new output, a new flag,
different exit code or JSON), add a line under `## Unreleased` in
[CHANGELOG.md](CHANGELOG.md). Mark anything that can break scripts as
**Breaking**.

## The pull request

- Branch from `main`. The branch name doesn't matter much; `fix/...`,
  `feat/...`, `docs/...` help.
- Keep it to one thing. Unrelated cleanups go in a separate PR.
- Commit messages and PR titles follow the format below.
- In the description, say what changed and how you tested it, and link the
  issue (`Fixes #12`).
- If the output changes, paste before and after.
- Draft PRs are fine for work in progress or to ask "is this the right
  direction?".

PRs are squash-merged, so don't worry about tidying up your commits; the PR
title becomes the commit message.

### Commit messages

```
type(scope): short summary in the imperative
```

For example:

```
feat(ra): report RDNSS lifetimes in the JSON output
fix(dhcpcheck): don't time out when the router answers twice
docs(readme): explain the setcap note for Docker users
ci(release): sign the checksums file
```

**Type**, one of:

| Type | For |
|---|---|
| `feat` | something new users can see or use |
| `fix` | a bug fix |
| `docs` | README, SPEC, CHANGELOG, comments |
| `test` | tests only |
| `refactor` | code changes that don't change behaviour |
| `perf` | faster or lighter, same behaviour |
| `ci` | GitHub Actions, Dependabot, release workflow |
| `chore` | anything else (deps, `.gitignore`, tooling) |

**Scope** is required: the part of the project you touched. Use the package
name under `internal/` (`apicheck`, `canary`, `dhcpcheck`, `dnsreach`,
`egress`, `ra`, `report`), `cli` for `cmd/dns-bypass-check`, `readme`,
`contributing`, `spec` or `changelog` for docs, and `release` or `deps` where they fit. If a
change really spans several, pick the main one or use `checks` when it touches
all of them.

The summary is lowercase, has no trailing period and stays under about 70
characters. Add `!` after the scope for changes that break scripts or
existing flags (`feat(report)!: ...`) and explain it in the body. Use the body
for the *why* when it isn't obvious.

## License

By contributing you agree that your contribution is released under the
[MIT License](LICENSE), same as the rest of the project.

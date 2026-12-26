# Periodic checks with alerts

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
1–3 still need the `setcap` step from
[Usage](https://github.com/aveigavazquez/dns-bypass-check#usage), otherwise they can't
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

# Capturing logs from your own environment

This is the input for `warden shadow run` (FR-RWD-07).

**The exported logs contain private data** (user names, host names, addresses, command lines).
They stay on your machine. Do not commit them, attach them to an issue or paste them into an online
tool. `warden shadow run` takes no action, and calls no model unless you add `--agents`, which uses only
the local model on this machine. Its output under
`data/shadow/<run_id>/` is private too: it holds a copy of the raw log lines and your host names.
Delete that folder when you are done.

Collect everything into one folder outside the repository, for example `D:\shadow_logs`.

## Windows

1. Get Sysmon from Microsoft Sysinternals. In an **elevated** terminal, at the repository root:

   ```
   sysmon64.exe -accepteula -i scripts\sysmon_config.xml
   ```

   If Sysmon is already installed, `sysmon64.exe -c scripts\sysmon_config.xml` replaces its
   configuration.

2. Use the machine normally for a while, so there is something to record.

3. In an **elevated** terminal (the Security log cannot be exported without one):

   ```
   wevtutil epl Microsoft-Windows-Sysmon/Operational D:\shadow_logs\sysmon.evtx
   wevtutil epl Security D:\shadow_logs\security.evtx
   ```

Large `.evtx` files are slow to load and are held in memory one file at a time.

## Linux web and SSH servers

Keep the file's modification date (`cp -p`, `scp -p`): `auth.log` lines carry no year, and the run
takes it from that date. A file that spans a new year gets the wrong year for its older lines.

```
sudo cp -p /var/log/auth.log* .                 # Debian, Ubuntu
sudo cp -p /var/log/secure* .                   # RHEL family
sudo cp -p /var/log/apache2/access.log* .       # Apache (RHEL: /var/log/httpd/access_log*)
sudo cp -p /var/log/nginx/access.log* .         # nginx
```

`auth.log` lines must start like `Oct  3 12:00:01 host sshd[1]:`. If yours start with a date such
as `2026-10-03T12:00:01`, or there is no file, export the journal in the older format instead:

```
sudo journalctl SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 -o short --no-pager > auth.log
```

Access logs must be in the combined format.

## File names the run reads

| Name | Read as |
|---|---|
| `*.evtx` | Windows event log |
| `auth.log`, `secure` | SSH and local session log |
| names containing `access` that end in `.log` or `_log` | web access log |

Rotation suffixes (`.1`, `-20261001`) and `.gz` are accepted, except `.evtx.gz`. Any other file is
listed as skipped. Links that lead outside the folder are not followed. An access log does not name
its server, so put each web server's logs in a sub-folder named after it.

## Run and review

```
uv run warden shadow run --logs D:\shadow_logs --sample 60 --seed 0
```

Read the notes it prints: a file that loaded no events, or failed, was not checked.

Add `--agents` to get a best guess for each sampled alert, with the reason, in `guesses.csv`. Ollama must be
running, and the solved cases must exist (`uv run warden bench cases --suite real_alerts`, then `windows` and
`ait_rm`). A guess closes nothing. Fill the review sheet before you open the guesses, or they will sway you.

Give each of two reviewers their own copy of `review_sheet.csv`. Each fills `reviewer_label` with
`attack`, `benign` or `unsure` for every row, without seeing the other's sheet, and saves it as
**CSV UTF-8 (comma delimited)**. Do not add, remove or edit other rows or the `alert_id` column.

```
uv run warden shadow score --run <run_id> --a reviewer_a.csv --b reviewer_b.csv
```

Rows that either reviewer marked `unsure` are left out. Kappa is reported as undefined when each
reviewer used only one label. The accuracy of `rules` is the share of agreed rows that are attacks. For `agents` and
`best guess`, a row without an answer counts as not right.
It is measured on a sample stratified by rule level, in which rare levels may be over-represented.

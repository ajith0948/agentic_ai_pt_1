# Lab baseline capture (TASKS T1.1, FR-EVAL-01, NFR-13)

The benign baseline is our own Windows lab, so its events come from scripted activity on a VM that
has no real user data. Use synthetic accounts only. Do not use a personal or work machine.

## 1. Build the VM

- Windows 10 or 11 VM, one standard user (`lab-user`) and one admin (`lab-admin`), both synthetic.
- Install Sysmon, then apply the pinned configuration in `scripts/sysmon_config.xml`:

  ```powershell
  sysmon64.exe -accepteula -i scripts\sysmon_config.xml
  ```

- Record the configuration's sha256 here whenever it changes:
  `sysmon_config.xml sha256 = <fill in after the first capture>`

## 2. Run the scripted activity (4–8 hours)

Run each item at least once, interleaved with idle time. Log what you did in a notes file.

- Browsing in Edge or Firefox to a few public sites
- Office documents: open, edit and save a Word and an Excel file
- Software install and update: one silent installer, one Windows Update check
- Admin PowerShell: `Get-Service`, `Get-EventLog`, `Get-ScheduledTask` (read-only)
- Scheduled tasks: create, run and delete one harmless task
- Network: `ping`, `nslookup`, `ipconfig /all`

Do not run attack tools here. Attack activity comes only from the public attack datasets.

## 3. Export the events

```powershell
wevtutil epl "Microsoft-Windows-Sysmon/Operational" data\lab\sysmon.evtx
wevtutil epl Security data\lab\security.evtx
```

Copy the exported files into `data/lab/` in the repository. The folder is git-ignored.

## 4. Record the capture

- Start and end times, VM build, Sysmon version, and the sha256 of each exported file.
- Keep the notes file next to the EVTX files in `data/lab/`. It is not committed.

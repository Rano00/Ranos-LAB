[Back to the SOC lab](../README.md)

# Detection: Scheduled task created

**MITRE ATT&CK:** [T1053.005 — Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
**Log source:** Sysmon, Event ID 1 (process creation)
**Status:** Tested 2026‑12‑31

## What it looks for

A scheduled task is a common way to keep a program running after a reboot or to run it at a chosen time — useful for persistence. This search watches Sysmon process-creation events for `schtasks.exe` being run with `/create`.

## Search

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    Image="*\\schtasks.exe" CommandLine="*/create*"
| table _time, host, User, ParentImage, CommandLine
```

## Test and result

On the Honeypot, a task is created to launch Notepad, then deleted:

```powershell
schtasks /create /tn "LabDetectionTest" /tr "notepad.exe" /sc once /st 23:59
schtasks /delete /tn "LabDetectionTest" /f
```

**Before** — no results:

![Scheduled-task search before the test](../screenshots/13-scheduled-task-before.png)

**Test** — the task created and deleted on the Honeypot:

![schtasks create and delete on the Honeypot](../screenshots/14-scheduled-task-test.png)

**After** — one row with `LabDetectionTest` in the command line, from the Honeypot:

![Scheduled-task search after the test, one row](../screenshots/15-scheduled-task-after.png)

## Tuning

None needed in this lab.

## What it misses

- Tasks created with PowerShell (`New-ScheduledTask` / `Register-ScheduledTask`) or through the Task Scheduler GUI, neither of which runs `schtasks.exe`. A fuller version would also watch Security Event 4698 (a scheduled task was created), which fires regardless of the tool used.

## If this alert fires

1. Read the full command line: what program does the task run (`/tr`), and when (`/sc`, `/st`)?
2. What is `ParentImage` — what created the task?
3. Does a task by that name still exist on the host (`schtasks /query /tn "<name>"`)?

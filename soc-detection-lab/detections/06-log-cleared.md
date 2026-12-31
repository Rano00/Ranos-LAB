[Back to the SOC lab](../README.md)

# Detection: Security log cleared

**MITRE ATT&CK:** [T1685.005 — Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
**Log source:** Windows Security, Event ID 1102
**Status:** Tested 2026‑12‑31

> Older guides map log clearing to T1070.001. MITRE has retired that identifier; the current one is **T1685.005**.

## What it looks for

Clearing the Security log is a classic way to destroy evidence after an intrusion. Windows records the act itself as a single Event **1102** ("the audit log was cleared"). Because this is almost never a normal event on a workstation, even one hit is worth attention.

## Search

```spl
index=* source="WinEventLog:Security" EventCode=1102
| table _time, host, Account_Name
```

## Test and result

Run **last**, after every other screenshot was saved, because it empties the Honeypot's own Security log. On the Honeypot, in an administrator PowerShell:

```powershell
wevtutil cl Security
```

**After** — one 1102 event on the Honeypot, cleared by `Administrator`:

![Log-cleared search showing one 1102 event](../screenshots/20-log-cleared-detection.png)

The useful lesson: the clear-event still reached Splunk. Because the forwarder had already shipped the logs off the box, clearing the local log did **not** remove the evidence from the SIEM — which is exactly why central logging matters.

## Tuning

None. On a quiet lab this search should normally return nothing at all.

## What it misses

- Other logs being cleared (System, Application, or a specific Sysmon channel).
- Logging being **disabled** rather than cleared, which produces different events (or none).
- An attacker who stops the forwarder first would keep the cleared events from reaching Splunk — worth monitoring the forwarder's own health separately.

## If this alert fires

1. Which host, and who (`Account_Name`) cleared it?
2. Was any maintenance expected on that host at that time?
3. Pivot to everything that account and host did in the minutes **before** the clear, using the copies already in Splunk.

[Back to the main project](../README.md)

# SOC Detection Lab — six detections in Splunk

Building on the same isolated VirtualBox lab used for the [Kerberoasting project](../kerberoasting/README.md), this section turns the lab into a small **detection engineering** exercise: six attack behaviours, each with a Splunk search, a safe test that generates the telemetry, and a screenshot of the result. One of them is also wired up as a scheduled **alert**.

> This section builds on the [Kerberoasting project](../kerberoasting/README.md) and reuses its lab. Read that one first.

> **Note on naming:** All host, domain and account names (`stuxnet.local`, `Honeypot`, `nanderson`, `svc_sql`, `Trinity`, `lab.user1`–`lab.user5`) are fictional lab values. They don't refer to any real organisation or person.

---

## Lab recap

Four machines on an isolated host-only network (`10.0.0.0/24`, no internet):

| Host | IP | Role |
|------|------|------|
| DC01 | 10.0.0.1 | Windows Server domain controller, `stuxnet.local` |
| Honeypot | 10.0.0.2 | Windows 11 domain workstation |
| Kali | 10.0.0.3 | Attacker (Impacket, Hashcat) |
| Host PC | 10.0.0.254 | Splunk Enterprise (indexer / search head) |

For this exercise, **Sysmon and the Splunk Universal Forwarder were added to the Honeypot** so its Security, System and Sysmon logs reach Splunk alongside DC01's.

![Both hosts reporting into Splunk](screenshots/02-both-hosts-in-splunk.png)

Audit policy on DC01 was set so the behaviours below are logged:

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
```

![Auditing enabled and five test users created on DC01](screenshots/03-dc01-auditing-and-test-users.png)

---

## The six detections

| # | Detection | Log source | MITRE ATT&CK | Status |
|---|-----------|-----------|--------------|--------|
| 1 | [Kerberoasting](detections/01-kerberoasting.md) | Security 4769 | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Tested 2026‑12‑31 |
| 2 | [Failed sign-ins across many accounts](detections/02-password-spray.md) | Security 4625 | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Tested 2026‑12‑31 |
| 3 | [Account added to a powerful group](detections/03-privileged-group-change.md) | Security 4728 / 4732 / 4756 | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | Tested 2026‑12‑31, with an alert |
| 4 | [Encoded PowerShell command](detections/04-encoded-powershell.md) | Sysmon 1 | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Tested 2026‑12‑31 |
| 5 | [Scheduled task created](detections/05-scheduled-task.md) | Sysmon 1 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Tested 2026‑12‑31 |
| 6 | [Security log cleared](detections/06-log-cleared.md) | Security 1102 | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | Tested 2026‑12‑31 |

Detections 4 and 5 run on **Sysmon** data from the Honeypot. Detection 3 is also saved as a scheduled Splunk alert — see [the alerting write-up](alerting.md), which includes a real debugging story.

---

## How each one was tested

Every detection followed the same honest method:

1. Run the search **before** the test and note the baseline (usually zero).
2. Run a **safe test** that generates the behaviour. The five new tests use ordinary Windows commands, not attack tooling.
3. Run the search **after** and screenshot the result, with the search and time range visible.

All of the Splunk searches below were run over the **last 24 hours** rather than a tight window, so the before/after counts include older lab activity as well as the test.

---

## What this demonstrates

- **Splunk** — writing, tuning and scheduling detection searches, and reading results critically.
- **Sysmon** — endpoint process telemetry (detections 4 and 5) forwarded from a workstation.
- **Windows security auditing** — turning on the right audit subcategories and knowing which Event IDs they produce.
- **MITRE ATT&CK** — mapping each detection to a technique.
- **Detection engineering judgement** — every detection lists what it *misses*, which matters more than the search itself.

## Ethics

Educational project. All testing was on systems I own, on an isolated network, against fictional accounts. Do not use these techniques on systems you do not have permission to test.

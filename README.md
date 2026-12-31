# Cybersecurity Home Lab

Hands-on security projects, built and documented in my own isolated lab. Each project has its own folder with the setup, the evidence and the limits of what it shows.

| Project | What it covers | Status |
|---------|----------------|--------|
| [Kerberoasting: attack and detection](kerberoasting/README.md) | Attacks a weak service account in Active Directory, finds the attack in Splunk, and recommends fixes | Complete, with follow-up tests listed |
| [AI-assisted web pentest with Strix](strix-juice-shop-lab/README.md) | Runs an open-source AI pentesting agent against a deliberately vulnerable web app and checks its findings by hand | In progress, no results yet |
| [SOC detection lab](soc-detection-lab/README.md) | Six Splunk detections (Security and Sysmon logs) across the attack lifecycle, each with a safe test and a screenshot, plus a working scheduled alert | Complete, all six tested |

## Skills and tools

| Skill or tool | How it is used here | Evidence |
|---------------|---------------------|----------|
| **Splunk** | Collected Windows logs, then wrote and filtered searches to find the attack | [Searches](kerberoasting/detections/kerberoast-detection.md), [result](kerberoasting/screenshots/05-splunk-kerberoast-detection.png) |
| **Sysmon** | Installed on the domain controller, with its events forwarded to Splunk | [Events in Splunk](kerberoasting/screenshots/02-dc01-logs-in-splunk.png) |
| **Kali Linux** | Ran the attack with Impacket and recovered the password with Hashcat | [Ticket request](kerberoasting/screenshots/03-kerberoast-getuserspns.png), [password recovery](kerberoasting/screenshots/04-kerberoast-crack.png) |
| **Active Directory** | Built a Windows domain with a deliberately weak service account | [Lab accounts](kerberoasting/screenshots/07-ad-lab-accounts.png) |
| **Security reporting** | Wrote up the finding, fixes, MITRE ATT&CK technique and Essential Eight mapping | [Report](kerberoasting/reports/kerberoast-pentest-report.md) |
| **LLM integration** | Connecting an AI model to a security agent running in Docker | *In progress* |
| **AI security testing tools** | Running Strix, an AI pentesting agent, and checking its findings by hand | *In progress* |

## Kerberoasting: attack and detection

A Windows domain, a Kali attacker and a Splunk server on an isolated network. An ordinary user account requests a service ticket, the weak password behind it is cracked offline in about 8 seconds, and the request is then found in the domain controller's logs.

![Splunk search showing the Kerberoasting request from the attacker's address](kerberoasting/screenshots/06-splunk-detection-filtered.png)

- [Project overview and evidence](kerberoasting/README.md)
- [Detection queries and their limits](kerberoasting/detections/kerberoast-detection.md)
- [Pentest-style report](kerberoasting/reports/kerberoast-pentest-report.md)

## AI-assisted web pentest with Strix

**In progress.** The plan is to run [Strix](https://github.com/UseStrix/strix) against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and check by hand what it reports. The [project page](strix-juice-shop-lab/README.md) describes the scope and method. Results will be added once the scan has been run.

## SOC detection lab

Six detections built and tested in Splunk on the same lab: Kerberoasting, password spraying, a privileged-group change (with a scheduled alert), an encoded PowerShell command, a scheduled-task creation, and a cleared Security log. Each has a Splunk search, a safe test, a screenshot, and an honest note on what it misses. Detections 4 and 5 use **Sysmon** process telemetry from the workstation.

- [SOC detection lab overview](soc-detection-lab/README.md)
- [The alerting write-up](soc-detection-lab/alerting.md) (includes a real debugging story)

## Ethics

Everything here is for education. All testing is limited to systems I own, and the target systems are fictional or deliberately vulnerable. Do not use these techniques on systems you do not have permission to test.

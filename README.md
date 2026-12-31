# Cybersecurity Home Lab

Hands-on security projects, built and documented in my own isolated lab. Each project has its own folder with the setup, the evidence and the limits of what it shows.

| Project | What it covers | Status |
|---------|----------------|--------|
| [Kerberoasting: attack and detection](kerberoasting/README.md) | Attacks a weak service account in Active Directory, finds the attack in Splunk, and recommends fixes | Complete, with follow-up tests listed |
| [AI-assisted web pentest with Strix](strix-juice-shop-lab/README.md) | Runs an open-source AI pentesting agent against a deliberately vulnerable web app and checks its findings by hand | In progress, no results yet |

## Kerberoasting: attack and detection

A Windows domain, a Kali attacker and a Splunk server on an isolated network. An ordinary user account requests a service ticket, the weak password behind it is cracked offline in about 8 seconds, and the request is then found in the domain controller's logs.

![Splunk search showing the Kerberoasting request from the attacker's address](kerberoasting/screenshots/06-splunk-detection-filtered.png)

- [Project overview and evidence](kerberoasting/README.md)
- [Detection queries and their limits](kerberoasting/detections/kerberoast-detection.md)
- [Pentest-style report](kerberoasting/reports/kerberoast-pentest-report.md)

**Skills shown:** Active Directory, Kerberos, Splunk searches, Windows event logs, MITRE ATT&CK mapping, report writing.

## AI-assisted web pentest with Strix

**In progress.** The plan is to run [Strix](https://github.com/UseStrix/strix) against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) and check by hand what it reports. The [project page](strix-juice-shop-lab/README.md) describes the scope and method. Results will be added once the scan has been run.

## Ethics

Everything here is for education. All testing is limited to systems I own, and the target systems are fictional or deliberately vulnerable. Do not use these techniques on systems you do not have permission to test.

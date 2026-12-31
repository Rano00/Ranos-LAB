# Detection: Kerberoasting (Windows Event 4769, RC4)

## What we are looking for

When any domain user requests a Kerberos service ticket (TGS), the domain controller logs **Event ID 4769 — "A Kerberos service ticket was requested."** Kerberoasting shows up as a `4769` where:

- `Ticket_Encryption_Type = 0x17` — RC4-HMAC. Modern domains negotiate AES (`0x12`), so RC4 tickets for service accounts are suspicious; attackers deliberately request RC4 because the resulting hash cracks faster.
- `Account_Name` is the account that made the request. It is usually a user, but it can be a computer account that an attacker controls.
- `Service_Name` is the targeted service account (not a computer account ending in `$`).
- `Client_Address` is where the request came from.

## Queries

### Baseline
```spl
index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

### Tuned
Tickets issued for computer accounts (`*$`) are filtered out. Their passwords are long and random, so they are poor cracking targets, and they caused the one unrelated match in this lab. The filter is on `Service_Name` so that requests *made by* a computer account are still seen:
```spl
index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 Service_Name!="*$"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

### Volume-based variant (one user, many services)
A single account requesting tickets for many distinct SPNs in a short window is a stronger signal than any one request. This query does not filter on encryption type, so it can also catch AES requests:
```spl
index=* source="WinEventLog:Security" EventCode=4769 Service_Name!="*$" Service_Name!="krbtgt"
| bucket _time span=10m
| stats dc(Service_Name) as distinct_services values(Service_Name) as services by _time, Account_Name, Client_Address
| where distinct_services >= 3
```

**Not tested yet.** The lab has only one account with an SPN, so this query cannot reach its threshold there. The value of 3 is a starting point, and normal users may exceed it on a real network.

## Known limits

- The baseline and tuned queries miss Kerberoasting that uses AES tickets (`0x11` or `0x12`).
- The volume query misses an attacker who requests one ticket at a time.
- The tuned filter was chosen from two events. The current `Service_Name` version was re-run in Splunk on 31 December 2026 — see the [SOC detection lab](../../soc-detection-lab/detections/01-kerberoasting.md) for that evidence.

## Turning it into an alert

These are the steps to follow. The alert has not been set up or tested in the lab yet.

1. Run the tuned query in **Search & Reporting**.
2. **Save As → Alert**.
3. Schedule it (e.g. every 5 minutes, over the last 5 minutes) or run it in real time.
4. Trigger when the number of results is greater than 0.
5. Action: add to Triggered Alerts / email / webhook.

## Field-name note

Field names (`Account_Name`, `Service_Name`, `Ticket_Encryption_Type`, `Client_Address`) come from Splunk's default parsing of `WinEventLog:Security`. If a deployment uses the Splunk Add-on for Microsoft Windows, the equivalent CIM fields are `user`, `service`, etc.

## MITRE ATT&CK

- **Tactic:** Credential Access (TA0006)
- **Technique:** [T1558.003 — Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)

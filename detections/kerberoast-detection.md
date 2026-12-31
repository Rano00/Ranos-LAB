# Detection: Kerberoasting (Windows Event 4769, RC4)

## What we are looking for

When any domain user requests a Kerberos service ticket (TGS), the domain controller logs **Event ID 4769 — "A Kerberos service ticket was requested."** Kerberoasting shows up as a `4769` where:

- `Ticket_Encryption_Type = 0x17` — RC4-HMAC. Modern domains negotiate AES (`0x12`), so RC4 requests from user accounts are suspicious; attackers deliberately request RC4 because the resulting hash cracks faster.
- `Account_Name` is a **user** account (not a computer account ending in `$`).
- `Service_Name` is the targeted service account.
- `Client_Address` is where the request came from.

## Queries

### Baseline
```spl
index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

### Tuned (production)
Computer accounts (`*$`) legitimately request RC4 tickets, so they are filtered out to cut false positives:
```spl
index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 Account_Name!="*$*"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

### Volume-based variant (one user, many services)
A single account requesting tickets for many distinct SPNs in a short window is a stronger signal than any one request:
```spl
index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 Account_Name!="*$*"
| bucket _time span=10m
| stats dc(Service_Name) as distinct_services values(Service_Name) as services by _time, Account_Name, Client_Address
| where distinct_services >= 3
```

## Turning it into an alert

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

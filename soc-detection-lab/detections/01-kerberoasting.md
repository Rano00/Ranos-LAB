[Back to the SOC lab](../README.md)

# Detection: Kerberoasting

**MITRE ATT&CK:** [T1558.003 — Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
**Log source:** Windows Security, Event ID 4769
**Status:** Tested 2026‑12‑31

## What it looks for

Any domain user can ask the domain controller for a service ticket (TGS) for an account that has a Service Principal Name (SPN), then crack that ticket offline to recover the account's password. The request is logged on the DC as **Event 4769**. A request encrypted with **RC4 (`Ticket_Encryption_Type = 0x17`)** is the signal, because attackers prefer RC4 for faster offline cracking. The filter `Service_Name!="*$"` drops tickets issued *for* computer accounts, whose long random passwords make them poor cracking targets.

## Search

```spl
index=* source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 Service_Name!="*$"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

## Test and result

This repeats the ticket request from the main [Kerberoasting project](../../kerberoasting/README.md), on Kali, without the offline cracking step:

```bash
impacket-GetUserSPNs -request -dc-ip 10.0.0.1 stuxnet.local/nanderson -outputfile kerberoast.hash
```

GetUserSPNs returned the SPN `MSSQLSvc/dc01.stuxnet.local:1433` for `svc_sql`.

![GetUserSPNs request on Kali returning the svc_sql SPN](../screenshots/18-kerberoast-getuserspns-rerun.png)

The Splunk search then showed the matching 4769 events — `svc_sql` requested with RC4 (`0x17`) from `nanderson@STUXNET.LOCAL` at `10.0.0.3` — with the computer-account noise filtered out:

![Splunk showing the Kerberoasting 4769 events for svc_sql](../screenshots/19-kerberoast-detection-tuned.png)

## Tuning

The `Service_Name!="*$"` filter removes the one unrelated match seen in this lab (a workstation requesting a ticket for its own computer account). The filter is on `Service_Name`, not on the requesting account, so an attacker who operates from a computer account is still caught.

> **Note:** The main Kerberoasting write-up says in a few places that this `Service_Name` version of the query "has not been re-run yet." It **was** re-run on 31 December 2026, and the screenshot above (`19-kerberoast-detection-tuned.png`) is that result. This supersedes those earlier notes.

## What it misses

Requests that use **AES** tickets (`0x11` / `0x12`) do not match, because the search keys on RC4. AES tickets are slower to crack but a weak password can still fall. A volume-based variant (one account requesting many distinct SPNs) catches AES too, at the cost of more false positives.

## If this alert fires

1. Is the requesting account (`Account_Name`) one that should be asking for this SPN?
2. Is the target service account privileged, and does it have a weak or old password?
3. Check `Client_Address` — is the request coming from an expected host?

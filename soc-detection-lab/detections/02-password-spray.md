[Back to the SOC lab](../README.md)

# Detection: Failed sign-ins across many accounts

**MITRE ATT&CK:** [T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
**Log source:** Windows Security, Event ID 4625
**Status:** Tested 2026‑12‑31

## What it looks for

One source failing to sign in to **several different accounts** in a short window looks like someone trying a common password against everyone, rather than a user mistyping their own password. Each failed sign-in is Event **4625**. The search groups failures by source address and counts how many distinct accounts each one hit.

## Search

```spl
index=* source="WinEventLog:Security" EventCode=4625
| eval target=mvindex(Account_Name,-1)
| where target!="-"
| stats count dc(target) as accounts values(target) as targets by host, Source_Network_Address
| where accounts >= 4
```

## Test and result

On the Honeypot, a failed sign-in was generated for each of the five lab users, using a wrong password each time:

```powershell
net use \\10.0.0.1\IPC$ /user:STUXNET\lab.user1 *
```

The IP address is used rather than the name `DC01`, so the attempt goes over NTLM and is logged as 4625 (using the name would use Kerberos and log 4771 instead).

**Before** — baseline search, no results:

![Password-spray search before the test, no results](../screenshots/04-failed-signins-before.png)

**Test** — five failed sign-ins on the Honeypot:

![Five failed net use attempts on the Honeypot](../screenshots/05-failed-signins-test.png)

**After** — one row, DC01, from `10.0.0.2`:

![Password-spray search after the test, one row](../screenshots/06-failed-signins-after.png)

## Tuning

The first run showed **6 accounts**, because some 4625 events carried a blank account name (`-`). Adding `| where target!="-"` removes those, leaving exactly the **5** lab users that were tested:

![Tuned search showing five accounts](../screenshots/07-failed-signins-tuned.png)

## What it misses

- A slow spray spread over hours stays under the per-run count.
- Kerberos pre-auth failures (Event 4771) are not covered by a 4625 search.
- Dropping blank-name events means a spray that produces no recorded account name would be hidden — a deliberate trade for far less noise.

## If this alert fires

1. Which `Source_Network_Address` is it, and is that host expected to authenticate at all?
2. How many distinct accounts, and were any attempts *successful* (Event 4624) from the same source just after?
3. Are any of the targeted accounts privileged?

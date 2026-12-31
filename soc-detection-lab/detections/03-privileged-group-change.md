[Back to the SOC lab](../README.md)

# Detection: Account added to a powerful group

**MITRE ATT&CK:** [T1098.007 — Account Manipulation: Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
**Log source:** Windows Security, Event IDs 4728 / 4732 / 4756
**Status:** Tested 2026‑12‑31 — also saved as an [alert](../alerting.md)

## What it looks for

Adding an account to a group like **Domain Admins** is a common way to gain or keep high privilege. Windows logs it as 4728 (global group), 4732 (local group) or 4756 (universal group). The search keeps only additions to sensitive groups.

## Search

```spl
index=* source="WinEventLog:Security" (EventCode=4728 OR EventCode=4732 OR EventCode=4756)
    Group_Name IN ("Domain Admins", "Enterprise Admins", "Administrators")
| eval changed_by=mvindex(Account_Name,0), member=mvindex(Account_Name,1)
| table _time, host, changed_by, member, Group_Name
```

## Test and result

On DC01, a lab user was added to Domain Admins and removed again straight away:

```powershell
Add-ADGroupMember "Domain Admins" -Members lab.user1
Remove-ADGroupMember "Domain Admins" -Members lab.user1 -Confirm:$false
```

**Before** — the search shows older rows from Windows and domain setup, a useful example of benign results to recognise:

![Group-change search before the test](../screenshots/08-group-change-before.png)

**After** — a new row shows `Administrator` adding `lab.user1` to `Domain Admins` on DC01:

![Group-change search after the test, new Domain Admins row](../screenshots/09-group-change-after.png)

## Tuning

No filtering was needed to catch the test. The pre-existing rows are genuine setup activity, not noise to remove — they are what "normal" looks like for this subcategory in a fresh lab.

## What it misses

- Sensitive groups that are not in the hard-coded list.
- The `member` field often shows `-`, so the search does not always name who was added; when it does not, open the event and resolve the member's Security ID.

## If this alert fires

1. Who is in `changed_by`, and are they authorised to change group membership?
2. Which account was added, and to which group?
3. Was it removed again quickly (as in this test), or does it persist?

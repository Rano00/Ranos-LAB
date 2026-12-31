[Back to the SOC lab](../README.md)

# Detection: Encoded PowerShell command

**MITRE ATT&CK:** [T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
**Log source:** Sysmon, Event ID 1 (process creation)
**Status:** Tested 2026‑12‑31

## What it looks for

Attackers often pass PowerShell a base64 **`-EncodedCommand`** so the real command does not appear in plain text. This is a "living off the land" behaviour: a trusted, signed Windows binary used in a suspicious way. The search looks at Sysmon process-creation events for `powershell.exe` or `pwsh.exe` whose command line uses an `-e` / `-enc` / `-encodedcommand` switch. Some admin tooling does this legitimately, so it warrants investigation rather than panic.

## Search

```spl
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s[-/]e(c|n[a-z]*)?\s"
| table _time, host, User, ParentImage, CommandLine
```

## Test and result

On the Honeypot, a harmless encoded command that only prints a line of text:

```powershell
$text = 'Write-Output "Detection test"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
powershell.exe -EncodedCommand $encoded
```

**Before** — no results:

![Encoded-PowerShell search before the test](../screenshots/10-encoded-powershell-before.png)

**Test** — the encoded command on the Honeypot:

![Encoded PowerShell command run on the Honeypot](../screenshots/11-encoded-powershell-test.png)

**After** — one row with `-EncodedCommand` in the command line, from the Honeypot:

![Encoded-PowerShell search after the test, one row](../screenshots/12-encoded-powershell-after.png)

## Tuning

None needed in this lab. The `User` column sometimes shows a `NOT_TRANSLATED` line above the real account; that is a benign Sysmon field-resolution quirk and can be ignored.

## What it misses

- Encoding done *inside* a script file rather than on the command line.
- A renamed copy of PowerShell (the search keys on the image name).

## If this alert fires

1. Decode the base64 (`[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("..."))`) and read what it actually does.
2. What is `ParentImage` — did a document or browser spawn PowerShell?
3. Is the `User` and host combination expected to run encoded commands?

[Back to all projects](../README.md)

# AI-assisted web pentest: Strix against OWASP Juice Shop

> **Status: in progress.** The scan has not been run yet, so this page contains the plan only. Results and screenshots will be added afterwards.

[Strix](https://github.com/UseStrix/strix) is an open-source AI pentesting agent. [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is a web app built with deliberate security flaws for practice. This project asks two questions: what does the agent report, and how much of it holds up when a person checks it?

## Scope and ethics

- **Target:** Juice Shop only, running locally in Docker and published on `127.0.0.1`.
- No other system is in scope.
- This is an educational project. The repo contains no exploit code.

## Planned setup

| Part | Plan |
|------|------|
| Target | OWASP Juice Shop in Docker |
| Agent | Strix, which runs its tools in a Docker sandbox |
| AI model | To be chosen |
| Scan mode | Quick |

This setup is separate from the [Kerberoasting lab](../kerberoasting/README.md), which has no internet access.

## Method

1. Start Juice Shop locally and confirm it is reachable only from the lab machine.
2. Run one quick Strix scan, recording the versions, duration and cost.
3. Check the reported findings by hand and mark each one as confirmed, not confirmed or not checked.
4. Explain one finding in detail: what it is, why it matters and how a developer would fix it.
5. Record what the agent did well, what it got wrong, and any setup problems.

Possible follow-ups are a comparison with a full manual test, and finding the agent's activity in Splunk.

## Limits

This will be one quick scan of one practice app. Juice Shop is well documented publicly, so the AI model may already know its flaws. The results will not show how Strix performs on real applications.

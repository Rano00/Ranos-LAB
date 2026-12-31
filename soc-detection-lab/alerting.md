[Back to the SOC lab](../README.md)

# Turning a detection into a scheduled alert

A search that someone has to remember to run is not a detection anyone would rely on. To show the next step, the [privileged group-change detection](detections/03-privileged-group-change.md) was saved as a scheduled Splunk **alert**.

## Settings

Saved with **Save As → Alert**, on a cron schedule:

| Setting | Value |
|---------|-------|
| Alert type | Scheduled, **Run on Cron Schedule** |
| Cron | `*/10 * * * *` (every 10 minutes) |
| Time range | intended `-12m@m` earliest to `-2m@m` latest (a 10‑minute slice, lagging 2 minutes so logs have time to arrive) |
| Trigger | Number of Results **is greater than 0** |
| Action | **Add to Triggered Alerts**, severity Medium |

![Alert settings](screenshots/16-group-alert-settings.png)

![Saved alert, enabled, no fired events yet](screenshots/17-group-alert-saved.png)

## A debugging story (the part worth reading)

The first time the group-change test was run with the alert enabled, **nothing fired**. Working through it was the most instructive part of the exercise:

1. **First guess — timing.** The add and remove ran back to back, so it was possible the group membership was gone before the 10‑minute search window ran. Plausible, but not the cause here.
2. **Checked how the alert was actually running.** The scheduler showed the alert executing on time but returning **0 results every run**.
3. **Checked the saved search body — the real cause.** The saved alert had kept the **scheduled-task** search (`schtasks.exe`) instead of the group-change query. Despite its title, it was looking for the wrong thing, so it could never match an `Add-ADGroupMember`.

**Fix:** edit the alert and replace the search string with the correct `EventCode=4728 OR 4732 OR 4756` query. After that, re-running the group test produced a fired alert:

![Triggered Alerts showing the alert fired, Medium severity](screenshots/21-triggered-alert.png)

## Takeaways

- A saved alert's **title can lie**; always confirm the saved search body is the query you think it is.
- When an alert does not fire, separate "did it run?" from "did it match?" — the scheduler log answers the first, the result count the second.
- For testing you can run the search ad hoc (the green button) or temporarily shorten the schedule, rather than waiting for the full cron interval.

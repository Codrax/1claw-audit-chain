# 1claw-audit-chain

Every event in your [1Claw](https://1claw.co) audit log is linked to the one before it with an HMAC-SHA256 hash, so nobody can quietly edit or delete history. Audit Chain checks that chain, then turns the log into something you can actually read: when things happen, who touched what, and what looks off.

![Overview](docs/screenshots/overview.png)

## What it does

- **Verifies the chain.** It asks 1Claw to verify the hash chain for the period you're looking at and shows a big ✔ *chain verified* or ✖ *chain BROKEN at event …* with how many events were checked. As a second opinion, if events carry their hash fields, the app also checks locally that each event's link matches the previous event's hash.
- **Heatmap** of activity by weekday and hour, in your local time.
- **Timeline:** one lane per agent or user, one dot per event, colored read / write / denied. Flagged events glow red. Hover a dot for details, or click it to jump to that event.
- **Flags what looks off:**
  - **burst:** 20+ reads in 10 s from one actor (e.g. a leaked key being drained)
  - **new IP:** an actor with history suddenly shows up from a new address (rated higher for agents)
  - **denied:** something tried to read what it isn't allowed to
  - **odd hours:** reads between 00:00 and 05:00. The same thing every night is grouped as "looks like a scheduled job" instead of nagging you
  - **changes:** deletes and key rotations
  - **stale secrets:** older than 90 days with no reads, so probably safe to rotate or delete

  The rules are adjustable in the sidebar.
- **Events browser:** search by action, actor, path or IP, show "only flagged" events, and see the raw JSON for any event.
- **Compliance report:** chain status, activity per actor and every finding, as Markdown. Save it or copy it into a ticket.
- **Wall-screen friendly:** refreshes every 30 s, and goes red if the chain ever breaks.

| | |
|---|---|
| ![Timeline](docs/screenshots/timeline.png) | ![Burst](docs/screenshots/burst.png) |
| Who touched what, when | 47 reads in 9 s from a new IP |
| ![Report](docs/screenshots/report.png) | ![Broken](docs/screenshots/broken.png) |
| Markdown compliance report | What tampering looks like |

![Light](docs/screenshots/light.png)

*(screenshots use a fake local 1Claw server with a week of made-up activity)*

## CLI (cron / CI)

```sh
audit-chain verify --days 7      # exit 0 valid, 2 broken
audit-chain findings --days 1    # exit 1 if anything is high severity
audit-chain report --days 30 > audit-november.md
```

For example, a nightly job that pages you if the chain breaks:

```sh
ONECLAW_API_KEY=1ck_... audit-chain verify --days 1 || curl -d "1Claw audit chain broken" ntfy.sh/my-alerts
```

## 1Claw endpoints it uses

| What | Endpoint |
|---|---|
| sign in | `POST /v1/auth/api-key-token` |
| verify the chain | `GET /v1/audit/verify?from=...` gives `chain_valid`, `events_verified`, `broken_at_event_id`, `scheme` |
| the log | `GET /v1/audit/events?from=...&limit=500&offset=...` (paged) |
| readable names | `GET /v1/agents`, `GET /v1/vaults`, `GET /v1/vaults/{id}/secrets` (metadata only) |

It never reads a secret value. Everything is computed locally from the events.

## Building

```sh
cargo build --release
```

Linux needs `libxkbcommon-dev libgl1-mesa-dev libwayland-dev` for the GUI.

```
src/
  analysis.rs  detectors, heatmap, link check, markdown report (unit tested)
  data.rs      one fetch of everything the views need
  cli.rs       verify / findings / report
  app.rs ui.rs  the GUI
  api.rs theme.rs  shared with the other 1claw-* apps
```

MIT licensed.

# Asks, Slack and notifications

## Ask: requests from outside

An **Ask** is a request to VIRCA from a person or a system, such as "find out why disk is full on web-03". Three entrances lead to one queue:

| Entrance | How |
|---|---|
| Web UI | the Ask page |
| Slack | `/virca ask <request>` |
| Webhook | `POST /api/hook/ask/<source>` with a per-source token (optional HMAC signature); replies `202` with a status URL |

### How an Ask runs

1. VIRCA Action Server (VSERV) stores the Ask and replies "received as #42" right away.
2. A **VPILOT** (VSERV hands the request to the next enabled VPILOT with a run token, and the Ask stays on that VPILOT until it ends; or an external agent claims it over the API) picks it up under the requester's own role, approval line and upper approver. VPILOT enforces daily and per-Ask token/USD budgets and checkpoints conversation state in its own database across `wait_ask` pauses.
3. The agent reads the Ask with `get_ask`, investigates, builds or runs what is needed, posts optional progress updates with `reply_ask`, pauses on approvals or deploys with `wait_ask`, and finishes with `complete_ask`.
4. The answer goes back to the source: the Slack thread, the callback URL or the Web UI.

If a run needs approval, the Ask pauses and shows who decides ("waiting for kim to approve ActionBook restart_worker v3 on app-02"). Once someone decides, VSERV runs it and posts the result to the same thread.

### Why this design

- The agent never holds credentials for Slack or other external systems; only VSERV talks to them.
- External text is handed over as data, and any change goes through approval, so a forged or replayed request cannot jump straight to a risky run.
- Intake and execution are separate, so a slow AI never blocks the sender.

## Slack (Chat)

Operators often prefer to stay in Slack. The **Chat** feature (Slack first, the name stays neutral) lets them receive approval cards and decide in the channel.

- **No Slack role.** A role says *what* someone may do; the channel is only *where*. Each person links their Slack account once (`/virca link <code>` from Account → Slack), and every button press is checked against their own role and approval line.
- **Mixed channels are fine.** Everybody sees the same buttons; the server decides at the moment of the press and explains a refusal only to that person.
- **Channels only narrow.** Each channel rule can limit which roles may decide there, cap the severity (for example, decide up to `major` in `#ops`, `critical` only on the web) or make the channel notify-only.
- Channel rules route `approvals`, `deploys`, `proposals` and `results`, filtered by group, host tag and minimum severity.
- Requests from Slack are verified with Slack's signature. Passwords, token issuing and secrets stay on the web.

VSERV must be reachable from Slack over public HTTPS (a reverse proxy or a tunnel). The setup guide walks through the Slack app manifest.

## Notifications

Things that happen inside VIRCA (**notification items**) are routed by **rules** to destinations.

| Item | Default severity |
|---|---|
| `run.failed`, `run.timeout` | warning |
| `run.recovered`, `run.canceled`, `run.succeeded` | info |
| `schedule.failed` (failed, overlapped, missed, approval expired, owner inactive, role exceeded) | warning |
| `approval.requested`, `approval.decided` | info |
| `deploy.requested`, `deploy.done`, `deploy.rejected` | info |
| `host.offline` / `host.online`, `host.new` | warning / info |
| `incident.opened`, `incident.handled` | from the incident |
| `security.locked`, `security.roles` | critical / warning |
| `notify.changed` (someone changed notification settings) | warning |

| Destination | Target |
|---|---|
| `slack` | a channel |
| `slack_dm` | a linked VIRCA user |
| `email` | a user or an address (SMTP) |
| `webhook` | a registered URL, signed with HMAC |
| `mcp` | a user's or token's inbox: the bell in the Web UI, `list_notification_feed` for an AI |

- **Permission-aware**: an item is only sent to people allowed to see it (security items need `users.manage`).
- **Some items cannot be silenced**: approval requests, security items and notification-setting changes. An AI changing notification rules is itself a notification.
- **Trial runs** (books labeled `test` or `experimental`) can be routed only to their author.
- Silences mute matching items for a period. Rules are versioned and can be reverted.

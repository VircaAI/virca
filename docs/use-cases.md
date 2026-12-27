# Use cases

## 1. An alert starts an AI investigation

**Setup:** a WhaTap or Alertmanager webhook points at `/api/hook/event/<source>`. An incident rule sends critical incidents to an AI agent with a read-only guide:

```yaml
- name: host-critical-ai
  when:
    severity: {at_least: critical}
    status: firing
  do:
    - notify: {}
    - ai:
        guide: >-
          Investigate read-only with inspect_host and the deployed functions.
          Decide whether the alert is real and what causes it. Change nothing.
          Finish with complete_incident.
```

**What happens:** a "CPU over 90%" alert arrives. Within a minute the incident is opened, the agent samples CPU and the process list, and posts this to the Slack thread:

> Unchanged. The CPU alert (94%) is not reproduced: two samples show 33% and 35%, load average 3.5 on 11 cores. Top consumers are system daemons; no application process is hot. Likely a transient spike. Recommendation: raise the alert duration to 10 minutes.

In our end-to-end test this took about 40 seconds from webhook to summary. Nothing on the host changed, and every host inspection and model call is in the audit log.

## 2. "Restart the stuck worker", from Slack

1. An operator types `/virca ask restart the order worker on app-02, it stopped consuming`.
2. The VPILOT checks the worker with read-only functions, then calls the `restart_worker` ActionBook (`major`).
3. `major` is above the no-approval limit, so VIRCA posts an approval card to `#ops` naming the decider: "waiting for kim to approve ActionBook restart_worker v3 on app-02".
4. Kim taps **Approve** in Slack. VIRCA Action Server (VSERV) runs it and posts the result in the same thread.

The operator could not approve their own request without `self.decide`. Slack only narrows what a person can do; it never grants more.

## 3. Nightly checks without a cron zoo

Create a schedule for a `disk_report` ActionBook on the `prod-web` group at `0 2 * * *`. A read-only book needs no approval; a riskier one is approved **once** at registration and bound to that exact content. If someone edits the book later, the schedule stops with `approval_expired` until it is approved again. Failures and skipped runs become notifications.

![Schedules page](images/schedules.png)

## 4. Onboarding a new server in minutes

1. Install VIRCA Action Agent (VGENT): `vgent/bin/virca.sh start --vserv SERVER:7800`, with SERVER the VSERV host's address.
2. In your AI tool: "set up the new host".
3. The AI calls `match_library`, which reads the process list and packages and names the software ("PostgreSQL behind Apache"), and asks what the server does for the business.
4. You confirm. The host joins its OS + business group (an existing one, or a new one such as `order-db-linux`, which brings base), and `install_library` adds the add-ons, opening a bundle of deploy requests.
5. An admin clicks **Deploy all**. The AI runs a read-only check to prove it works.

Add-ons ship for nginx, Apache, Kong, Tomcat/JVM, MySQL, PostgreSQL, Redis, Kafka, RabbitMQ, ZooKeeper, MinIO, Docker and Kubernetes nodes.

## 5. Letting the AI write new tools, safely

An operator asks for a check that does not exist yet ("list MySQL replication lag"). The AI writes the function file, validates it against the reference VSERV serves, and requests deployment. A supervisor reviews the diff and deploys it. From then on, every AI and person can use it, and it shows up in the function catalog with its severity.

## 6. A small DevOps team hands server work to developers

**Situation:** two DevOps engineers and twenty developers. DevOps cannot handle every small request, but SSH keys, passwords and server addresses must stay private. Developers already use Claude Code or Codex. Development servers should be entirely theirs; production stays with DevOps.

**Setup**

| Step | Where | What |
|---|---|---|
| 1 | Action Groups | Keep development and production hosts in separate action groups, e.g. `dev-api`, `dev-web` and `prod-api`, `prod-db`. |
| 2 | Host Functions | DevOps deploys the functions developers may use: logs, status, restart, cache flush, deploy checks. Arguments are typed (paths only under `basedir`), and each function has a severity. |
| 3 | Users | Each developer gets an account with the `operator` role; their upper approver is a DevOps engineer. |
| 4 | Admin → Approvals setup → Approval lines | Add a group policy "Development servers" with the development action groups and one rule: severity up to `major`, result **Start right away**. Keep the common rules as they are. |
| 5 | Each developer | Account → My AI tokens: create an operator token and add it to Claude Code or Codex. |

**What happens**

- **No credentials leave DevOps.** Servers run VGENT, which connects out to VSERV. Developers never get a server account; their AI works only through VIRCA's tools and only with the deployed functions. Revoking a token ends access at once.
- **Development servers are self-service.** "Restart the API on dev-api-02" runs immediately: the restart is `major`, the host is in a development group, and that group policy lets it start. Audit records the run and the policy that allowed it.
- **Production stays reviewed.** The same restart on `prod-api-01` is outside the group policy, so it goes to the developer's upper approver as an approval card in Slack. A DevOps engineer taps **Approve**, and the result appears in the same thread.
- **Dangerous work never skips review.** Anything `critical` (deleting data, restoring a database) needs approval everywhere, including development.
- **Missing tools become requests, not workarounds.** When a developer's AI needs something that is not deployed, it files a function request. DevOps reviews and deploys it once, and every developer can use it from then on.


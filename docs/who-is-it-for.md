# Who VIRCA is for

VIRCA fits one situation above all: **you want an AI to do work on your servers, but you cannot simply hand it a shell.** The bigger the environment, the more of VIRCA you use, but the starting point is the same.

The profiles below go from the smallest setup to the largest.

## 1. The solo operator

**Setup:** one to three VPS or cloud VMs (web, database), a founder or a side project. Already uses Claude Code.

**Today:** giving Claude SSH access and asking it to "clean up the disk" feels risky, and afterwards nobody knows which commands ran.

**With VIRCA:** one VIRCA Action Server (VSERV), which can live on one of the servers, and a VIRCA Action Agent (VGENT) on each. The library installs read-only checks in minutes. Read-only checks and `minor` actions run at once (the default no-approval limit); with no group policy that starts runs right away, you approve anything above it yourself (`self.decide`).

**Uses:** Getting started, Ask, run history.
**Gets:** AI help without a root shell, and a record of everything that ran.

## 2. A startup of three to five developers

**Setup:** about ten cloud VMs, no dedicated operations engineer, developers take turns on call, Slack for everything.

**Today:** at 3 a.m. whoever is on call SSHes in and fixes things their own way. What was done lives only in a Slack thread.

**With VIRCA:** everyone gets an operator token for their own AI, and the lead is the supervisor. Requests come in as `/virca ask` in Slack and approvals are a button in the same channel. Fixes that work become ActionBooks.

**Uses:** Slack (Chat and Ask), approval lines, ActionBooks.
**Gets:** the same procedure for the same problem, with the decider's name on record.

## 3. A small DevOps team that hands work to developers

**Setup:** a few DevOps engineers and many developers. Simple server work should go to the developers, but server credentials must stay private. Development servers should be entirely theirs; production stays with DevOps.

**Today:** DevOps is the bottleneck for every restart and log request, or credentials get shared.

**With VIRCA:** developers never receive server accounts; their Claude Code or Codex works through an operator token and only the functions DevOps deployed. A **group policy** lets runs on the development action groups start right away (up to major), while production follows the approval line to DevOps.

**Uses:** Host Functions, group policies, Slack approvals, function requests.
**Gets:** self-service development servers, reviewed production, no credentials handed out.
See [use case 6](use-cases.md#6-a-small-devops-team-hands-server-work-to-developers).

## 4. A small operations team that already has monitoring

**Setup:** 30 to 100 servers, WhaTap or Prometheus already in place, one to three people in operations.

**Today:** alert fatigue, and the runbooks live in a wiki: text that people follow by hand over SSH, each a little differently, and that goes stale.

**With VIRCA:** runbooks become **code**. Each recurring alert has an ActionBook: the same steps every time, calling only deployed functions, versioned and reviewed, with results recorded per step. When an alert arrives, the on-call person or their AI runs that runbook by name from Slack, the Web UI or MCP, and, unless a group policy starts it right away, anything above the no-approval limit (`minor` by default) follows the approval line. For alerts with no runbook yet, an incident rule can start a read-only AI investigation, and the AI turns what it learned into a new runbook for review. Running a runbook automatically from an incident rule is an option, not the starting point.

**Uses:** ActionBooks as runbooks, event sources and incident rules, the AI agent, handoff.
**Gets:** runbooks that run the same way every time, and a record of every run.

## 5. A regulated organisation

**Setup:** finance, public sector or healthcare; more than 100 servers; separate operations, DBA and security teams; external SaaS is restricted.

**Today:** AI is attractive, but every action must show who approved it and what ran, and data cannot leave the building.

**With VIRCA:** self-hosted, so VIRCA itself keeps its data inside. What leaves is up to you: point VPILOT console → AI settings at a model served inside your network (or turn AI off in Settings → VPILOT instances), check for older shared `llm.*` settings, and keep the MCP clients your people use inside your rules too ([what is sent](security-model.md#data-sent-to-an-ai-model-provider)). Approval lines with several stages (an AI supervisor, then a person), group policies per environment or team, signed runs and an audit log of every change, written best effort, so monitor it for write errors ([audit log](security-model.md#audit-log)).

**Uses:** approval lines, group policies, roles and decision ceilings, audit.
**Gets:** AI automation with a record of who requested, approved and ran each change.

## 6. A managed service provider

**Setup:** operates servers for several customers; engineers work across customers.

**Today:** scripts and procedures are scattered per customer, and knowledge leaves with the people.

**With VIRCA:** an action group per customer environment, shared standard ActionBooks, customer approvers in their own group policies, scheduled checks and reports.

**Uses:** action groups, the library, group policies, schedules.
**Gets:** operations knowledge kept as ActionBooks, not in people's heads.

## When VIRCA is not the right tool

- You want servers to converge to a declared state: that is configuration management (Ansible, Terraform).
- You are looking for monitoring: VIRCA receives alerts from your monitoring, it does not collect metrics.
- No AI is involved: VIRCA works for people alone too, but half of its value is in making AI safe to use.

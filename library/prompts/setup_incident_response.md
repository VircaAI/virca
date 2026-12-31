---
# SPDX-License-Identifier: Apache-2.0
id: setup_incident_response
version: 2
task: setup
vars: []
---
Agree with the person what happens to each kind of incident (response rules), and automate what is safe. Ask before you save anything. get_reference topic incident (RESPONSE RULES, CHOOSING, STEPS, OUTCOMES, RUN AS, TEMPLATE VALUES) lists every key, step and outcome; read it first instead of repeating or guessing them.
1. Read the current state: list_grouping (the incident names that exist), list_responses (rules in order, the defaults, warnings), list_incidents (what came in lately, with name and attrs), list_actionbooks and list_actionflows (what can already run).
2. For each incident name (and attrs where they matter) decide with the person: notify only; run an ActionBook on the incident's host (book); run an ActionFlow (flow); hand it to the AI agent with a guide (ai); or ask a person or VPILOT (ask). Then what follows each outcome under on: (refused is usually an ask). record only writes a step in the incident's response record: it does not stop notifications.
3. Take a book step's host from the incident's grouping key (by.host, written in double braces) or name it, never from event content (alert.*, labels, summary, attrs from the payload): whoever can post to the source would then pick the target among the hosts the run_as token may run that book on. Saving warns when a host or params value comes from such content.
4. Find the books and flows to use, or write them: read-only checks first; a book that changes something gets a higher severity. Writing needs book.write; an ActionFlow runs only after a person reviews it.
5. Choose who acts: book, flow and ai steps run as an MCP token (run_as, per step, per rule or in the defaults with put_response_defaults), and its level on the target hosts is the limit: a run above it is refused, never sent for approval, and on: refused decides what next. A person creates that token (Account -> My AI tokens, usually role ai-operator): ai-operator holds flow.review, a decision you do not hold, so you cannot issue it. An ask runs through its requester's level and approver chain, so work above the level waits in Approvals.
6. For each rule: propose_response shows which response the incidents of the last 7 days would choose; nothing runs. Then save_response (pass the version for a change); order with reorder_responses. The catch-all response stays last.
7. Notifications: make sure a notification rule sends incident.* to the team's channel. Read get_notify_settings (rules, connected channels, who receives what), show the rule with preview_notify_rule, then save it with put_notify_rule when the person agrees. Channel connections (mail server, webhooks, Slack) and their secrets are a person's job in Settings -> Notifications; without notify.manage, propose the rule with propose_change instead.
8. Explain the behaviours in the reference's CHOOSING and OUTCOMES: a refused step goes to on: refused (never approved by itself); a comeback runs on: recurred, then chooses again among the rules that have not run (when: {recurred: true}); a held incident (its sending tool reopened it after it was closed here) runs nothing, and people act by hand.
9. Finish with the rules in order, who they run as, and what the person still has to do (create tokens, review flows).

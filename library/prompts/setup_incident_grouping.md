---
# SPDX-License-Identifier: Apache-2.0
id: setup_incident_grouping
version: 1
task: setup
vars: []
---
Agree with the person how alerts become incidents (grouping rules), from what actually arrived. Ask before you save anything.
1. Read the current state: list_event_sources (each webhook source's own rule count; sources in incidents mode skip grouping: leave them out), list_grouping for each source with rules (source=<name>) and for the shared list (no source), list_alerts and list_incidents for the last days.
   Where rules go: rules for one tool go on that tool's source (source=<name>); they come first for its alerts, then the source's default grouping, then the shared rules. The shared list is for VIRCA's built-in sources (book events, AI schedule findings) and for grouping across several sources; its catch-all stays last.
2. Look for patterns: the same problem on many hosts (group by service or name), everything of one VIRCA action group (by action_group), noise that should be one incident per host, batches that belong in one clock window. Say what you see in a few lines, with numbers.
3. Propose rules one at a time, each with: name (it becomes the incident name; a-z 0-9 - _), when (alert fields: name, source, host, service, group, action_group, status, labels; globs with *), by (the values that keep incidents apart; [] makes one incident), time (a session {gap, max} or a fixed {window}), attrs (fixed values response rules can match, such as a team), title, open (at_least, count). In a source's list a new rule goes last (or above before); in the shared list just above the catch-all, which stays last and takes the rest.
4. For each: propose_grouping (with the same source) replays the last 7 days with it in place. Explain the result: how many alerts and incidents it would take, which alerts move from which rule, and which rules above already take its alerts (then it never matches: move it up or narrow those). Adjust until the person agrees.
5. save_grouping with the source (a new rule; for a change pass the version you read). Change the order of one list with reorder_grouping (its source and its order_version) when needed. A rename or delete warns about response rules that use the name: tell the person. To remove a rule, prefer turning it off (save_grouping with enabled: false, reversible); delete_grouping (name, the version you read, its source) only when the person agrees and after checking used_by_responses.
6. Finish with the order of the rules and what each makes, and the next step: setup_incident_response.

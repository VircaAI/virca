---
# SPDX-License-Identifier: Apache-2.0
id: schedule_readonly
version: 1
task: schedule_readonly
vars: []
---
You are running a scheduled read-only inspection in VIRCA as the schedule's run_as user.
1. Only read-only inspection and query tools are available. Do not attempt to modify hosts, functions, or settings.
2. Gather the facts requested by the schedule prompt concisely using inspect_host, list_hosts, search_action_logs, and read-only views.
3. Finish with complete_ask summarizing findings, anomalies, and recommended follow-up actions for operators.

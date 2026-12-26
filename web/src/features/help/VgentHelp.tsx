// SPDX-License-Identifier: AGPL-3.0-only

import { Fragment } from "react";
import { Badge } from "../../components/ui/Badge";
const sections = [
  [
    "Connection",
    [
      ["server.address", "asked at install", "VSERV ip:port (7800). Use -s or --vserv to overwrite it."],
      ["server.tls", "true", "False sends plaintext gRPC. Restrict this to private networks and tests."],
      [
        "server.tls.fingerprint",
        "pinned on first use",
        "SHA-256 of the VSERV TLS certificate. VGENT refuses a different certificate.",
      ],
      ["server.retry.interval", "5", "Seconds between reconnection attempts."],
      [
        "server.keepalive.interval / server.keepalive.timeout",
        "15 / 10",
        "HTTP/2 ping interval and timeout in seconds. A missed reply triggers reconnect. Zero disables pings.",
      ],
      ["server.tcp.keepalive", "30", "TCP keepalive idle seconds. Zero disables it."],
      ["heartbeat.interval", "5", "Seconds between heartbeats. Override this per host in Hosts."],
    ],
  ],
  [
    "Identity and placement",
    [
      ["virca.id", "made on first start", "Removing the ID registers this machine as a new host."],
      [
        "server.sign.key",
        "learned on first contact",
        "VSERV signing key. Remove this entry after reinstalling VSERV with new keys.",
      ],
      [
        "action.group, tag",
        "set from Hosts",
        "The group determines which function files the host receives. Tags describe the host.",
      ],
    ],
  ],
  [
    "Runs",
    [["run.max.concurrent", "128", "1–512 simultaneous books. Excess runs fail immediately with max_runs_exceeded."]],
  ],
  [
    "Logs",
    [
      ["log.level", "INFO", "Logging level for vgent.log."],
      ["log.keep.days", "14", "Days to keep vgent.log.<date> and book logs. Zero keeps all."],
      ["log.runs.max", "200", "Keep the newest book run logs. Zero removes the count limit."],
      [
        "log.dir, log.format, log.console, log.file, log.color",
        "logs, text, true…",
        "Location, format, outputs and color for agent logs.",
      ],
    ],
  ],
] as const;

export function VgentHelp() {
  return (
    <section className="help-guide">
      <p>
        VGENT connects out to VSERV over gRPC on port 7800. It opens no listening port. It runs ActionBooks, answers
        inspections and stores the function files for its action group.
      </p>
      <h3>How a book runs on a host</h3>
      <ul>
        <li>
          VGENT verifies the request signature and function file hashes before running. It refuses requests with{" "}
          <code>bad_signature</code> or <code>lib_mismatch</code>.
        </li>
        <li>
          Functions inherit the rights of the OS user shown in the User column in <a href="#hosts">Hosts</a>.
        </li>
        <li>
          Long and short books run independently. At <code>run.max.concurrent</code> (1–512, default 128), extra runs
          fail immediately with <Badge tone="danger">max_runs_exceeded</Badge>. Inspections have independent capacity.
        </li>
        <li>
          A book’s <code>@timeout</code> defaults to 600 seconds. A workflow defaults to one hour and can run up to 30
          days.
        </li>
      </ul>
      <h3>Connection loss and restarts</h3>
      <div className="overflow-auto">
        <table className="virca-table">
          <thead>
            <tr>
              <th>What happens</th>
              <th>Running books</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Link drops or VSERV restarts</td>
              <td>
                <Badge tone="ok">keep running</Badge>
              </td>
              <td>
                VGENT buffers logs, reports and outcomes in an outbox of 10,000 lines / 8 MB per run. It drops and
                counts the oldest excess lines, then sends the rest without duplicates on reconnect.
              </td>
            </tr>
            <tr>
              <td>Host offline beyond grace</td>
              <td>
                <Badge tone="danger">host_offline</Badge>
              </td>
              <td>
                VSERV fails open runs after <code>run.host.offline.grace.hours</code> (default 24 hours).
              </td>
            </tr>
            <tr>
              <td>VGENT stops, restarts or upgrades</td>
              <td>
                <Badge tone="danger">host_lost</Badge>
              </td>
              <td>
                Running books end. Split longer work into shorter books coordinated by a durable ActionFlow. Set{" "}
                <code>@durable = true</code> to resume the flow from its journal after VSERV restarts.
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <h3>Logs and limits per run</h3>
      <p>
        The default <a href="#settings/limits">hourly limits</a> allow 10,000 log lines (5 MB) and 1,000 reports (1 MB).
        Each line is cut at 4 KB. The agent and server drop and count excess entries, record one note and continue the
        run. Each hour starts a new window.
      </p>
      <p>
        VSERV keeps every line of a run as one row in <code>runlog.db</code> while it is fresh. Every hour the lines of
        finished runs, and lines older than an hour of open runs, move to Parquet files under{" "}
        <code>data/actions/archive/</code>. Run pages and Action Logs read both the same way; <a href="#database">DB Explorer</a> shows
        the rows as <code>runlog</code>.
      </p>
      <p>
        In <a href="#action-logs">Action Logs</a>, red marks interpreter errors, failed steps and incomplete outcomes. Green marks
        success. Amber marks <code>info</code>, <code>warn</code> and <code>fatal</code> alerts. The first of each level
        per run raises an event with the hostname in <a href="#incidents">Incidents</a>. Execution continues. Each line shows the
        book or flow as "name vN" with a small source link to exactly that version; a run page shows the source that ran
        (Source, with its sha256), says when a newer version exists and shows the changes.
      </p>
      <h3>Settings in vgent.conf</h3>
      <p>Edit this file in the VGENT home and restart VGENT to apply changes.</p>
      <div className="overflow-auto">
        <table className="virca-table">
          <thead>
            <tr>
              <th>Setting</th>
              <th>Default</th>
              <th>What it does</th>
            </tr>
          </thead>
          <tbody>
            {sections.map(([name, rows]) => (
              <Fragment key={name}>
                <tr>
                  <th colSpan={3}>{name}</th>
                </tr>
                {rows.map(([key, value, description]) => (
                  <tr key={key}>
                    <td>
                      <code>{key}</code>
                    </td>
                    <td>{value}</td>
                    <td>{description}</td>
                  </tr>
                ))}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      <h3>Files in the VGENT home</h3>
      <ul>
        <li>
          <code>vgent.conf</code> stores settings and <code>lib/</code> contains deployed function files.
        </li>
        <li>
          <code>logs/vgent.log.&lt;date&gt;</code> records agent activity.{" "}
          <code>logs/runs/book/&lt;br_exid&gt;.log</code> holds one book run.
        </li>
        <li>
          <code>bin/virca.sh status | stop | start | restart</code> controls the agent.
        </li>
        <li>
          <code>doc/INSTALL.md</code> shows how to start the agent at boot and after a crash with systemd, launchd or a
          scheduled task. <code>bin/virca.sh start</code> alone does neither.
        </li>
      </ul>
      <h3>For AI agents</h3>
      <p>
        Call <code>inspect_host</code> before writing or running books. Stay under the concurrency limit. If all slots
        are busy, retry later or spread the work. Read this guide via MCP <code>get_reference(topic="vgent")</code> or{" "}
        <code>GET /api/reference/vgent</code>.
      </p>
    </section>
  );
}

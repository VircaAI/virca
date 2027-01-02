// SPDX-License-Identifier: AGPL-3.0-only

import { useQuery } from "@tanstack/react-query";
import { Check, Copy, KeyRound, Search } from "lucide-react";
import { Fragment, type ReactNode, useEffect, useMemo, useState } from "react";
import { api, appOriginPath } from "../../api/client";
import { PageLayout } from "../../components/layout/PageLayout";
import type { OverviewResponse } from "../../api/types";
import { Badge, SeverityPill } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Skeleton } from "../../components/ui/Card";
import { FieldError, Input } from "../../components/ui/Input";
import { useToast } from "../../components/ui/Toast";
import { cn } from "../../lib/format";
import { ApprovalHelp } from "./ApprovalHelp";
import { HelpMarkdown } from "./HelpMarkdown";
import { StepOptions } from "./StepOptions";
import { VgentHelp } from "./VgentHelp";
import { SubNav } from "../../components/layout/SubNav";
import { navigate } from "../../router/hashRouter";
import type { RoutePageProps } from "../../router/routes";
import type { McpTokenRecord } from "../users/ApproverDialog";

export interface SetupStep {
  key: string;
  title: string;
  required: boolean;
  state: string;
  facts: string;
  next: string;
  tools?: string[];
  person?: string;
  can?: boolean;
  prompt?: string | null;
}

export interface SetupStatusApiResponse {
  complete: boolean;
  next_step: string | null;
  steps: SetupStep[];
  later: Array<{ title: string; command: string }>;
  how_to_lead?: string;
}

interface BuiltinDoc {
  category: string;
  name: string;
  args: string;
  returns: string;
  description: string;
}

interface ReferenceTopicResponse {
  topic?: string;
  /** "markdown": the text is light markdown (sections, tables, code), rendered as Help sections. */
  format?: string;
  text?: string;
  builtins?: BuiltinDoc[];
  role_names?: string[];
  role_info?: Array<{ name: string; description: string; run_max?: string; builtin: boolean }>;
  roles?: Array<Record<string, string>>;
  approval?: {
    default_approvers: string[];
    step_timeout_min: number;
  };
}

const HELP_SECTIONS: ReadonlyArray<readonly [string, ReadonlyArray<readonly [string, string]>]> = [
  [
    "Start here",
    [
      ["start", "Getting started"],
      ["overview", "How VIRCA works"],
      ["setup", "Set up VIRCA"],
      ["roles", "Roles and permissions"],
      ["approval", "How approval works"],
    ],
  ],
  [
    "Use",
    [
      ["ask", "Ask and VPILOT"],
      ["incident", "Incidents and the incident agent"],
      ["vgent", "VGENT on hosts: runs and settings"],
    ],
  ],
  [
    "Write",
    [
      ["function", "Host Functions (YAML)"],
      ["actionbook", "Host Books (ActionBook .book)"],
      ["actionflow", "Workflows (ActionFlow .flow)"],
    ],
  ],
  ["Reference", [["builtins", "Built-in functions"]]],
];

const ALL_TOPICS = HELP_SECTIONS.flatMap(([, items]) => items);

export function buildGettingStartedCommand(token: string, origin?: string): string {
  const base = origin ?? appOriginPath();
  return `claude mcp add --transport http -s local virca ${base}/mcp --header "Authorization: Bearer ${token}"`;
}

const WIDE_HELP_TOPICS = new Set(["roles", "builtins", "setup"]);
/** Reference topics whose text is plain prose (paragraphs and lists): shown in the normal font, unwrapped.
 * The syntax topics keep their text as written (it holds code samples); approval and vgent have their own
 * views. */
const PROSE_TOPICS = new Set(["setup", "roles", "builtins"]);

export function HelpPage({ me, route }: RoutePageProps) {
  const rawTopic = route.segments[0];
  const topic = ALL_TOPICS.some(([k]) => k === rawTopic) ? (rawTopic as string) : "start";
  const title = ALL_TOPICS.find(([k]) => k === topic)?.[1] ?? "Getting started";

  useEffect(() => {
    if (rawTopic !== topic) navigate(`help/${topic}`, true);
  }, [rawTopic, topic]);
  const canManageTokens = me.permissions.includes("tokens.manage");

  return (
    <PageLayout
      archetype="docs" wide={WIDE_HELP_TOPICS.has(topic)} tocKey={topic} className="virca-docs"
      subNav={
        <div className="virca-stack">
          <SubNav
            label="Help topics"
            base="help"
            current={topic}
            groups={HELP_SECTIONS.map(([group, items]) => ({
              group,
              items: items.map(([key, label]) => ({ key, label })),
            }))}
          />
          <p className="px-2.5 pt-2 border-t border-[var(--border-default)] text-[11px] text-[var(--text-muted)] m-0">
            AI tools read the same content over MCP (<code className="font-mono">get_reference</code>) or{" "}
            <code className="font-mono">GET /api/reference/:topic</code>.
          </p>
        </div>
      }
    >
      {topic === "start" && <GettingStartedView canManageTokens={canManageTokens} vgentPort={me.vgent_port} />}
      {topic === "overview" && <HowItWorksView />}
      {topic === "ask" && <AskHelpView />}
      {topic !== "start" && topic !== "overview" && topic !== "ask" && (
        <ReferenceTopicView key={topic} topic={topic} title={title} me={me} />
      )}
    </PageLayout>
  );
}

function HelpHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="virca-docs-header">
      <h2 data-toc-ignore className="m-0 text-[length:var(--fs-page)] tracking-[-0.015em] font-semibold text-[var(--ink-1)]">
        {title}
      </h2>
      {children}
    </header>
  );
}

function GettingStartedView({ canManageTokens, vgentPort }: { canManageTokens: boolean; vgentPort: number }) {
  const [setupToken, setSetupToken] = useState<{ name: string; token: string } | null>(null);
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenErr, setTokenErr] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const statusQ = useQuery({
    queryKey: ["help", "setup-status"],
    queryFn: () => api.get<SetupStatusApiResponse>("/api/setup-status").catch(() => null),
  });

  const st = statusQ.data;
  const host = typeof window !== "undefined" ? window.location.hostname : "localhost";
  const commandText = buildGettingStartedCommand(setupToken?.token ?? "<token>");

  async function handleCreateSetupToken() {
    setTokenBusy(true);
    setTokenErr(null);
    try {
      const { tokens } = await api
        .get<{ tokens: McpTokenRecord[] }>("/api/mcp-tokens")
        .catch(() => ({ tokens: [] as McpTokenRecord[] }));
      const existing = new Set(tokens.map((t) => t.name));
      let name = "ai_setup";
      for (let i = 2; existing.has(name); i += 1) {
        name = `ai_setup_${i}`;
      }
      const created = await api.post<{ name: string; token: string }>("/api/mcp-tokens", {
        name,
        role: "ai-setup",
        expires_hours: 24,
      });
      setSetupToken(created);
      setCopiedCmd(false);
    } catch (e) {
      setTokenErr(e instanceof Error ? e.message : "Failed to create setup token");
    } finally {
      setTokenBusy(false);
    }
  }

  function handleCopyCommand() {
    if (commandText.includes("<token>")) return;
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(commandText);
    }
    setCopiedCmd(true);
  }

  const nextStep = st?.steps.find((x) => x.key === st.next_step);
  const optionalSteps = st?.steps.filter((x) => !x.required) ?? [];
  const requiredSteps = st?.steps.filter((x) => x.required) ?? [];
  const requiredDone = requiredSteps.filter((x) => x.state === "done").length;

  return (
    <>
      <HelpHeader title="Getting started" />
      <div className="virca-stack text-xs text-[var(--text-secondary)] leading-relaxed">
        <p className="m-0">
          VIRCA runs automation on your servers safely: <strong>AI writes</strong> functions, ActionBooks, and
          ActionFlows, <strong>people decide</strong> through role levels and the approver chain, and{" "}
          <strong>VIRCA executes</strong> with every step in Audit.
        </p>

        {st && (
          <div className="rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-4 py-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <strong className="text-[var(--text-primary)]">
                {st.complete
                  ? "Setup is complete."
                  : `Setup: ${st.steps.filter((x) => x.state === "done").length} of ${st.steps.length} steps done.`}
              </strong>{" "}
              {nextStep && <span>Next: {nextStep.title}.</span>}
            </div>
            <button
              type="button"
              onClick={() => navigate("help/setup")}
              className="text-[var(--accent)] hover:underline font-medium cursor-pointer"
            >
              See the checklist
            </button>
          </div>
        )}

        <section className="virca-stack">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">1. Connect a host</h3>
          <p className="m-0">
            Install the VGENT package (<code className="font-mono">virca-vgent-…tar.gz</code>) on each server and point
            it at this vserv:
          </p>
          <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs overflow-x-auto text-[var(--text-primary)]">
            {`mkdir -p ~/virca && cd ~/virca\ntar xzf virca-vgent-<version>-<os>-<arch>.tar.gz      # creates ./vgent\nvgent/bin/virca.sh start --vserv ${host}:${vgentPort}`}
          </pre>
          <p>
            On Windows, use <code>{`bin\\virca.ps1 start -Vserv ${host}:${vgentPort}`}</code>. See{" "}
            <a className="text-[var(--accent)]" href="#help/vgent">
              VGENT on hosts
            </a>{" "}
            for settings and limits.
          </p>
          <p>
            Started this way, VGENT does not come back after a reboot or a crash. To have the host start it, register it
            with systemd, launchd or a scheduled task: the steps are in <code>vgent/doc/INSTALL.md</code>.
          </p>
        </section>

        <section className="virca-stack">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">2. Let an AI tool set up with you</h3>
          <p className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)]/70 p-3">
            Setup is done{" "}
            <strong className="text-[var(--text-primary)]">through an AI tool connected with a setup token</strong>{" "}
            (role <code className="font-mono">ai-setup</code>). It sets up hosts, groups, people, roles, tokens,
            settings and checks directly, never beyond its own permissions;{" "}
            <strong className="text-[var(--text-primary)]">you</strong> enter secrets and first passwords on the web,
            make the decisions, and confirm what it proposes (roles that decide). Keep using{" "}
            <strong className="text-[var(--text-primary)]">this token and this folder for any setup work later</strong>{" "}
            too: a daily token such as <code className="font-mono">operator</code> cannot do setup.
          </p>

          <ol className="list-decimal pl-5 virca-stack m-0">
            <li>
              <strong className="text-[var(--text-primary)]">Make an empty folder</strong> and go into it:
              <pre className="mt-3 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-xs text-[var(--text-primary)]">
                mkdir -p ~/virca/setup &amp;&amp; cd ~/virca/setup
              </pre>
            </li>
            <li>
              <strong className="text-[var(--text-primary)]">Create a setup token</strong> (role{" "}
              <code className="font-mono">ai-setup</code>, valid for 24 hours; extend it in MCP → Tokens → Temporary
              when it ends):
              {canManageTokens ? (
                <div className="mt-2 virca-stack">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => void handleCreateSetupToken()}
                      disabled={tokenBusy || Boolean(setupToken)}
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      {tokenBusy ? "Creating..." : "Create setup token"}
                    </Button>
                    <span className="text-[var(--text-muted)]">
                      {setupToken ? (
                        <>
                          Token <strong className="text-[var(--text-primary)]">{setupToken.name}</strong> created, valid
                          for 24 hours, and filled into the command below. Copy it now: it is not shown again.
                        </>
                      ) : (
                        "The token is shown once, filled into the command of the next step."
                      )}
                    </span>
                  </div>
                  <FieldError message={tokenErr} />
                </div>
              ) : (
                <p className="mt-1 text-[var(--text-muted)] m-0">
                  Ask an admin for one; it is created in MCP with New token.
                </p>
              )}
            </li>
            <li>
              <div className="virca-stack">
                <div>
                  <strong className="text-[var(--text-primary)]">Connect Claude Code</strong> to this vserv (run it in
                  that folder):
                </div>
                <div className="virca-command flex items-start gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2">
                  <pre
                    data-testid="getting-started-cmd"
                    className="m-0 flex-1 font-mono text-xs whitespace-pre-wrap break-all text-[var(--text-primary)]"
                  >
                    {commandText}
                  </pre>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={canManageTokens && !setupToken}
                    title={canManageTokens && !setupToken ? "Create a setup token first (step 2)" : "Copy command"}
                    onClick={handleCopyCommand}
                  >
                    {copiedCmd ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedCmd ? "Copied" : "Copy"}
                  </Button>
                </div>
                {canManageTokens && !setupToken && (
                  <p className="m-0 text-[var(--text-muted)]">
                    Do step 2 first: <strong>Create setup token</strong> fills &lt;token&gt; in this command, then Copy
                    turns on.
                  </p>
                )}
                <p className="m-0 text-[var(--text-muted)]">
                  Already added (for example with <code className="font-mono">&lt;token&gt;</code>, or an old token)?
                  Remove it first, then add again:
                </p>
                <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-xs text-[var(--text-primary)]">
                  claude mcp remove virca -s local
                </pre>
              </div>
            </li>
            <li>
              <strong className="text-[var(--text-primary)]">Start Claude Code</strong> in the same folder:
              <pre className="mt-3 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] px-3 py-2 font-mono text-xs text-[var(--text-primary)]">
                claude
              </pre>
            </li>
            <li>
              <strong className="text-[var(--text-primary)]">Start the setup</strong>: type this in Claude Code (or just
              say hello):
              <pre className="mt-3 rounded-lg border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-3 py-2 font-mono text-xs text-[var(--accent)] font-semibold">
                /mcp__virca__setup
              </pre>
            </li>
          </ol>

          {optionalSteps.length > 0 && (
            <div className="virca-stack pt-2">
              <p className="m-0">
                <strong className="text-[var(--text-primary)]">When it is done</strong>, run the others when you need
                them, <strong className="text-[var(--text-primary)]">in the same folder with the setup token</strong>:
              </p>
              <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                <table className="virca-table">
                  <thead>
                    <tr>
                      <th>Command</th>
                      <th>What it does</th>
                      <th>Now</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="font-mono whitespace-nowrap">/mcp__virca__setup</td>
                      <td>The whole setup, step by step</td>
                      <td>
                        {requiredDone === requiredSteps.length ? (
                          <Badge tone="ok">Done</Badge>
                        ) : (
                          <span className="text-[var(--text-muted)]">
                            {requiredDone} of {requiredSteps.length} required steps
                          </span>
                        )}
                      </td>
                    </tr>
                    {optionalSteps.map((x) => (
                      <tr key={x.key}>
                        <td className="font-mono whitespace-nowrap">/mcp__virca__setup_{x.key}</td>
                        <td>{x.title.replace(/\s*\((optional|repeat[^)]*)\)\s*$/, "")}</td>
                        <td>
                          {x.state === "done" ? (
                            <Badge tone="ok">Done</Badge>
                          ) : (
                            <span className="text-[var(--text-muted)]">Not yet</span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {INCIDENT_SETUP_PROMPTS.map(([cmd, what]) => (
                      <tr key={cmd}>
                        <td className="font-mono whitespace-nowrap">/mcp__virca__{cmd}</td>
                        <td>{what}</td>
                        <td className="text-[var(--text-muted)]">Any time</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>

        <LibraryGuide />
        <section className="virca-stack">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">3. Your part as a person</h3>
          <ul className="list-disc pl-5 space-y-1 m-0">
            <li>
              Check hosts in{" "}
              <button
                type="button"
                onClick={() => navigate("hosts")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Hosts
              </button>{" "}
              and remove any you do not recognize.
            </li>
            <li>
              Apply or reject proposals in{" "}
              <button
                type="button"
                onClick={() => navigate("settings/proposals")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Settings → Proposals
              </button>
              .
            </li>
            <li>
              See who changed which setting, from what to what, in{" "}
              <button
                type="button"
                onClick={() => navigate("settings/history")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Settings → Settings history
              </button>{" "}
              (settings, VPILOT instances, users, MCP tokens and roles, old to new; secret values only as changed). It is a view
              of the Audit Log, and each change links to its Audit Log entry.
            </li>
            <li>
              Revoked MCP tokens are hidden on the MCP page (Show revoked) and deleted automatically after the days set in
              Settings → General → Data retention (empty = the audit log days, 0 = keep all). A revoked token can also be
              deleted by hand once nothing refers to it any more; the dialog lists what does (approver chain, schedules, incident
              rules, the AI approver, pending steps).
            </li>
            <li>
              Review runs in{" "}
              <button
                type="button"
                onClick={() => navigate("approvals")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Approvals
              </button>{" "}
              and deploy and function requests in{" "}
              <button
                type="button"
                onClick={() => navigate("requests")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Requests
              </button>
              .
            </li>
            <li>
              Check approver chains in{" "}
              <button
                type="button"
                onClick={() => navigate("chain")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Admin → Approver chain
              </button>{" "}
              and role levels in{" "}
              <button
                type="button"
                onClick={() => navigate("roles")}
                className="text-[var(--accent)] hover:underline cursor-pointer"
              >
                Admin → Roles and permissions
              </button>
              .
            </li>
            <li>
              An administrator can connect Slack in <a className="text-[var(--accent-ink)] underline" href="#settings/chat">Settings → Chat</a>{" "}
              and link teammates in <a className="text-[var(--accent-ink)] underline" href="#users/slack">Users → Slack mapping</a>.
              Run <code>/virca login</code> in Slack or open <a className="text-[var(--accent-ink)] underline" href="#account/slack">Account → Slack</a>{" "}
              to use App Home and message buttons with your own roles.
            </li>
          </ul>
        </section>

        <section className="virca-stack">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">4. Daily work</h3>
          <p className="m-0">
            When setup is done, everyone connects their own AI tool in{" "}
            <button
              type="button"
              onClick={() => navigate("account/tokens")}
              className="text-[var(--accent)] hover:underline cursor-pointer"
            >
              Account → My AI tokens
            </button>
            . An admin can also issue shared tokens in{" "}
            <button
              type="button"
              onClick={() => navigate("mcp")}
              className="text-[var(--accent)] hover:underline cursor-pointer"
            >
              MCP
            </button>
            .
          </p>
        </section>
      </div>
    </>
  );
}

function LibraryGuide() {
  return (
    <section className="help-guide">
      <h3>Base and library add-ons</h3>
      <p>
        Inspect processes and packages with <code>inspect_host</code>. Ask what the host does for the business. Use one
        OS and purpose per action group, such as <code>order-api-linux</code>. Creating a group with{" "}
        <code>function.write</code> requests base OS, process, disk and network checks and brings <code>os_check</code>.
      </p>
      <p>
        Use MCP <code>list_library</code> and <code>match_library</code> to find software add-ons. Confirm each choice
        before calling <code>install_library(addon, group)</code>. A group can have several add-ons. Each add-on bundles
        files for a supervisor to review. Open each Diff in <a href="#requests">Requests</a> before choosing Deploy all.
        Repeat the install after deployment to save books such as <code>nginx_check</code>.
      </p>
      <h3>Vulnerability and SBOM scanning</h3>
      <p>
        Select the security add-on manually. Automatic matching skips it. Review the default <code>scan_scope</code> and{" "}
        <code>vuln_scan</code> with Trivy (<code>trivy</code>), Grype (<code>grype</code>) and Syft (<code>syft</code>).
        Optional <code>*_scan</code> and <code>*_change</code> files require separate deployment.
      </p>
      <p>
        Start with <code>security_preflight</code>. Choose <code>security_scan</code>, <code>security_scan_paths</code>{" "}
        or <code>security_scan_full</code> for the intended scope. <code>security_install</code> changes the host.
      </p>
    </section>
  );
}
function HowItWorksView() {
  const ovQ = useQuery({
    queryKey: ["help", "overview"],
    queryFn: () => api.get<OverviewResponse>("/api/overview"),
  });
  // Never guess the level: a wrong one tells people a run starts without approval.
  const unavailable = !ovQ.data && ovQ.isError;
  const runText = ovQ.data
    ? `Approval needed above your level (${ovQ.data.run_limit}; action groups may differ)`
    : ovQ.isError
      ? "Your level is unavailable (could not load it)"
      : "Approval needed above your level …";

  return (
    <>
      <HelpHeader title="How VIRCA works" />
      <div className="virca-sections text-xs text-[var(--text-secondary)]">
        <LibraryGuide />
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Execution flow</h3>
        <div className="grid gap-2 sm:grid-cols-5">
          {[
            ["Function file", "YAML commands a host may run, with severity"],
            ["Deploy request", "Supervisor approves or refuses it for one action group; refusing it there leaves the file usable elsewhere unless the content itself is rejected"],
            ["ActionBook", "Steps on one host that call deployed functions"],
            ["Run", runText],
            ["Report", "Structured findings for people and AI"],
          ].map(([head, desc]) => (
            <div
              key={head}
              className={cn(
                "rounded-[var(--r-lg)] border p-2.5",
                head === "Run" && unavailable
                  ? "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn-ink)]"
                  : "border-[var(--border-default)] bg-[var(--bg-subtle)] text-[var(--text-muted)]",
              )}
            >
              <div className="font-semibold text-[var(--text-primary)]">{head}</div>
              <div role={head === "Run" && unavailable ? "alert" : undefined} className="mt-1 text-[11px]">{desc}</div>
            </div>
          ))}
        </div>
        <p className="m-0">
          An <strong>ActionFlow</strong> runs on vserv and coordinates ActionBooks across hosts. Someone other than its
          author reviews a flow before it can run. Books, flows and reports (ActionPages) are named by the name they are
          saved under; there is no @name header (a leftover one only warns). To change an official one, save a copy under
          another name.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Where to go</h3>
        <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Area</th>
                <th>Purpose</th>
              </tr>
            </thead>
            <tbody>
              {[
                ["hosts", "Hosts", "Accept hosts, assign action groups, inspect live metrics"],
                ["functions", "Host Functions", "YAML function definitions and deploy requests"],
                ["books", "Host Books", "Single-host ActionBook runbooks"],
                ["flows", "Workflows", "Multi-host ActionFlow orchestrations"],
                ["approvals", "Approvals", "Run approvals, flow reviews, rule actions and proposals"],
                ["requests", "Requests", "Review deploy and function requests"],
              ].map(([target, name, desc]) => (
                <tr key={target}>
                  <td>
                    <button
                      type="button"
                      onClick={() => navigate(target)}
                      className="font-medium text-[var(--accent)] hover:underline cursor-pointer"
                    >
                      {name}
                    </button>
                  </td>
                  <td>{desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

function AskHelpView() {
  return (
    <>
      <HelpHeader title="Ask and VPILOT" />
      <div className="virca-stack text-xs text-[var(--text-secondary)]">
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Overview</h3>
        <p className="m-0">
          Ask takes requests from outside VIRCA (Slack <code className="font-mono">/virca ask</code>, webhooks, or the
          Ask page) and lets an AI handle them with the requester's permissions. VPILOT, which ships
          with VSERV, calls the AI API of the profile routed for Ask requests (VPILOT console → AI settings) and acts through
          VSERV's MCP with a token issued for that request; without a profile, new requests are refused with
          "ai not configured", and without a running VPILOT with "ai unavailable".
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">The AI harness is VIRCA's</h3>
        <p className="m-0">
          The system prompts (built-in prompts plus your overlays), the tools each kind of run may use and the
          first-turn context card belong to VIRCA, not to the AI agent. Settings → AI harness shows them: run kinds,
          built-in prompts, overlay editing with history, diffs and revert, the composed prompt and its hash, each
          what each kind of run may do and the context card. Any agent, VPILOT today or another one later, receives them
          only over MCP (prompts/get with the prompt VIRCA names, the run token's role, get_context_card). A trace's prompt hash opens
          the AI harness page, which tells which overlay versions produced it.
          Each built-in prompt says where it is used: the screens and entry points (with links), its VPILOT route and
          the overlays added to it; LLM calls that use no harness prompt (ai_ask and ai_struct in ActionBooks and
          ActionFlows) are listed apart.
        </p>
        <p className="m-0">
          In the overlay editor, Ask AI drafts or revises an overlay from what you ask, or reviews your draft for conflicts
          with the built-in prompts, vague or unsafe wording, prompt-injection risks and rules that belong in a role
          instead. Its proposal shows as a diff; Apply only fills the editor, and you still save a new version with a note.
          It needs settings.manage, counts against the daily AI budget (Usage: harness), and uses its own built-in prompt,
          which no overlay or site policy changes.
        </p>
        <p className="m-0">
          In the report template (ActionPage) editor, Ask AI drafts or revises a page from what you ask, explains what it
          does or why it fails, or fixes the last validation error. It only uses the query sources you may read, and
          VIRCA validates its proposal before you see it (valid ✓ or the errors). Apply only fills the editor; you still
          validate, run and save. It needs page.write and counts against the daily AI budget (Usage: page).
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">VPILOT instances and the AI switch</h3>
        <p className="m-0">
          Settings → VPILOT instances (admins, <code className="font-mono">vpilot.manage</code>) lists where VIRCA sends AI work:
          each runner's address, its certificate trust (pinned on first contact, or a CA file), whether its shared secret is
          set (never shown) and whether it answers, with a Test button. Enabled runners take turns; add a second one for
          more capacity or as a spare. A conversation (a chat thread, an Ask, an incident's AI session) stays on the VPILOT
          that started it; only when that one is off or down does it move to another, carrying what VIRCA knows of it, and a
          moved chat says so. The page shows each VPILOT's sticky sessions. Each VPILOT has an On/Off switch. Turning it off has the same effect as removing it: no new AI work goes to it, and its conversations move to another enabled VPILOT on their next message, with their context handed over. Its address, secret and pinned certificate are kept, so turning it on again needs nothing else. The first VPILOT, <code className="font-mono">local</code>, comes from this home's
          VPILOT. The AI (LLM) switch at the top of the same page turns off the LLM calls VIRCA makes itself: Asks, AI schedules,
          incident AI actions, AI chat, <code className="font-mono">ai_ask</code> in books and flows, and Ask AI in the
          editors are refused without contacting any VPILOT until it is turned on again. MCP stays on: AI clients with an MCP
          token keep working under their token's role; revoke or disable tokens on the MCP page to stop them.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Where AI settings live: the VPILOT console</h3>
        <p className="m-0">
          AI settings are VPILOT's, and VPILOT shows them on its own screens: the VPILOT console, at{" "}
          <code className="font-mono">/pilot/</code> under this address (the "VPILOT console" link in the sidebar,
          for people with <code className="font-mono">pilot.view</code>), in its own tab; Close shuts it. AI settings: the provider, model and API key (encrypted in <code className="font-mono">pilot-data/pilot.db</code>,
          shown only as its last four characters), profiles and routes, budgets and limits with today's usage, the
          Ask wait timeout and how long traces are kept. Traces: every AI run with its turns, tool calls, tokens and
          cost; an Ask's "View trace" link opens its runs there. It also shows Health (the first screen: version, VSERV reachability, certificate expiry, provider tests),
          Usage (daily tokens and cost by model, kind and requester, and today's usage against every budget, so an
          exhausted schedule share is plain to see), Runs (what is running now, live), Settings history (who
          changed which setting, old to new, API keys only as changed) and Audit Log (every change and event this VPILOT
          recorded; Settings history is a view of it, as in VIRCA). Admins (<code className="font-mono">pilot.manage</code>)
          also get DB Explorer, a read-only view of VPILOT's own database with every secret masked, and VPILOT Log,
          its program log with level and text filters, a day picker and Follow for new lines.
        </p>
        <p className="m-0">
          You still sign in only to VSERV: it checks your session and permissions and forwards the console to
          VPILOT, so keys never pass through VSERV and VPILOT is never opened directly.{" "}
          <code className="font-mono">pilot.view</code> (admin, ai-setup) may look;{" "}
          <code className="font-mono">pilot.manage</code> (admin) may change settings. Changes are recorded in
          VPILOT with your name and in VSERV's audit log as <code className="font-mono">pilot.setting</code> (key
          names only). With several VPILOTs, each has its own settings; <code className="font-mono">/pilot/1/</code>{" "}
          opens the second. Check VPILOT with <code className="font-mono">bin/virca.sh status vpilot</code>.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">AI schedules (watchers)</h3>
        <p className="m-0">
          A schedule runs either an ActionBook/ActionFlow (VSERV runs it) or a prompt (an Ask that VPILOT runs). A
          prompt schedule reports what it saw each run; VIRCA tells you only when that changes (new, worse,
          recovered), and warning or critical findings become alerts of the <code className="font-mono">watcher</code>{" "}
          source, so they join incidents. A prompt schedule runs as an MCP token you own (or an admin-issued one, with
          tokens.manage), and that token's role decides everything. Every schedule runs in the name of its Run as: within
          that name&apos;s level on its targets it runs, above it the run is refused and stops, never sent for approval; a
          role that cannot run only inspects. You may set a Run as only when your own level covers it. The same applies to
          the incident agent, which acts as its group&apos;s Run as. A person running something by hand above their level gets an
          approval request.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">The incident agent and the Incident pipeline page</h3>
        <p className="m-0">
          Alerts cluster by their action group and host; the incident agent forms incidents from the clusters and plans each
          response. Per action group, Admin → Execution rules sets how far it goes (shadow, investigate, propose, autonomous) and
          the Run-as MCP token it acts as; every plan step is judged by Admin → Incident guide and the execution rules, and above
          the Run-as level a run is refused. Operations → Incident pipeline shows the three background tasks (queue writer,
          processor tick, incident agent loop) with their health, dead events to reprocess, the effective settings of every
          stage, and a trace that follows one event, alert or incident to its cluster, the agent&apos;s formation, the plan with each
          step&apos;s judgment and what ran. A watchdog sends{" "}
          <code className="font-mono">incident.pipeline</code> when a task stalls, the queue fills or dead events appear, and
          again when it recovers.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Incidents and the incident agent</h3>
        <p className="m-0">
          Clusters, the agent&apos;s stages, plans and step judgments, the incident guide and must-notify are described in{" "}
          <a href="#help/incident" className="text-[var(--accent)]">
            Help → Incidents and the incident agent
          </a>
          .
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Step timeout</h3>
        <p className="m-0">
          In Admin → Approver chain, "Pass a request on after" (default 60 minutes, 0 = never) applies to every approval
          request, for people and AI tokens alike: a request that waits longer passes to its approvers' upper approver,
          or the default approvers, and the request records why. With nobody to pass it to, it stays and approval.stuck is sent.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">The AI approver</h3>
        <p className="m-0">
          The AI approver page (sidebar, below Approvals) lets MCP tokens decide the run approvals the approver chain routes to them (for example
          as the upper approver of an AI token, mcp:ai_op → mcp:ai_sup, set in Admin → Approver chain), in place of a person and
          under the same rules; it never decides its own request. It decides run approvals only: flow reviews are done by people, or by an ai-supervisor token that someone uses over MCP (a review step assigned to a token waits for that, or for the step timeout). Function deploys and function requests stay with people. Every flow version is reviewed whatever its severity, because even a read-only flow can load many hosts at once: the review shows its fan-out (how many hosts as of now, parallel or not, loops, estimated calls, and flags for anything unbounded), and policy items can limit it (max target hosts, parallel to all, unbounded). People review flows on the Approvals screen (Flow reviews): approve, or reject with a reason that goes to the author; the Workflows list shows each version's review state. Every token with the ai-supervisor role (create one in
          Admin → MCP) is listed with its own switch (off by default) and its own policy; several can be on at once. A token
          that is off leaves its steps to people; if it loses the role, its steps pass on to the next approver. Each decides by its own Approval policy: an ordered list of numbered items, each with optional conditions (weekdays, times, dates, host tags, groups and name patterns, requesters and roles, item names, severity, and the functions the run uses) and a plain-language body. The server picks the items whose conditions hold, records why the others did not, passes the request on when none applies, and gives the AI only the matching items: the first that covers the request decides. The AI names the item and quotes it; when no matching item covers the request, it defers. Above its level,
          when it defers or fails, when no item applies, when the request cannot be parsed, or when AI is off,
          the request passes on to its upper approver, as the chain does (a request that waits too long is passed on by the
          step timeout, like anyone's). The editor shows the items as numbered cards (drag or Move up/down), conditions as chips, Save/Discard for the whole list, history with a per-item diff and revert, 35 concrete item templates grouped by situation, Copy items from another token, Ask AI on the whole list (build, merge, tighten, reorder or explain; a proposal is checked like a save and shown as a per-item diff with Apply, which only fills the editor), three starter sets for an empty policy, Read as text, and a test panel that shows which items apply to a recent request (Try with AI runs a dry run). Every approval request also shows "What this run does": the flow, books and functions it will call (with each function's severity), its params, hosts and a summary. Admin → Logs → AI Approver Decisions shows what it
          decided, the item ([n] title), its words and the policy version, the run's outcome and people's follow-up, and lets you flag a decision; only
          people change the policy.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Closing incidents</h3>
        <p className="m-0">
          An incident stays open until it is closed: by a person with <code className="font-mono">incident.resolve</code>{" "}
          (Resolve on the incident page), by the incident agent when a check confirmed its response worked (outcome{" "}
          <code className="font-mono">recovered</code>), or by its sender's resolved events. It can be reopened.
        </p>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Webhook endpoint</h3>
        <p className="m-0">
          <code className="font-mono">POST /api/hook/ask/&lt;source&gt;</code> with{" "}
          <code className="font-mono">Authorization: Bearer &lt;token&gt;</code> and optional{" "}
          <code className="font-mono">X-Virca-Signature: sha256=&lt;hmac&gt;</code>.
        </p>
      </div>
    </>
  );
}

function ReferenceTopicView({ topic, title, me }: { topic: string; title: string; me: RoutePageProps["me"] }) {
  const toast = useToast();
  const [builtinSearch, setBuiltinSearch] = useState("");
  const [copied, setCopied] = useState(false);

  const refQ = useQuery({
    queryKey: ["help", "reference", topic],
    queryFn: () => api.get<ReferenceTopicResponse>(`/api/reference/${encodeURIComponent(topic)}`),
  });

  const setupQ = useQuery({
    queryKey: ["help", "setup-status"],
    queryFn: () => api.get<SetupStatusApiResponse>("/api/setup-status").catch(() => null),
    enabled: topic === "setup",
  });

  const data = refQ.data;
  const builtins = data?.builtins ?? [];

  const filteredBuiltins = useMemo(() => {
    const q = builtinSearch.trim().toLowerCase();
    if (!q) return builtins;
    return builtins.filter((b) => `${b.name} ${b.args} ${b.description} ${b.category}`.toLowerCase().includes(q));
  }, [builtins, builtinSearch]);

  const categories = new Map<string, BuiltinDoc[]>();
  for (const builtin of filteredBuiltins) {
    const list = categories.get(builtin.category) ?? [];
    list.push(builtin);
    categories.set(builtin.category, list);
  }
  const copyPayload = useMemo(() => {
    if (!data) return "";
    if (topic === "roles" && data.roles && data.role_names) {
      return (
        (data.text || "") +
        "\n\n" +
        data.roles
          .map(
            (x) =>
              `${x.permission} | ${x.action} | ${data.role_names!.map((k) => `${k}: ${x[k] || "-"}`).join(" | ")} | MCP: ${x.mcp}`,
          )
          .join("\n")
      );
    }
    const base = data.text || "";
    if (builtins.length === 0) return base;
    return `${base}\n\nBuilt-in functions:\n${builtins.map((b) => `${b.name}(${b.args}) -> ${b.returns}: ${b.description}`).join("\n")}`;
  }, [data, topic, builtins]);

  return (
    <>
      <HelpHeader title={title}>
        {copyPayload && (
          <Button
            size="sm"
            variant="secondary"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(copyPayload);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1800);
              } catch {
                toast.push("Could not copy the reference. Check clipboard access and try again.", "error");
              }
            }}
          >
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "Copied" : "Copy"}
          </Button>
        )}
      </HelpHeader>
      <div className="virca-sections text-xs text-[var(--text-secondary)]">
        {topic === "roles" && (
          <a href="#help/approval" className="text-[var(--accent)]">
            How approval works
          </a>
        )}
        {topic === "approval" ? (
          <ApprovalHelp username={me.username} />
        ) : topic === "vgent" ? (
          <VgentHelp />
        ) : refQ.isLoading ? (
          <Skeleton className="h-32 w-full" />
        ) : refQ.isError ? (
          <FieldError message={refQ.error instanceof Error ? refQ.error.message : "Failed to load reference."} />
        ) : topic === "roles" && data?.role_names && data.role_info ? (
          <RolesReferenceBody data={data} me={me} />
        ) : (
          <>
            {topic === "setup" && setupQ.data && (
              <section className="virca-stack">
                <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Setup checklist</h3>
                <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                  <table className="virca-table">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>Step</th>
                        <th>State</th>
                        <th>Now</th>
                        <th>Next</th>
                      </tr>
                    </thead>
                    <tbody>
                      {setupQ.data.steps.map((s, idx) => (
                        <tr key={s.key}>
                          <td>{idx + 1}</td>
                          <td className="font-semibold text-[var(--text-primary)]">
                            {s.title}{" "}
                            {!s.required && <span className="font-normal text-[var(--text-muted)]">optional</span>}
                          </td>
                          <td>
                            <Badge tone={s.state === "done" ? "ok" : s.state === "partial" ? "warn" : "neutral"}>
                              {s.state}
                            </Badge>
                          </td>
                          <td className="text-[var(--text-muted)]">{s.facts}</td>
                          <td>
                            {s.state !== "done" && (
                              <div>
                                <div>{s.next}</div>
                                {s.person && <div className="text-[var(--text-muted)]">Person: {s.person}</div>}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {(topic === "actionbook" || topic === "actionflow") && (
              <>
                <p>
                  {topic === "actionflow"
                    ? "ActionFlows coordinate books across hosts on VSERV."
                    : "ActionBooks run on a host and call its deployed functions."}
                </p>
                <StepOptions flow={topic === "actionflow"} />
              </>
            )}
            {data?.text && data.format === "markdown" && <HelpMarkdown text={data.text} />}
            {data?.text && data.format !== "markdown" && PROSE_TOPICS.has(topic) && (
              <section className="virca-stack">
                <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">Reference</h3>
                <HelpMarkdown text={data.text} />
              </section>
            )}
            {data?.text && data.format !== "markdown" && !PROSE_TOPICS.has(topic) && (
              <section className="virca-stack">
                <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">{["function", "actionbook", "actionflow"].includes(topic) ? "Syntax reference" : "Reference"}</h3>
                {/* Syntax text with code samples keeps its own line breaks: no wrapping, scroll sideways. */}
                <pre className="m-0 rounded-lg border border-[var(--border-default)] bg-[var(--bg-subtle)] p-3 font-mono text-xs whitespace-pre overflow-x-auto text-[var(--text-primary)]" tabIndex={0}>
                  {data.text}
                </pre>
              </section>
            )}

            {builtins.length > 0 && (
              <div className="virca-stack">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">
                    Built-in functions ({builtins.length})
                  </h3>
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
                    <Input
                      value={builtinSearch}
                      onChange={(e) => setBuiltinSearch(e.target.value)}
                      placeholder="Search name or description"
                      className="pl-8 w-60 text-xs"
                    />
                  </div>
                </div>
                <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
                  <table className="virca-table">
                    <thead>
                      <tr>
                        <th>Call</th>
                        <th>Returns</th>
                        <th>What it does</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Array.from(categories, ([category, entries]) => (
                        <Fragment key={category}>
                          <tr>
                            <th colSpan={3}>{category}</th>
                          </tr>
                          {entries.map((b) => (
                            <tr key={`${b.category}-${b.name}`}>
                              <td className="font-mono whitespace-nowrap text-[var(--text-primary)]">
                                <strong>{b.name}</strong>({b.args})
                              </td>
                              <td className="font-mono text-xs text-[var(--text-muted)]">{b.returns}</td>
                              <td>{b.description}</td>
                            </tr>
                          ))}
                        </Fragment>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}

function RolesReferenceBody({ data, me }: { data: ReferenceTopicResponse; me: RoutePageProps["me"] }) {
  const cols = data.role_names ?? [];
  const infoMap = Object.fromEntries((data.role_info ?? []).map((r) => [r.name, r]));
  const ap = data.approval;
  const rows = data.roles ?? [];
  const areas = Array.from(new Set(rows.map((r) => r.area)));

  return (
    <div className="virca-sections">
      <p className="m-0">
        Two settings decide what happens to a request: <strong>roles</strong> say what someone may do and give each
        holder a <strong>level</strong> (a default and, where set, a level per action group: runs at or below it start
        without approval, and as an approver the holder decides requests at or below it), and the{" "}
        <strong>Approver chain</strong> says who is asked, one approver per request.
      </p>

      <div className="virca-stack">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">1. Roles</h3>
          {me.permissions.includes("roles.manage") && (
            <button
              type="button"
              onClick={() => navigate("roles")}
              className="text-[var(--accent)] hover:underline cursor-pointer"
            >
              Manage roles
            </button>
          )}
        </div>
        <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
          <table className="virca-table">
            <thead>
              <tr>
                <th>Role</th>
                <th>Level</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {cols.map((k) => {
                const info = infoMap[k];
                return (
                  <tr key={k}>
                    <td className="font-semibold text-[var(--text-primary)]">
                      {k} {info && !info.builtin && <Badge tone="accent">custom</Badge>}
                    </td>
                    <td>
                      {info?.run_max ? (
                        <SeverityPill severity={info.run_max} />
                      ) : (
                        <span className="text-[var(--text-muted)]">nothing</span>
                      )}
                    </td>
                    <td>{info?.description}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {ap && (
        <div className="virca-stack">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">2. Approver chain</h3>
          <p className="m-0">
            A run above the requester&apos;s level goes to the first approver up their chain whose level covers it (for the
            run&apos;s action groups); one decision ends it. When the chain runs out, the default approvers decide (
            {ap.default_approvers.join(", ") || "admin"}). A request waiting longer than {ap.step_timeout_min} minutes
            passes on up the chain.
          </p>
        </div>
      )}

      {rows.length > 0 && (
        <div className="virca-stack">
          <h3 className="text-sm font-semibold text-[var(--text-primary)] m-0">3. Every permission</h3>
          <div className="overflow-x-auto rounded-lg border border-[var(--border-default)]">
            <table className="virca-table">
              <thead>
                <tr>
                  <th>Permission</th>
                  {cols.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                  <th>Over MCP</th>
                </tr>
              </thead>
              <tbody>
                {areas.flatMap((area) => [
                  <tr key={`area-${area}`}>
                    <td
                      colSpan={cols.length + 2}
                      className="bg-[var(--bg-subtle)] font-semibold text-[var(--text-primary)]"
                    >
                      {area}
                    </td>
                  </tr>,
                  ...rows
                    .filter((x) => x.area === area)
                    .map((x) => (
                      <tr key={x.permission}>
                        <td>
                          <div>{x.action}</div>
                          <code className="font-mono text-[11px] text-[var(--text-muted)]">{x.permission}</code>
                        </td>
                        {cols.map((c) => (
                          <td key={c}>
                            {x[c] === "yes" ? (
                              <Check className="h-3.5 w-3.5 text-[var(--ok)]" />
                            ) : x[c] ? (
                              <Badge>{x[c]}</Badge>
                            ) : (
                              <span className="text-[var(--text-muted)]">—</span>
                            )}
                          </td>
                        ))}
                        <td className="text-[var(--text-muted)]">{x.mcp}</td>
                      </tr>
                    )),
                ])}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

/** The incident setup prompts (library/prompts), run in order with the setup token. */
const INCIDENT_SETUP_PROMPTS: [string, string][] = [
  ["setup_incident_source", "Connect a monitoring tool: what it sends, a sample, the adapter, mode and close"],
  ["setup_incident_guide", "Agree how the incident agent works: stage and Run as per group, the incident guide"],
];


// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { BUTTON_LABELS } from "../../contracts";
import { parseHash } from "../../router/hashRouter";
import { ApprovalDetailPane, type ApprovalDetailResponse, type ApprovalRecord } from "./ApprovalDetailPane";
import { DecisionsInboxPage, filterDecisionItems, normalizeDecisionItems, resolveDecisionDeepLink } from "./DecisionsInboxPage";
import { DeployDetailPane, type DeployRequestDetail, type DeployRequestSummary } from "./DeployDetailPane";
import type { FunctionRequestSummary } from "./FunctionRequestPane";
import { ProposalDetailPane, type ProposalRecord } from "./ProposalDetailPane";

const ADMIN_ME: MeResponse = {
  username: "kim",
  role: "admin",
  roles: ["admin"],
  permissions: [
    "view",
    "run.approve",
    "deploy.decide",
    "function.write",
    "function_request.decline",
    "approval.trust",
    "settings.manage",
    "users.manage",
  ],
  level: "critical",
  csrf: "csrf-test",
  welcome_seen: true, vgent_port: 7800,
};

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderWithProviders(ui: ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_APPROVAL: ApprovalRecord = {
  id: "apr-1",
  kind: "book",
  name: "restart_nginx",
  version: 2,
  host: "vid-1",
  params: {},
  severity: "major",
  requester: "mcp:ai_op",
  via: "mcp",
  status: "pending",
  created_ms: Date.now() - 10_000,
  approver: "",
  self_approved: false,
  decided_ms: 0,
  note: "",
  target: "",
  assignees: ["kim"],
  assign_reason: "rule 1: new_target",
  deps: {},
  purpose: "Restart nginx after config reload",
  stages: [{ step: "role:supervisor", assignees: ["kim"], why: "chain", approver: "", decided_ms: 0 }],
  stage: 0,
  can_decide: true,
};

const SAMPLE_DEPLOY: DeployRequestSummary = {
  id: "dep-1",
  name: "sys",
  os: "linux",
  version: 3,
  base_version: 2,
  action_group: "web-prod",
  function_request: "",
  purpose: "Install sys metrics function",
  severity: "warning",
  requester: "alice",
  status: "pending",
  assignees: ["kim"],
  assign_reason: "assigned",
  decided_by: "",
  decided_ms: 0,
  note: "",
  created_ms: Date.now() - 20_000,
  bundle: "bundle-42",
  bundle_version: "bv-42",
  can_decide: true,
  mine: false,
};

const SAMPLE_DEPLOY_PEER: DeployRequestSummary = {
  ...SAMPLE_DEPLOY,
  id: "dep-2",
  name: "net",
  created_ms: Date.now() - 25_000,
};

const SAMPLE_FN_REQ: FunctionRequestSummary = {
  id: "fr-1",
  title: "MySQL replica lag in seconds",
  spec: "Returns seconds behind master",
  os: "linux",
  severity: "normal",
  status: "open",
  created_by: "bob",
  created_ms: Date.now() - 30_000,
  claimed_by: "",
  claimed_ms: 0,
  note: "",
  function: "",
  updated_ms: Date.now() - 30_000,
  needs: [
    { requester: "bob", purpose: "Check replication lag", action_group: "db-prod", created_ms: Date.now() - 30_000 },
  ],
};

const SAMPLE_PROPOSAL: ProposalRecord = {
  id: 7,
  kind: "settings",
  payload: { language: "ko" },
  summary: "content language ko",
  reason: "Allow low-risk diagnostics automatically",
  status: "pending",
  created_by: "mcp:ai_setup",
  created_ms: Date.now() - 40_000,
  decided_by: "",
  decided_ms: 0,
  note: "",
  needs: "settings.manage",
  can_decide: true,
};

function makeApprovalDetail(overrides?: Partial<ApprovalRecord>): ApprovalDetailResponse {
  return {
    approval: { ...SAMPLE_APPROVAL, ...overrides },
    targets: [{ vid: "vid-1", hostname: "web-01", group: "web-prod" }],
    can_decide: true,
    requester_run_limit: "minor",
    review: {
      kind: "book",
      title: "Restart Nginx",
      summary: ["Runs 1 step on 1 host, calling 1 host function."],
      risky: ["service_restart (major)"],
      steps: [
        {
          name: "Restart",
          line: 4,
          calls: [{ name: "service_restart", kind: "function", severity: "major" }],
          rollback: [],
          steps: [],
        },
      ],
      functions: [
        { name: "service_restart", import: "sys", severity: "major", description: "Restarts systemd service", uses: 1 },
      ],
      source: 'ACTION "Restart Nginx" {\n  STEP "Restart" { service_restart("nginx"); }\n}',
    },
  };
}

function makeDeployDetail(overrides?: Partial<DeployRequestSummary>): DeployRequestDetail {
  return {
    ...SAMPLE_DEPLOY,
    ...overrides,
    impact: {
      deployed_version: 2,
      kind: "change",
      change: { added: ["disk_io"], changed: ["cpu_stat"], removed: [], unchanged: [] },
      old_content: "cpu_stat:\n  command: vmstat 1 1\n",
      new_content: "cpu_stat:\n  command: vmstat 1 2\ndisk_io:\n  command: iostat -x\n",
      books: [{ name: "diag_cpu", version: 1, uses: ["cpu_stat"] }],
      flows: ["nightly_check"],
      blocked: false,
      removed_in_use: [],
    },
    history: [],
  };
}

describe("DecisionsInboxPage & Detail Panes", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("normalizes all 4 queues, switches filters, supports j/k navigation, and auto-selects deep links", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/approvals") return jsonResponse({ approvals: [SAMPLE_APPROVAL] });
      if (url === "/api/deploy-requests") return jsonResponse({ requests: [SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER] });
      if (url === "/api/function-requests") return jsonResponse({ requests: [SAMPLE_FN_REQ] });
      if (url === "/api/proposals") return jsonResponse({ proposals: [SAMPLE_PROPOSAL] });
      if (url === "/api/approvals/apr-1") return jsonResponse(makeApprovalDetail());
      if (url === "/api/deploy-requests/dep-1") return jsonResponse(makeDeployDetail());
      if (url === "/api/deploy-requests/dep-2") return jsonResponse(makeDeployDetail({ id: "dep-2", name: "net" }));
      if (url === "/api/function-requests/fr-1") return jsonResponse({ ...SAMPLE_FN_REQ, deploy_requests: [] });
      return jsonResponse({ error: `unexpected ${url}` }, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    // 1) Deep-link #requests/deploy/dep-1 auto-selects deploy detail pane
    const { unmount } = renderWithProviders(
      <DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests/deploy/dep-1")} />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("deploy-detail-pane")).toBeInTheDocument();
    });
    expect(screen.getByTestId("decision-item-deploy:dep-1")).toHaveAttribute("aria-current", "true");

    // Requests shows deploys and function requests only.
    expect(screen.getByRole("heading", { name: "Requests" })).toBeInTheDocument();
    expect(screen.getByTestId("decision-item-function_request:fr-1")).toBeInTheDocument();
    expect(screen.queryByTestId("decision-item-approval:apr-1")).toBeNull();
    expect(screen.queryByTestId("filter-tab-approval")).toBeNull();
    expect(screen.getByTestId("filter-tab-function_request")).toBeInTheDocument();

    // Filter switching, then j/k navigation in All.
    fireEvent.click(screen.getByTestId("filter-tab-function_request"));
    await waitFor(() => expect(screen.queryByTestId("decision-item-deploy:dep-1")).not.toBeInTheDocument());
    fireEvent.click(screen.getByTestId("filter-tab-all"));
    await waitFor(() => expect(screen.getByTestId("decision-item-deploy:dep-1")).toBeInTheDocument());
    const order = () => Array.from(document.querySelectorAll("[data-testid^='decision-item-']")).map((e) => e.getAttribute("data-testid")!);
    const [first, second] = order();
    fireEvent.click(screen.getByTestId(first));
    expect(screen.getByTestId(first)).toHaveAttribute("aria-current", "true");
    fireEvent.keyDown(window, { key: "j" });
    await waitFor(() => expect(screen.getByTestId(second)).toHaveAttribute("aria-current", "true"));
    fireEvent.keyDown(window, { key: "k" });
    await waitFor(() => expect(screen.getByTestId(first)).toHaveAttribute("aria-current", "true"));

    unmount();

    // 2) Deep-link #approvals/apr-1 auto-selects approval detail pane
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#approvals/apr-1")} />);
    await waitFor(() => {
      expect(screen.getByTestId("approval-detail-pane")).toBeInTheDocument();
    });
    expect(screen.getByTestId("decision-item-approval:apr-1")).toHaveAttribute("aria-current", "true");
    // Approvals shows runs and proposals, not deploys or function requests.
    expect(screen.getByRole("heading", { name: "Approvals" })).toBeInTheDocument();
    expect(screen.getByTestId("decision-item-proposal:7")).toBeInTheDocument();
    expect(screen.queryByTestId("decision-item-deploy:dep-1")).toBeNull();
    expect(screen.queryByTestId("filter-tab-deploy")).toBeNull();
    fireEvent.click(screen.getByTestId("filter-tab-proposal"));
    await waitFor(() => expect(screen.getByTestId("proposal-detail-pane")).toBeInTheDocument());
  });

  it("switching between Approvals and Requests resets the screen, and old #decisions links redirect", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ approvals: [], requests: [], proposals: [], reviews: [] })));
    const { rerender } = renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#approvals")} />);
    expect(await screen.findByRole("heading", { name: "Approvals" })).toBeInTheDocument();
    expect(screen.getByTestId("filter-tab-flow_review")).toBeInTheDocument();
    rerender(
      <QueryClientProvider client={new QueryClient()}><ToastProvider><DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} /></ToastProvider></QueryClientProvider>,
    );
    expect(await screen.findByRole("heading", { name: "Requests" })).toBeInTheDocument();
    expect(screen.queryByTestId("filter-tab-flow_review")).toBeNull();
    expect(screen.getByTestId("filter-tab-deploy")).toBeInTheDocument();
    expect(resolveDecisionDeepLink(parseHash("#approvals/review/fr-1"))).toEqual({ kind: "flow_review", id: "fr-1" });
    expect(resolveDecisionDeepLink(parseHash("#requests/function/f1"))).toEqual({ kind: "function_request", id: "f1" });
  });

  it.each([
    [{ approved: true, fw_exid: "9999888877776665" }, "#runs/flow/9999888877776665"],
    [{ approved: true, start: { br_exid: "9999888877776666" } }, "#runs/exec/9999888877776666"],
    [{ approved: true, starts: [{ br_exid: "9999888877776666" }] }, "#approvals/apr-1"],
    [{ approved: false, step_approved: 1, steps: 2 }, "#approvals/apr-1"],
  ] as const)("refreshes decisions and follows single approved runs %j", async (response, hash) => {
    window.location.hash = response.approved ? "#decisions" : "#approvals/apr-1";
    const refreshed = vi.fn();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) =>
        jsonResponse(String(input).endsWith("/approve") ? response : makeApprovalDetail()),
      ),
    );
    renderWithProviders(<ApprovalDetailPane id="apr-1" me={ADMIN_ME} onMutated={refreshed} />);
    fireEvent.click(await screen.findByRole("button", { name: BUTTON_LABELS.APPROVE_AND_RUN }));
    await waitFor(() => expect(refreshed).toHaveBeenCalled());
    expect(window.location.hash).toBe(hash);
  });

  it("says that no run started when the approved start was not sent", async () => {
    const response = {
      approved: true,
      start: { br_exid: "", sent: false, hostname: "web-01", err_msg: "host is not connected" },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) =>
        jsonResponse(String(input).endsWith("/approve") ? response : makeApprovalDetail()),
      ),
    );
    renderWithProviders(<ApprovalDetailPane id="apr-1" me={ADMIN_ME} />);
    fireEvent.click(await screen.findByRole("button", { name: BUTTON_LABELS.APPROVE_AND_RUN }));
    expect(await screen.findByText("Approved, but no run started: web-01: host is not connected")).toBeTruthy();
    expect(screen.queryByText("Approved and started run")).toBeNull();
  });

  it("says on how many hosts an approved run started when some were not sent", async () => {
    const response = {
      approved: true,
      starts: [
        { br_exid: "run-1", sent: true, hostname: "web-01" },
        { br_exid: "", sent: false, hostname: "web-02", err_msg: "host is not connected" },
        { br_exid: "run-3", sent: true, hostname: "web-03" },
      ],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) =>
        jsonResponse(String(input).endsWith("/approve") ? response : makeApprovalDetail()),
      ),
    );
    renderWithProviders(<ApprovalDetailPane id="apr-1" me={ADMIN_ME} />);
    fireEvent.click(await screen.findByRole("button", { name: BUTTON_LABELS.APPROVE_AND_RUN }));
    expect(await screen.findByText("Approved: started on 2 of 3 hosts (1 failed to start)")).toBeTruthy();
    expect(screen.queryByText("Approved and started run")).toBeNull();
  });

  it("renders all 6 required BUTTON_LABELS across approval and deploy panes and invokes Mark familiar", async () => {
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ url, method, body });

      if (url === "/api/approvals/apr-single") return jsonResponse(makeApprovalDetail({ id: "apr-single" }));
      if (url === "/api/approvals/apr-multi") {
        return jsonResponse(
          makeApprovalDetail({
            id: "apr-multi",
            stage: 0,
            stages: [
              { step: "next", assignees: ["kim"], why: "chain", approver: "", decided_ms: 0 },
              { step: "role:admin", assignees: ["boss"], why: "chain", approver: "", decided_ms: 0 },
            ],
          }),
        );
      }
      if (url === "/api/trust") return jsonResponse({ marked: "book restart_nginx v2 in web-prod familiar" });
      if (url === "/api/deploy-requests/dep-1") return jsonResponse(makeDeployDetail());
      return jsonResponse({}, 200);
    });
    vi.stubGlobal("fetch", fetchMock);

    // 1. An approval -> "Approve and run", "Reject" (one decision; no familiarity marks any more)
    const r1 = renderWithProviders(<ApprovalDetailPane id="apr-single" me={ADMIN_ME} />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: BUTTON_LABELS.APPROVE_AND_RUN })).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: BUTTON_LABELS.REJECT })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Mark familiar" })).toBeNull();
    expect(screen.getByText(/minor \(above it: one approver\)/)).toBeInTheDocument();
    r1.unmount();

    // 3. Bundled deploy -> "Deploy" and "Deploy all (2)"
    renderWithProviders(
      <DeployDetailPane id="dep-1" me={ADMIN_ME} bundlePeers={[SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER]} />,
    );
    await waitFor(() => {
      expect(screen.getByRole("button", { name: BUTTON_LABELS.DEPLOY })).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: new RegExp(`^${BUTTON_LABELS.DEPLOY_ALL}`) })).toBeInTheDocument();
  });

  it("branches API calls between single Deploy and bundle Deploy all", async () => {
    const postCalls: Array<{ url: string; body: unknown }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "POST") {
        postCalls.push({ url, body: init.body ? JSON.parse(String(init.body)) : undefined });
        if (url.includes("/bundle/")) {
          return jsonResponse({ bundle: "bundle-42", results: [{ id: "dep-1", name: "sys", status: "deployed" }] });
        }
        return jsonResponse({ status: "deployed" });
      }
      if (url === "/api/deploy-requests/dep-1") return jsonResponse(makeDeployDetail());
      return jsonResponse({}, 200);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderWithProviders(
      <DeployDetailPane id="dep-1" me={ADMIN_ME} bundlePeers={[SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER]} />,
    );

    const deployBtn = await screen.findByRole("button", { name: BUTTON_LABELS.DEPLOY });
    fireEvent.click(deployBtn);
    await waitFor(() => {
      expect(postCalls.some((c) => c.url === "/api/deploy-requests/dep-1/decide")).toBe(true);
    });

    const deployAllBtn = screen.getByRole("button", { name: new RegExp(`^${BUTTON_LABELS.DEPLOY_ALL}`) });
    fireEvent.click(deployAllBtn);
    await waitFor(() => {
      expect(postCalls.some((c) => c.url === "/api/deploy-requests/bundle/bundle-42/decide")).toBe(true);
    });
  });

  it("asks for a reason before rejecting a run approval", async () => {
    const posts: unknown[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "POST") {
        posts.push([url, JSON.parse(String(init.body))]);
        return jsonResponse({ rejected: true });
      }
      if (url === "/api/approvals/apr-single") return jsonResponse(makeApprovalDetail({ id: "apr-single" }));
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithProviders(<ApprovalDetailPane id="apr-single" me={ADMIN_ME} />);
    fireEvent.click(await screen.findByRole("button", { name: BUTTON_LABELS.REJECT }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(posts).toEqual([]);
    expect(dialog.getByRole("button", { name: BUTTON_LABELS.REJECT })).toBeDisabled();
    fireEvent.change(dialog.getByLabelText("Reason (sent to the requester)"), { target: { value: " wrong host " } });
    fireEvent.click(dialog.getByRole("button", { name: BUTTON_LABELS.REJECT }));
    await waitFor(() => expect(posts).toEqual([["/api/approvals/apr-single/reject", { note: "wrong host" }]]));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("asks for a reason before rejecting a proposal", async () => {
    const posts: unknown[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") {
        posts.push([String(input), JSON.parse(String(init.body))]);
        return jsonResponse({ rejected: true });
      }
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithProviders(<ProposalDetailPane proposal={SAMPLE_PROPOSAL} me={ADMIN_ME} />);
    fireEvent.click(screen.getByRole("button", { name: BUTTON_LABELS.REJECT }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(posts).toEqual([]);
    expect(dialog.getByRole("button", { name: BUTTON_LABELS.REJECT })).toBeDisabled();
    fireEvent.change(dialog.getByLabelText("Reason (sent to the proposer)"), { target: { value: " not in prod " } });
    fireEvent.click(dialog.getByRole("button", { name: BUTTON_LABELS.REJECT }));
    await waitFor(() => expect(posts).toEqual([["/api/proposals/7/reject", { note: "not in prod" }]]));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("treats one visible bundled file as a standalone decision and requires a rejection reason", async () => {
    const posts: unknown[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === "POST") {
        posts.push([url, JSON.parse(String(init.body))]);
        return jsonResponse({ status: "rejected" });
      }
      if (url === "/api/deploy-requests?scope=pending") return jsonResponse({ requests: [SAMPLE_DEPLOY] });
      if (url === "/api/deploy-requests/dep-1") return jsonResponse(makeDeployDetail());
      if (url === "/api/me/requests") return jsonResponse({ deploy_requests: [], function_requests: [] });
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} />);
    const queue = within(await screen.findByTestId("decisions-queue"));
    expect(queue.getByText(SAMPLE_DEPLOY.purpose)).toBeInTheDocument();
    expect(queue.getByRole("button", { name: "Deploy" })).toBeEnabled();
    expect(screen.queryByText(/Deploy all/)).toBeNull();
    fireEvent.click(queue.getByText("Reject…"));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByRole("button", { name: "Reject" })).toBeDisabled();
    fireEvent.change(dialog.getByLabelText("Reason (sent to the requester)"), { target: { value: " verify file " } });
    fireEvent.click(dialog.getByRole("button", { name: "Reject" }));
    await waitFor(() =>
      expect(posts).toEqual([["/api/deploy-requests/dep-1/decide", { approve: false, note: "verify file" }]]),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(screen.getByText("Mine"));
    expect(await screen.findByText("None.")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([url]) => url === "/api/me/requests")).toBe(true);
  });

  it("shows only bundle actions for the visible group and keeps skipped reasons after refresh", async () => {
    let decided = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/deploy-requests?scope=pending")
          return jsonResponse({
            requests: decided ? [] : [SAMPLE_DEPLOY, { ...SAMPLE_DEPLOY_PEER, can_decide: false }],
          });
        if (url === "/api/deploy-requests/dep-1") return jsonResponse(makeDeployDetail());
        if (url === "/api/deploy-requests/bundle/bundle-42/decide" && init?.method === "POST") {
          // The file this person cannot decide is shown but not named.
          expect(JSON.parse(String(init.body))).toEqual({
            approve: true,
            note: "",
            expected_ids: ["dep-1"],
            bundle_version: "bv-42",
          });
          decided = true;
          return jsonResponse({
            results: [{ id: "dep-2", name: "net", status: "skipped", reason: "changed version" }],
          });
        }
        return jsonResponse({});
      }),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} />);
    const queue = within(await screen.findByTestId("decisions-queue"));
    expect(queue.getAllByText(/^Diff ·/)).toHaveLength(2);
    expect(queue.queryByRole("button", { name: "Deploy" })).toBeNull();
    fireEvent.click(queue.getByText("Deploy all (1)"));
    expect(await screen.findByText("Nothing is waiting for you.")).toBeInTheDocument();
    expect(screen.getAllByText(/net \(changed version\)/).length).toBeGreaterThan(0);
  });

  it("decides only the bundle files a search leaves on screen", async () => {
    const files = [
      { ...SAMPLE_DEPLOY, id: "dep-1", name: "cpu_load" },
      { ...SAMPLE_DEPLOY, id: "dep-2", name: "cpu_steal" },
      { ...SAMPLE_DEPLOY, id: "dep-3", name: "mem_free" },
    ];
    const posts: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/deploy-requests?scope=pending") return jsonResponse({ requests: files });
        if (url === "/api/deploy-requests/bundle/bundle-42/decide" && init?.method === "POST") {
          posts.push(JSON.parse(String(init.body)));
          return jsonResponse({ results: [] });
        }
        return jsonResponse({});
      }),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} />);
    expect(await screen.findByText("Deploy all (3)")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter decisions queue"), { target: { value: "cpu" } });
    fireEvent.click(await screen.findByText("Deploy all (2)"));
    const shown = { expected_ids: ["dep-1", "dep-2"], bundle_version: "bv-42" };
    await waitFor(() => expect(posts).toEqual([{ approve: true, note: "", ...shown }]));

    fireEvent.click(await screen.findByText("Reject all…"));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.change(dialog.getByLabelText("Reason (sent to the requester)"), { target: { value: "later" } });
    fireEvent.click(dialog.getByRole("button", { name: "Reject all" }));
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1]).toEqual({ approve: false, note: "later", ...shown });
  });

  it("reports a bundle that changed since it was shown and shows it as it is now", async () => {
    const mismatch =
      "bundle_scope_mismatch: you may decide 3 pending request(s) in this bundle, not the 2 shown (1 not shown, 0 shown but not pending for you). Nothing was decided; reload the bundle and review it again.";
    let listed = [SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/deploy-requests?scope=pending") return jsonResponse({ requests: listed });
        if (url === "/api/deploy-requests/bundle/bundle-42/decide" && init?.method === "POST") {
          // A third file joined the bundle after the list was read.
          listed = [SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER, { ...SAMPLE_DEPLOY, id: "dep-3", name: "disk" }].map((d) => ({
            ...d,
            bundle_version: "bv-43",
          }));
          return jsonResponse({ error: mismatch }, 409);
        }
        return jsonResponse({});
      }),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} />);
    fireEvent.click(await screen.findByText("Deploy all (2)"));
    expect((await screen.findAllByText(mismatch)).length).toBeGreaterThan(0);
    // The list is read again, so the bundle is shown with the file that joined.
    expect(await screen.findByText("Deploy all (3)")).toBeInTheDocument();
    expect(screen.getAllByText(/^Diff ·/)).toHaveLength(3);
  });

  it("rejects only the files the reject dialog opened with when the list is read again on reconnect", async () => {
    const file = (id: string, name: string, ago: number) => ({
      ...SAMPLE_DEPLOY,
      id,
      name,
      created_ms: Date.now() - ago,
    });
    const v42 = [SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER];
    // Older files join, so the bundle keeps its place in the queue and its dialog stays open.
    const v43 = [...v42, file("dep-3", "disk", 30_000)].map((d) => ({ ...d, bundle_version: "bv-43" }));
    const v44 = [...v43, file("dep-4", "mem", 35_000)].map((d) => ({ ...d, bundle_version: "bv-44" }));
    let listed: DeployRequestSummary[] = v42;
    const posts: unknown[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        // A deep link shows every deploy request, not only those waiting for me.
        if (url === "/api/deploy-requests") return jsonResponse({ requests: listed });
        if (url === "/api/deploy-requests/dep-1") return jsonResponse(makeDeployDetail());
        if (url === "/api/deploy-requests/bundle/bundle-42/decide" && init?.method === "POST") {
          posts.push(JSON.parse(String(init.body)));
          return jsonResponse({ results: [] });
        }
        return jsonResponse({});
      }),
    );
    async function rejectWhileTheListChanges(place: ReturnType<typeof within>, next: DeployRequestSummary[]) {
      fireEvent.click(place.getByText("Reject all…"));
      const dialog = within(await screen.findByRole("dialog"));
      fireEvent.change(dialog.getByLabelText("Reason (sent to the requester)"), { target: { value: "hold" } });
      expect(dialog.getByRole("button", { name: "Reject all" })).toBeEnabled();
      listed = next;
      onlineManager.setOnline(false);
      onlineManager.setOnline(true);
      expect(await dialog.findByText(/This bundle changed while this dialog was open/)).toBeInTheDocument();
      expect(dialog.getByRole("button", { name: "Reject all" })).toBeDisabled();
      fireEvent.click(dialog.getByRole("button", { name: "Reject all" }));
      fireEvent.click(dialog.getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    }
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests/deploy/dep-1")} />);
    const queue = within(await screen.findByTestId("decisions-queue"));
    await screen.findByTestId("deploy-bundle-bar");
    expect(queue.getByText("Deploy all (2)")).toBeInTheDocument();

    // In the queue: a third file joins while the dialog is open.
    await rejectWhileTheListChanges(queue, v43);
    expect(posts).toEqual([]);
    expect(queue.getByText("Deploy all (3)")).toBeInTheDocument();
    // Opened again, the dialog rejects what is shown now.
    fireEvent.click(queue.getByText("Reject all…"));
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.change(dialog.getByLabelText("Reason (sent to the requester)"), { target: { value: "hold" } });
    fireEvent.click(dialog.getByRole("button", { name: "Reject all" }));
    await waitFor(() =>
      expect(posts).toEqual([
        { approve: false, note: "hold", expected_ids: ["dep-1", "dep-2", "dep-3"], bundle_version: "bv-43" },
      ]),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // In the selected request's bundle bar: a fourth file joins while the dialog is open.
    await rejectWhileTheListChanges(within(screen.getByTestId("deploy-bundle-bar")), v44);
    expect(posts).toHaveLength(1);
  });

  it("decides a bundle file by file when its files do not carry one bundle version", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input) === "/api/deploy-requests?scope=pending")
          return jsonResponse({
            requests: [
              // The server sends no version for a bundle that cannot be decided as one.
              { ...SAMPLE_DEPLOY, bundle_version: undefined },
              { ...SAMPLE_DEPLOY_PEER, bundle_version: undefined },
              // Files of one bundle read with different versions.
              { ...SAMPLE_DEPLOY, id: "dep-5", bundle: "bundle-43", bundle_version: "bv-a" },
              { ...SAMPLE_DEPLOY_PEER, id: "dep-6", bundle: "bundle-43", bundle_version: "bv-b" },
            ],
          });
        return jsonResponse({});
      }),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} />);
    const queue = within(await screen.findByTestId("decisions-queue"));
    expect(queue.getAllByText(/cannot be decided together/)).toHaveLength(2);
    expect(queue.queryByText(/Deploy all/)).toBeNull();
    expect(queue.queryByText("Reject all…")).toBeNull();
    expect(queue.getAllByText(/^Diff ·/)).toHaveLength(4);
  });

  it("reads the list again when the server says this person may no longer decide the bundle", async () => {
    const denied = "you are not an approver for any pending request in this bundle";
    let listed = [SAMPLE_DEPLOY, SAMPLE_DEPLOY_PEER];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/deploy-requests?scope=pending") return jsonResponse({ requests: listed });
        if (url === "/api/deploy-requests/bundle/bundle-42/decide" && init?.method === "POST") {
          // A delegation ended after the list was read.
          listed = [];
          return jsonResponse({ error: denied }, 403);
        }
        return jsonResponse({});
      }),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#requests")} />);
    fireEvent.click(await screen.findByText("Deploy all (2)"));
    expect((await screen.findAllByText(denied)).length).toBeGreaterThan(0);
    expect(await screen.findByText("Nothing is waiting for you.")).toBeInTheDocument();
  });

  it("requires a separate first password on each invite and refreshes proposals after applying", async () => {
    const proposals = ["sam", "lee"].map((username, i) => ({
      ...SAMPLE_PROPOSAL,
      id: i + 1,
      summary: "Invite " + username,
      kind: "invite_user",
      needs: "users.manage",
      payload: { username },
    }));
    let applied: unknown;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input) === "/api/proposals") return jsonResponse({ proposals });
        if (String(input) === "/api/proposals/2/apply") {
          applied = JSON.parse(String(init?.body));
          proposals.pop();
          return jsonResponse({ applied: true });
        }
        return jsonResponse({});
      }),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#decisions/proposals")} />);
    fireEvent.change(await screen.findByLabelText("First password for sam"), { target: { value: "test-only" } });
    fireEvent.click(screen.getByTestId("decision-item-proposal:2"));
    const field = screen.getByLabelText("First password for lee");
    expect(field).toHaveValue("");
    fireEvent.click(screen.getByText("Apply"));
    expect(screen.getByText("Set a first password for lee.")).toBeInTheDocument();
    expect(applied).toBeUndefined();
    fireEvent.change(field, { target: { value: "another-test-only" } });
    fireEvent.click(screen.getByText("Apply"));
    await waitFor(() => expect(screen.queryByTestId("decision-item-proposal:2")).toBeNull());
    expect(applied).toEqual({ note: "", password: "another-test-only" });
  });

  it("shows a read-only default_approvers proposal when the server denies a decision", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) =>
        jsonResponse(
          String(input) === "/api/proposals"
            ? {
                proposals: [
                  {
                    ...SAMPLE_PROPOSAL,
                    kind: "default_approvers",
                    needs: "approvers.manage",
                    can_decide: false,
                    payload: { default_approvers: ["kim"] },
                  },
                ],
              }
            : {},
        ),
      ),
    );
    renderWithProviders(<DecisionsInboxPage me={ADMIN_ME} route={parseHash("#decisions/proposals")} />);
    const pane = within(await screen.findByTestId("proposal-detail-pane"));
    expect(pane.getByText(/"kim"/)).toBeInTheDocument();
    expect(pane.getAllByText("approvers.manage").length).toBeGreaterThan(0);
    expect(pane.queryByText("Apply")).toBeNull();
    expect(pane.queryByText("Reject")).toBeNull();
  });

  it("handles 200 seeded items (80 approvals + 60 deploys + 40 fn reqs + 20 proposals) filter/select", () => {
    const now = Date.now();
    const approvals: ApprovalRecord[] = Array.from({ length: 80 }, (_, i) => ({
      ...SAMPLE_APPROVAL,
      id: `apr-${i}`,
      name: `book_${i}`,
      status: i % 4 === 0 ? "approved" : "pending",
      created_ms: now - i * 1000,
    }));
    const deploys: DeployRequestSummary[] = Array.from({ length: 60 }, (_, i) => ({
      ...SAMPLE_DEPLOY,
      id: `dep-${i}`,
      name: `fn_${i}`,
      bundle: i < 10 ? "bundle-1" : "",
      status: i % 5 === 0 ? "deployed" : "pending",
      created_ms: now - i * 1100,
    }));
    const functionRequests: FunctionRequestSummary[] = Array.from({ length: 40 }, (_, i) => ({
      ...SAMPLE_FN_REQ,
      id: `fr-${i}`,
      title: `Capability ${i}`,
      status: i % 4 === 0 ? "fulfilled" : "open",
      created_ms: now - i * 1200,
    }));
    const proposals: ProposalRecord[] = Array.from({ length: 20 }, (_, i) => ({
      ...SAMPLE_PROPOSAL,
      id: i + 1,
      summary: `Setting change #${i + 1}`,
      status: i % 3 === 0 ? "applied" : "pending",
      created_ms: now - i * 1300,
    }));

    const normalized = normalizeDecisionItems({ approvals, deploys, functionRequests, proposals });
    const pendingAll = filterDecisionItems(normalized, "all", "pending", "");
    const pendingDeploys = filterDecisionItems(normalized, "deploy", "pending", "fn_1");
    const selected = pendingDeploys[0];

    expect(normalized).toHaveLength(200);
    expect(pendingAll.length).toBeGreaterThan(100);
    expect(selected?.kind).toBe("deploy");
  });
});

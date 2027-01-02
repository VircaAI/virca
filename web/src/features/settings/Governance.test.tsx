// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState, type ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { ToastProvider } from "../../components/ui/Toast";
import { UI_CONTRACT } from "../../contracts";
import { parseHash } from "../../router/hashRouter";
import { AboutPage } from "../about/AboutPage";
import { AccountPage } from "../account/AccountPage";
import { OverviewPage } from "../overview/OverviewPage";
import { AuditPage, type AuditEntry } from "../audit/AuditPage";
import { buildGettingStartedCommand, HelpPage } from "../help/HelpPage";
import { McpPage } from "../mcp/McpPage";
import { ApproverDialog, type ApproversOverview } from "../users/ApproverDialog";
import { UsersPage } from "../users/UsersPage";
import { SettingsLayout } from "./SettingsLayout";

const ADMIN_ME: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: [...UI_CONTRACT.permissions],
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

function renderWithProviders(ui: ReactElement, qc?: QueryClient) {
  const client =
    qc ??
    new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_ROLES = {
  roles: [
    {
      name: "admin",
      description: "Full control",
      permissions: [...UI_CONTRACT.permissions],
      run_max: "critical",
      builtin: true,
      holders: ["admin"],
    },
    {
      name: "supervisor",
      description: "Decides runs and deploys",
      permissions: ["view", "run.approve", "deploy.decide"],
      run_max: "major",
      builtin: true,
      holders: ["alice", "bob"],
    },
    {
      name: "operator",
      description: "Writes and runs",
      permissions: ["view", "book.write", "run.execute"],
      run_max: "",
      builtin: true,
      holders: ["alice", "mcp:ai_op"],
    },
    {
      name: "ai-setup",
      description: "Setup assistant",
      permissions: ["view", "settings.propose", "roles.manage"],
      run_max: "",
      builtin: true,
      holders: [],
    },
  ],
  permissions: [
    { key: "view", area: "General", description: "View", ceiling: false, web_only: false },
    { key: "run.approve", area: "Runs", description: "Approve runs", ceiling: true, web_only: false },
  ],
};

beforeEach(() => {
  window.location.hash = "";
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Governance & Settings (PR7)", () => {
  it("SettingsLayout shows only permitted pages, hides empty groups, and redirects unauthorized routes", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse({});
    });

    // 1) Admin sees all 4 groups and all 11 settings pages
    const adminRender = renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/limits")} />);
    expect(screen.queryByRole("button", { name: "AI" })).not.toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Settings navigation" });
    expect(screen.getByText("Connections")).toBeInTheDocument();
    expect(nav.querySelectorAll("[data-settings-group]")).toHaveLength(4);
    // Roles and permissions and Approvals setup (lines, chain) live in the sidebar (Admin) now.
    expect(screen.queryByRole("button", { name: "Roles and permissions" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approval lines" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Notifications" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Action log limits" })).toBeInTheDocument();
    adminRender.unmount();

    // 2) User with only roles.manage sees only the Changes group (empty groups hidden)
    // and unauthorized #settings/general auto-redirects to #settings/proposals
    const limitedMe: MeResponse = {
      ...ADMIN_ME,
      username: "role-admin",
      role: "role-editor",
      roles: ["role-editor"],
      permissions: ["view", "roles.manage"],
    };
    window.location.hash = "#settings/general";
    renderWithProviders(<SettingsLayout me={limitedMe} route={parseHash("#settings/general")} />);

    const limitedNav = screen.getByRole("navigation", { name: "Settings navigation" });
    const visibleGroups = limitedNav.querySelectorAll("[data-settings-group]");
    expect([...visibleGroups].map((g) => g.getAttribute("data-settings-group"))).toEqual(["Changes"]);
    expect(screen.getByRole("button", { name: "Proposals" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "General" })).not.toBeInTheDocument();
    expect(screen.queryByText("Connections")).not.toBeInTheDocument();

    await waitFor(() => {
      expect(window.location.hash).toBe("#settings/proposals");
    });
  });

  it("remembers the last allowed settings page and replaces the old alert alias without a new entry", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input) === "/api/incident-status") return jsonResponse({ processor: { enabled: false } });
      return jsonResponse({ sources: [], adapters: [], users: [] });
    });
    const client = new QueryClient();
    window.history.replaceState(null, "", "#settings/alert");
    const before = window.history.length;
    const view = renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/alert")} />, client);
    await waitFor(() => expect(window.location.hash).toBe("#settings/event"));
    expect(window.history.length).toBe(before);
    view.unmount();
    window.history.replaceState(null, "", "#settings");
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings")} />, client);
    await waitFor(() => expect(window.location.hash).toBe("#settings/event"));
    expect(window.history.length).toBe(before);
  });

  it("SettingsLayout renders live Chat integration page without placeholder", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "/api/settings/chat") {
        return jsonResponse({ enabled: false, channel: "", rules: [], has_bot_token: false, has_app_token: false });
      }
      if (url === "/api/chat/links") return jsonResponse({ links: [] });
      if (url === "/api/roles") return jsonResponse({ roles: [] });
      return jsonResponse({});
    });
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/chat")} />);
    expect(await screen.findByText(/Slack/i)).toBeInTheDocument();
    expect(screen.queryByText("Scheduled for PR8")).not.toBeInTheDocument();
  });

  it("McpPage displays one-time vmcp_ token banner on creation and confirms revoke", async () => {
    let tokens = [
      {
        id: 1,
        name: "existing_op",
        role: "operator",
        created_by: "admin",
        created_ms: Date.now() - 60_000,
        last_used_ms: 0,
        revoked: false,
        expires_ms: 0,
        owner: "",
      },
    ];
    const revokedIds: number[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (url.endsWith("/api/mcp-tokens") && method === "GET") {
        return jsonResponse({ tokens });
      }
      if (url.endsWith("/api/mcp-tokens") && method === "POST") {
        const body = JSON.parse(String(init?.body || "{}")) as { name: string; role: string };
        tokens = [
          ...tokens,
          {
            id: 2,
            name: body.name,
            role: body.role,
            created_by: "admin",
            created_ms: Date.now(),
            last_used_ms: 0,
            revoked: false,
            expires_ms: 0,
            owner: "",
          },
        ];
        return jsonResponse({ name: body.name, token: "vmcp_secret_one_time_value_1234" });
      }
      if (url.endsWith("/api/mcp-tokens/1/revoke-check")) {
        return jsonResponse({ name: "existing_op", blockers: [] });
      }
      if (url.endsWith("/api/mcp-tokens/1/revoke") && method === "POST") {
        revokedIds.push(1);
        tokens = tokens.map((t) => (t.id === 1 ? { ...t, revoked: true } : t));
        return jsonResponse({ revoked: true });
      }
      if (url.endsWith("/api/approvers")) {
        return jsonResponse({ principals: [], gaps: 0, default_approvers: ["role:admin"] });
      }
      if (url.endsWith("/api/roles")) {
        return jsonResponse(SAMPLE_ROLES);
      }
      return jsonResponse({});
    });

    renderWithProviders(<McpPage me={ADMIN_ME} route={parseHash("#mcp")} />);

    await waitFor(() => {
      expect(screen.getByText("existing_op")).toBeInTheDocument();
    });

    // Create a new token
    fireEvent.click(screen.getByRole("button", { name: /New token/i }));
    fireEvent.change(screen.getByLabelText("Token name"), { target: { value: "ci_runner" } });
    // No role is checked by default: pick one before Create.
    fireEvent.click(await screen.findByRole("checkbox", { name: /operator/ }));
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() => {
      expect(screen.getByText("vmcp_secret_one_time_value_1234")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Copy" })).toBeInTheDocument();

    // Revoke existing token opens confirm dialog before calling API
    const revokeBtns = screen.getAllByRole("button", { name: /^Revoke$/i });
    fireEvent.click(revokeBtns[0]);

    expect(await screen.findByTestId("deactivate-clear")).toBeInTheDocument();
    expect(revokedIds).toHaveLength(0);

    fireEvent.click(screen.getByTestId("deactivate-confirm"));
    await waitFor(() => {
      expect(revokedIds).toEqual([1]);
    });
  });

  it("saving an untouched upper approver keeps the stored one for principals the live overview omits", async () => {
    const now = Date.now();
    const user = (username: string, role: string, expires_ms = 0) => ({
      username, role, disabled: false, locked_until_ms: 0, created_ms: now - 86_400_000, expires_ms,
    });
    const users = [user("admin", "admin"), user("bob", "supervisor"), user("carol", "operator", now - 60_000)];
    const token = (name: string, expires_ms: number, owner: string) => ({
      id: name.length, name, role: "operator", created_by: "admin", created_ms: now - 86_400_000,
      last_used_ms: 0, revoked: false, expires_ms, owner,
    });
    const tokens = [token("old", now - 60_000, ""), token("carols", 0, "carol")];
    // What the server's live-only overview returns: the expired user, the expired token and the
    // token whose owner expired are all missing, so the pages pass no current upper approver.
    const overview: ApproversOverview = {
      principals: [
        { principal: "admin", kind: "user", roles: ["admin"], status: "unset", approvers: [], upper: null, chain: [] },
        { principal: "bob", kind: "user", roles: ["supervisor"], status: "unset", approvers: [], upper: null, chain: [] },
      ],
      gaps: 2,
      default_approvers: ["role:admin"],
    };
    const stored: Record<string, string[]> = { carol: ["bob"], "mcp:old": ["bob"], "mcp:carols": ["bob"] };
    const posts: Array<{ principal: string; body: unknown }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      const forPrincipal = url.match(/\/api\/approvers\/for\/([^/?]+)$/);
      if (forPrincipal) {
        const principal = decodeURIComponent(forPrincipal[1]);
        if (method === "POST") {
          const body = JSON.parse(String(init?.body));
          posts.push({ principal, body });
          return jsonResponse({ principal, approvers: body.approvers });
        }
        const approvers = stored[principal] ?? [];
        return jsonResponse({ principal, approvers, upper: approvers[0] ?? null });
      }
      if (url.endsWith("/api/users")) return jsonResponse(users);
      if (url.endsWith("/api/mcp-tokens")) return jsonResponse({ tokens });
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse({});
    });

    for (const principal of Object.keys(stored)) {
      expect(overview.principals.some((p) => p.principal === principal)).toBe(false);
      const view = renderWithProviders(
        <ApproverDialog
          open
          onOpenChange={() => {}}
          principal={principal}
          currentUpper={overview.principals.find((p) => p.principal === principal)?.upper}
        />,
      );
      const save = screen.getByRole("button", { name: "Save" });
      await waitFor(() => expect(save).toBeEnabled());
      fireEvent.click(save);
      await waitFor(() => expect(posts.some((p) => p.principal === principal)).toBe(true));
      view.unmount();
    }
    expect(posts).toEqual(Object.keys(stored).map((principal) => ({ principal, body: { approvers: ["bob"] } })));
  });

  it("keeps Save off and says why when the stored upper approver cannot be read", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.includes("/api/approvers/for/")) return jsonResponse({ error: "boom" }, 500);
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse([]);
    });
    renderWithProviders(<ApproverDialog open onOpenChange={() => {}} principal="carol" currentUpper={null} />);
    expect(await screen.findByText(/Could not load the current upper approver/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  /** A response the test releases when it chooses. */
  function held() {
    let release!: (r: Response) => void;
    const response = new Promise<Response>((resolve) => (release = resolve));
    return { response, release };
  }

  /**
   * The stored upper approvers of alice and bob. A POST stores `stores(sent)` at once and answers
   * with it; `firstPost` holds the answer to the first POST, `aliceReread` every read of alice after
   * the first.
   */
  function approverServer({
    firstPost,
    secondPost,
    aliceReread,
    aliceThirdRead,
    stores = (sent) => sent,
  }: {
    firstPost?: Promise<Response>;
    secondPost?: Promise<Response>;
    aliceReread?: Promise<Response>;
    aliceThirdRead?: Promise<Response>;
    stores?: (sent: string[]) => string[];
  }) {
    const now = Date.now();
    const db: Record<string, string[]> = { alice: ["lead"], bob: ["lead"] };
    const users = ["lead", "kim"].map((username) => ({
      username, role: "supervisor", disabled: false, locked_until_ms: 0, created_ms: now - 86_400_000, expires_ms: 0,
    }));
    const reads: string[] = [];
    const posts: Array<{ principal: string; approvers: string[] }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const forPrincipal = url.match(/\/api\/approvers\/for\/([^/?]+)$/);
      if (forPrincipal) {
        const principal = decodeURIComponent(forPrincipal[1]);
        if ((init?.method || "GET").toUpperCase() === "POST") {
          const { approvers } = JSON.parse(String(init?.body)) as { approvers: string[] };
          posts.push({ principal, approvers });
          if (posts.length === 2 && secondPost) {
            const response = await secondPost;
            db[principal] = stores(approvers);
            return response;
          }
          db[principal] = stores(approvers);
          return (posts.length === 1 && firstPost) || jsonResponse({ principal, approvers: db[principal] });
        }
        reads.push(principal);
        const aliceReads = reads.filter((r) => r === "alice").length;
        if (principal === "alice" && aliceThirdRead && aliceReads === 3) return aliceThirdRead;
        if (principal === "alice" && aliceReread && aliceReads > 1) return aliceReread;
        return jsonResponse({ principal, approvers: db[principal], upper: db[principal][0] ?? null });
      }
      if (url.endsWith("/api/users")) return jsonResponse(users);
      if (url.endsWith("/api/mcp-tokens")) return jsonResponse({ tokens: [] });
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      return jsonResponse({});
    });
    return { reads, posts };
  }

  /** The pages' shape: one mounted dialog whose principal changes, closed by clearing it. */
  function ApproverPage({ onSaved }: { onSaved: () => void }) {
    const [principal, setPrincipal] = useState<string | null>(null);
    return (
      <>
        <button onClick={() => setPrincipal("alice")}>Edit alice</button>
        <button onClick={() => setPrincipal("bob")}>Edit bob</button>
        <ApproverDialog
          open={Boolean(principal)}
          onOpenChange={(open) => {
            if (!open) setPrincipal(null);
          }}
          principal={principal}
          currentUpper="lead"
          onSaved={onSaved}
        />
      </>
    );
  }

  const saveButton = () => screen.getByRole("button", { name: "Save" });

  async function openFor(principal: string) {
    fireEvent.click(screen.getByRole("button", { name: `Edit ${principal}` }));
    expect(await screen.findByText(`Upper approver for ${principal}`)).toBeInTheDocument();
  }

  async function pressEscape() {
    fireEvent.keyDown(document, { key: "Escape", code: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  }

  it("closes once the save succeeds and reopens with the upper approver the server kept", async () => {
    const reread = held();
    // The answer lists what the server kept, which need not be what it was sent.
    const server = approverServer({ aliceReread: reread.response, stores: () => ["mo"] });
    let saved = 0;
    renderWithProviders(<ApproverPage onSaved={() => saved++} />);

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "kim" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(saved).toBe(1);
    expect(server.posts).toEqual([{ principal: "alice", approvers: ["kim"] }]);
    expect(server.reads).toEqual(["alice"]);

    await openFor("bob");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    await pressEscape();

    await openFor("alice");
    expect(screen.getByRole("combobox")).toHaveValue("mo");
    await waitFor(() => expect(server.reads).toEqual(["alice", "bob", "alice"]));
    expect(saveButton()).toBeDisabled();
    await act(async () => reread.release(jsonResponse({ principal: "alice", approvers: ["mo"], upper: "mo" })));
    await waitFor(() => expect(saveButton()).toBeEnabled());
    expect(screen.getByRole("combobox")).toHaveValue("mo");
  });

  it("a save that answers after its dialog closed neither blocks nor closes the next one", async () => {
    const post = held();
    const server = approverServer({ firstPost: post.response });
    let saved = 0;
    renderWithProviders(<ApproverPage onSaved={() => saved++} />);

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    fireEvent.click(saveButton());
    expect(await screen.findByRole("button", { name: "Saving..." })).toBeDisabled();
    await pressEscape();

    await openFor("bob");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    await act(async () => post.release(jsonResponse({ principal: "alice", approvers: [] })));
    expect(await screen.findByText("Upper approver updated for alice.")).toBeInTheDocument();
    expect(saved).toBe(1);
    expect(screen.getByText("Upper approver for bob")).toBeInTheDocument();
    expect(saveButton()).toBeEnabled();
    expect(server.posts).toEqual([{ principal: "alice", approvers: [] }]);
  });

  it("an earlier save that answers late never replaces a newer one for the same principal", async () => {
    const first = held();
    const server = approverServer({ firstPost: first.response });
    let saved = 0;
    renderWithProviders(<ApproverPage onSaved={() => saved++} />);
    const shows = async (value: string) => {
      await waitFor(() => expect(saveButton()).toBeEnabled());
      expect(screen.getByRole("combobox")).toHaveValue(value);
    };

    await openFor("alice");
    await shows("lead");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    fireEvent.click(saveButton());
    expect(await screen.findByRole("button", { name: "Saving..." })).toBeDisabled();
    await pressEscape();

    await openFor("alice");
    await waitFor(() => expect(server.reads).toEqual(["alice", "alice"]));
    await shows("");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "kim" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await openFor("alice");
    await waitFor(() => expect(server.reads).toHaveLength(3));
    await shows("kim");
    await act(async () => first.release(jsonResponse({ principal: "alice", approvers: [] })));
    await waitFor(() => expect(saved).toBe(2));
    await shows("kim");
    await waitFor(() => expect(server.reads).toHaveLength(4));
    await shows("kim");
    fireEvent.click(saveButton());
    await waitFor(() => expect(server.posts).toHaveLength(3));
    expect(server.posts.map((post) => post.approvers)).toEqual([[], ["kim"], ["kim"]]);
  });

  it("an in-flight read triggered before a newer save finishes never overwrites the saved approver", async () => {
    const first = held();
    const second = held();
    const staleRead = held();
    const server = approverServer({ firstPost: first.response, secondPost: second.response, aliceThirdRead: staleRead.response });
    renderWithProviders(<ApproverPage onSaved={() => {}} />);

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    fireEvent.click(saveButton());
    expect(await screen.findByRole("button", { name: "Saving..." })).toBeDisabled();
    await pressEscape();

    await openFor("alice");
    await waitFor(() => expect(saveButton()).toBeEnabled());
    expect(screen.getByRole("combobox")).toHaveValue("");
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "kim" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(server.posts).toHaveLength(2));

    // The earlier save settles while the second save is still in flight, starting a stale GET.
    await act(async () => first.release(jsonResponse({ principal: "alice", approvers: [] })));
    await waitFor(() => expect(server.reads).toHaveLength(3));

    // The second save completes and cancels the stale GET before caching ["kim"].
    await act(async () => second.release(jsonResponse({ principal: "alice", approvers: ["kim"] })));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await openFor("alice");
    await waitFor(() => expect(server.reads).toHaveLength(4));
    await act(async () => staleRead.release(jsonResponse({ principal: "alice", approvers: [], upper: null })));
    await waitFor(() => expect(saveButton()).toBeEnabled());
    expect(screen.getByRole("combobox")).toHaveValue("kim");

    fireEvent.click(saveButton());
    await waitFor(() => expect(server.posts).toHaveLength(3));
    expect(server.posts.map((post) => post.approvers)).toEqual([[], ["kim"], ["kim"]]);
  });

  it("UsersPage disables an approver only after what depends on them is moved", async () => {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    const users = [
      {
        username: "admin",
        role: "admin",
        disabled: false,
        locked_until_ms: 0,
        created_ms: Date.now() - 86_400_000,
        expires_ms: 0,
      },
      {
        username: "alice",
        role: "operator,supervisor",
        disabled: false,
        locked_until_ms: 0,
        created_ms: Date.now() - 43_200_000,
        expires_ms: 0,
      },
      {
        username: "bob",
        role: "supervisor",
        disabled: false,
        locked_until_ms: 0,
        created_ms: Date.now() - 43_200_000,
        expires_ms: 0,
      },
    ];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });

      if (url.endsWith("/api/users") && method === "GET") return jsonResponse(users);
      if (url.endsWith("/api/roles")) return jsonResponse(SAMPLE_ROLES);
      if (url.endsWith("/api/mcp-tokens")) return jsonResponse({ tokens: [] });
      if (url.endsWith("/api/approvers") && method === "GET") {
        return jsonResponse({
          principals: [
            {
              principal: "alice",
              kind: "user",
              roles: ["operator", "supervisor"],
              status: "ok",
              approvers: ["admin"],
              upper: "admin",
              chain: ["admin"],
            },
          ],
          gaps: 0,
          default_approvers: ["role:admin"],
        });
      }
      if (url.endsWith("/api/users/alice/disable-check")) {
        return jsonResponse({
          name: "alice",
          blockers: [
            { kind: "upline", target: "mcp:ai_op", what: "upper approver of mcp:ai_op", href: "#chain" },
            { kind: "schedule", target: "nightly", what: "enabled book schedule nightly runs as them", href: "#schedules" },
          ],
          will_cancel: [{ kind: "approval", target: "ap-1", what: "approval request ap-1 (book restart, major)", href: "#approvals/ap-1" }],
        });
      }
      if (url.endsWith("/api/users/alice/transfer") && method === "POST") {
        return jsonResponse({
          done: [
            { moved: "mcp:ai_op", to: "bob" },
            { schedule: "nightly", run_as: "bob", within: false },
          ],
          blockers: [],
        });
      }
      if (url.endsWith("/api/users/alice") && method === "PUT") {
        return new Response(null, { status: 204 });
      }
      return jsonResponse({});
    });

    renderWithProviders(<UsersPage me={ADMIN_ME} route={parseHash("#users")} />);

    await waitFor(() => {
      expect(screen.getByText("alice")).toBeInTheDocument();
    });

    // Click Edit on alice (2nd row)
    const editButtons = screen.getAllByRole("button", { name: /Edit/i });
    fireEvent.click(editButtons[1]);

    await waitFor(() => {
      expect(screen.getByText("Edit alice")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "disabled" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    // What depends on alice is listed before PUT /api/users/alice, and Disable waits for an empty list.
    expect(await screen.findByText("upper approver of mcp:ai_op")).toBeInTheDocument();
    // Its own pending requests are not blockers: listed as what will be canceled.
    expect(screen.getByTestId("deactivate-will-cancel")).toHaveTextContent("1 pending request made by alice will be canceled");
    expect(screen.getByTestId("deactivate-confirm")).toBeDisabled();
    expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/api/users/alice"))).toBe(false);

    fireEvent.change(screen.getByLabelText("New upper approver for the listed accounts"), { target: { value: "bob" } });
    fireEvent.change(screen.getByLabelText("New Run as for the listed schedules"), { target: { value: "bob" } });
    fireEvent.click(screen.getByTestId("deactivate-move"));
    expect(await screen.findByText(/schedule nightly → runs as bob · above its level: runs will be refused/)).toBeInTheDocument();
    const moved = calls.find((c) => c.method === "POST" && c.url.endsWith("/api/users/alice/transfer"));
    expect(moved?.body).toMatchObject({ upper_approver: "bob", run_as: "bob" });

    await waitFor(() => expect(screen.getByTestId("deactivate-confirm")).toBeEnabled());
    fireEvent.click(screen.getByTestId("deactivate-confirm"));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PUT" && c.url.endsWith("/api/users/alice"))).toBe(true);
    });
  });

  it("HelpPage #help/incident renders the markdown reference: sections, a table, highlighted yaml and inline code", async () => {
    const urls: string[] = [];
    const text = [
      "Incidents and the incident agent: how alerts become incidents.",
      "",
      "## Stages",
      "",
      "Each group has one stage; `shadow` records only.",
      "",
      "| Stage | What the agent does |",
      "| --- | --- |",
      "| `propose` | `plan`, `ask` |",
      "",
      "## Example",
      "",
      "```yaml",
      "incident:",
      "  title: '{{by.host}} disk'",
      "  open:",
      "    at_least: critical",
      "```",
    ].join("\n");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      urls.push(url);
      if (url.endsWith("/api/reference/incident")) return jsonResponse({ topic: "incident", format: "markdown", text });
      return jsonResponse({});
    });
    const { container } = renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/incident")} />);
    expect(await screen.findByRole("heading", { name: "Stages" })).toBeInTheDocument();
    expect(urls.some((u) => u.endsWith("/api/reference/incident"))).toBe(true);
    // Sections are the page's own headings, listed in On this page; prose is not a <pre>.
    const toc = await screen.findByRole("navigation", { name: "On this page" });
    expect(within(toc).getByRole("button", { name: "Stages" })).toBeInTheDocument();
    expect(within(toc).getByRole("button", { name: "Example" })).toBeInTheDocument();
    expect(screen.getByText(/how alerts become incidents/).tagName).toBe("P");
    // A table, inline code, and a yaml block highlighted with token classes and marked values.
    expect(container.querySelector("table.virca-table")).toBeInTheDocument();
    expect(container.querySelector("code.help-inline-code")?.textContent).toBe("shadow");
    const block = container.querySelector('.help-code[data-lang="yaml"] pre')!;
    expect(block.className).toContain("whitespace-pre");
    expect(block.className).toContain("overflow-x-auto");
    expect(Array.from(block.querySelectorAll("span[class]")).some((s) => s.textContent === "incident")).toBe(true);
    expect(block.querySelector(".help-tpl")?.textContent).toContain("{{by.host}}");
    expect(screen.getByRole("button", { name: "Copy code" })).toBeInTheDocument();
  });

  it("HelpPage shows a prose reference topic unwrapped in the normal font, and a syntax topic as written", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/api/reference/setup")) return jsonResponse({ topic: "setup", text: "Setting up VIRCA, step\nby step.\n\n1. Hosts. vgent runs\n   on each server.\n2. Groups." });
      if (url.endsWith("/api/reference/function")) return jsonResponse({ topic: "function", text: "disk:\n  type: shell" });
      return jsonResponse({}, 404);
    });
    const { container, unmount } = renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/setup")} />);
    expect((await screen.findByText(/Setting up VIRCA, step\s+by step\./)).tagName).toBe("P");
    expect(container.querySelectorAll(".help-markdown ol > li")).toHaveLength(2);
    expect(container.querySelector(".virca-docs pre")).toBeNull();
    unmount();
    const fn = renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/function")} />);
    await waitFor(() => expect(fn.container.querySelector(".virca-docs pre")?.textContent).toContain("type: shell"));
    expect(fn.container.querySelector(".virca-docs pre")!.className).toContain("whitespace-pre ");
  });

  it("HelpPage #help/start creates a 24h ai-setup token and generates the exact claude mcp add command", async () => {
    let postedBody: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (url.endsWith("/api/setup-status")) {
        return jsonResponse({
          complete: false,
          next_step: "hosts",
          steps: [
            {
              key: "hosts",
              title: "Connect a host",
              required: true,
              state: "todo",
              facts: "0 hosts",
              next: "Start vgent on a server",
            },
            {
              key: "slack",
              title: "Connect Slack (optional)",
              required: false,
              state: "todo",
              facts: "not configured",
              next: "Add bot token",
            },
          ],
          later: [{ title: "Connect Slack", command: "/mcp__virca__setup_slack" }],
        });
      }
      if (url.endsWith("/api/mcp-tokens") && method === "GET") {
        return jsonResponse({ tokens: [] });
      }
      if (url.endsWith("/api/mcp-tokens") && method === "POST") {
        postedBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
        return jsonResponse({ name: "ai_setup", token: "vmcp_setup_token_abc123" });
      }
      return jsonResponse({});
    });

    renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/start")} />);

    const cmdPre = await screen.findByTestId("getting-started-cmd");
    expect(screen.getByText(/bin\\virca.ps1 start -Vserv/)).toBeInTheDocument();
    expect(cmdPre.textContent).toBe(buildGettingStartedCommand("<token>"));

    const copyBtn = screen.getByRole("button", { name: /Copy/i });
    expect(copyBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: /Create setup token/i }));

    await waitFor(() => {
      expect(cmdPre.textContent).toBe(
        `claude mcp add --transport http -s local virca ${window.location.origin}/mcp --header "Authorization: Bearer vmcp_setup_token_abc123"`,
      );
    });
    expect(postedBody).toEqual({ name: "ai_setup", role: "ai-setup", expires_hours: 24 });
    expect(copyBtn).not.toBeDisabled();
  });

  it("AuditPage renders 200 rows", () => {
    const baseMs = Date.now();
    const entries: AuditEntry[] = Array.from({ length: 200 }, (_, i) => ({
      id: 1000 - i,
      at_ms: baseMs - i * 1000,
      actor: i % 3 === 0 ? "admin" : i % 3 === 1 ? "alice" : "mcp:ai_op",
      action: i % 2 === 0 ? "run.started" : "settings.update",
      target: `host-${i % 20}`,
      detail: `detail message for entry ${i}`,
    }));

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false, staleTime: Infinity } },
    });
    qc.setQueryData(["governance", "audit", "offset=0&limit=50"], { items: entries, total: 200, offset: 0, limit: 50 });

    renderWithProviders(<AuditPage me={ADMIN_ME} route={parseHash("#audit")} />, qc);

    const rows = screen.getAllByRole("row");
    // 1 header row + 200 body rows
    expect(rows).toHaveLength(201);
  });
});

describe("Limits and live guides", () => {
  it("writes only five unsigned hourly keys and reloads the clamped limits", async () => {
    const limits = {
      max_line_bytes: 4096,
      lines_per_hour: 10000,
      bytes_per_hour: 5242880,
      reports_per_hour: 1000,
      report_bytes_per_hour: 1048576,
    };
    let body: unknown;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_, init) => {
      if (init?.method === "PUT") {
        body = JSON.parse(String(init.body));
        return jsonResponse({ limits });
      }
      return jsonResponse({ limits: { ...limits, unrelated: 42 }, defaults: limits, can_edit: true });
    });
    renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/limits")} />);
    const field = await screen.findByLabelText("log() lines per hour");
    expect(field).toHaveAttribute("max", "1000000");
    fireEvent.change(field, { target: { value: "321" } });
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() => expect(body).toEqual({ ...limits, lines_per_hour: 321 }));
    expect(field).toHaveValue(10000);
  });
  it("renders the live approval diagram, the chain and the role levels even if copy text is unavailable", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const path = String(input);
      if (path === "/api/roles")
        return jsonResponse({
          roles: [{ name: "operator", run_max: "minor", permissions: [], group_limits: [{ action_group: "prod", level: "normal" }] }],
        });
      if (path === "/api/approvers")
        return jsonResponse({
          principals: [{ principal: "admin", chain: ["manager"] }],
          default_approvers: ["manager"],
        });
      return jsonResponse({}, 404);
    });
    renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/approval")} />);
    expect(screen.getByRole("img", { name: "How a run request is approved" })).toHaveAttribute("viewBox", "0 0 830 330");
    expect(screen.getByText("At or below the requester's level?")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Levels now" })).toBeInTheDocument();
    expect(screen.getByText("prod: normal")).toBeInTheDocument();
    expect(screen.getAllByText("manager").length).toBeGreaterThan(0);
    expect(screen.queryByText("Copy")).toBeNull();
  });
  it("keeps the local VGENT guide without a reference and places STEP options before language text", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).endsWith("vgent") ? jsonResponse({}, 404) : jsonResponse({ text: "Language reference" }),
    );
    const guide = renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/vgent")} />);
    expect(await screen.findByText("log.runs.max")).toBeInTheDocument();
    guide.unmount();
    renderWithProviders(<HelpPage me={ADMIN_ME} route={parseHash("#help/actionflow")} />);
    const reference = await screen.findByText("Language reference");
    expect(
      screen.getByRole("heading", { name: "STEP options" }).compareDocumentPosition(reference) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });
});

describe("Page layouts", () => {
  it.each([
    [SettingsLayout, "#settings/roles", "table"],
    [SettingsLayout, "#settings/limits", "form"],
    [AccountPage, "#account/tokens", "table"],
    [AccountPage, "#account/password", "form"],
  ] as const)("selects the density for %s %s", (Page, hash, density) => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({}, 404));
    const { container } = renderWithProviders(<Page route={parseHash(hash)} me={ADMIN_ME} />);
    expect(container.querySelector("[data-settings-subnav]")?.parentElement)
      .toHaveAttribute("data-settings-density", density);
  });

  it.each(["start", "ask", "roles", "setup", "builtins", "incident"])("sizes the %s document", (topic) => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({}, 404));
    const { container } = renderWithProviders(<HelpPage route={parseHash("#help/" + topic)} me={ADMIN_ME} />);
    const surface = container.querySelector("[data-docs-surface]");
    expect(surface?.querySelector(".virca-docs-header h2[data-toc-ignore]")).toBeInTheDocument();
    expect(surface?.querySelector('[class*="card-border"]')).toBeNull();
    const menu = container.querySelector("[data-docs-subnav]");
    expect(menu?.nextElementSibling).toBe(surface);
    expect(menu?.querySelectorAll("button")).toHaveLength(12);
    expect(menu?.querySelector('[data-docs-toc], [class*="card-border"]')).toBeNull();
    if (topic === "start" || topic === "ask") {
      expect(surface?.querySelector('[data-docs-pair] > [data-docs-content] + [data-docs-toc="rail"]')).toBeInTheDocument();
    }
    expect(container.querySelector("[data-docs-subnav]")?.parentElement)
      .toHaveAttribute("data-docs-width", ["start", "ask", "incident"].includes(topic) ? "default" : "wide");
  });

  it("creates the About outline after the product loads", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({ product: "VIRCA", vserv: {} }));
    const { container } = renderWithProviders(<AboutPage route={parseHash("#about")} me={ADMIN_ME} />);
    expect(container.querySelector("[data-page-layout=docs]")).toHaveAttribute("data-has-subnav", "false");
    const nav = await screen.findByRole("navigation", { name: "On this page" });
    expect(nav).toHaveAttribute("data-docs-toc", "rail");
    expect(container.querySelector("[data-docs-surface] > [data-docs-pair] > [data-docs-content]")?.nextElementSibling).toBe(nav);
    expect(container.querySelectorAll("[data-docs-content] > section")).toHaveLength(3);
    expect(container.querySelector('[data-docs-surface] [class*="card-border"]')).toBeNull();
    expect(Array.from(nav.querySelectorAll("button"), b => b.textContent)).toEqual(["VIRCA", "Licensing", "Legal documents"]);
  });

  it("retains dashboard sizing without overview access", () => {
    const { container } = renderWithProviders(<OverviewPage route={parseHash("#overview")} me={{ ...ADMIN_ME, permissions: [] }} />);
    expect(container.querySelector("[data-page-layout=dashboard]")).toHaveTextContent("Limited overview access");
  });
});

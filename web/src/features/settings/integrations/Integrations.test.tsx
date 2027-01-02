// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../../api/types";
import type { CodeEditorProps } from "../../../components/editor/LazyCodeEditor";
import { ToastProvider } from "../../../components/ui/Toast";
import { UI_CONTRACT } from "../../../contracts";
import { parseHash } from "../../../router/hashRouter";
import { SettingsLayout } from "../SettingsLayout";
import { AskSourcesPage } from "./AskSourcesPage";
import { EventSourcesPage } from "./EventSourcesPage";
import { NotificationsSettingsPage } from "./NotificationsSettingsPage";

vi.mock("../../../components/editor/LazyCodeEditor", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../../components/editor/LazyCodeEditor")>();
  return {
    ...actual,
    LazyCodeEditor: ({ value, onChange, diagnostics = [], language, ariaLabel }: CodeEditorProps) => (
      <div data-testid="editor-wrapper" data-language={language} data-diag-count={diagnostics.length}>
        <textarea
          data-testid="code-editor-input"
          aria-label={ariaLabel || "Code editor"}
          value={value}
          onChange={(e) => onChange?.(e.target.value)}
        />
        {diagnostics.length > 0 && (
          <ul data-testid="editor-diagnostics">
            {diagnostics.map((d, i) => (
              <li key={i} data-testid="editor-diagnostic-item">
                {d.line}:{d.col}:{d.severity}:{d.message}
              </li>
            ))}
          </ul>
        )}
      </div>
    ),
  };
});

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

beforeEach(() => {
  window.location.hash = "";
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  // The Event page keeps the open source in the hash.
  window.history.replaceState(null, "", "#");
});

describe("Settings -> Integrations (PR8)", () => {
  it("#settings/alert alias routes to EventSourcesPage via SettingsLayout", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/api/event-sources")) {
        return jsonResponse({
          sources: [
            {
              name: "whatap_prod",
              channel: "webhook",
              adapter: "whatap",
              overrides: {},
              config: { signed: false },
              created_by: "admin",
              created_ms: Date.now() - 60_000,
              last_ms: 0,
            },
          ],
        });
      }
      if (url.endsWith("/api/event-adapters")) {
        return jsonResponse({
          adapters: [
            {
              name: "whatap",
              version: 1,
              description: "WhaTap webhook adapter",
              builtin: true,
              by: "library",
              ms: Date.now(),
            },
          ],
        });
      }
      if (url.endsWith("/api/incident-status")) {
        return jsonResponse({
          processor: { enabled: true, principal: "admin" },
          queued: 0,
          waiting_alerts: 0,
          dead: [],
          last_tick_ms: Date.now() - 1000,
          last_tick_took_ms: 4,
          parsed_total: 12,
          incidents_total: 3,
          rejected_rate_total: 0,
          rejected_full_total: 0,
          settings: {
            tick_sec: 15,
            session_gap_min: 10,
            session_max_hours: 24,
            reopen_min: 60,
            fingerprint_by: ["name", "host"],
            rate_per_sec: 10,
            rate_burst: 50,
            queue_max: 5000,
            body_max_kb: 256,
          },
        });
      }
      return jsonResponse([]);
    });

    // 1) Through parseHash("#settings/alert")
    const r1 = renderWithProviders(<SettingsLayout me={ADMIN_ME} route={parseHash("#settings/alert")} />);
    await waitFor(() => {
      expect(screen.getByRole("cell", { name: "whatap_prod" })).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Webhook - Event" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByText("Scheduled for PR8")).not.toBeInTheDocument();
    r1.unmount();

    // 2) Direct segment ["alert"] passed to SettingsLayout also normalizes to "event"
    renderWithProviders(
      <SettingsLayout
        me={ADMIN_ME}
        route={{
          raw: "settings/alert",
          view: "settings",
          segments: ["alert"],
          originalView: "settings",
          originalSegments: ["alert"],
        }}
      />,
    );
    await waitFor(() => {
      expect(screen.getByRole("cell", { name: "whatap_prod" })).toBeInTheDocument();
    });
    await waitFor(() => {
      expect(window.location.hash).toBe("#settings/event");
    });
  });

  it("NotificationsSettingsPage supports silence creation, removal, and rule preview", async () => {
    let silences: Array<{
      id: number;
      scope: { events: string[]; filter: Record<string, string[]> };
      reason: string;
      created_by: string;
      created_ms: number;
      until_ms: number;
      ended_ms: number;
      active: boolean;
      muted: number;
    }> = [
      {
        id: 10,
        scope: { events: ["run.*"], filter: { groups: ["db"] } },
        reason: "planned failover",
        created_by: "admin",
        created_ms: Date.now() - 300_000,
        until_ms: Date.now() + 3_600_000,
        ended_ms: 0,
        active: true,
        muted: 3,
      },
    ];
    let createdSilenceBody: Record<string, unknown> | null = null;
    const endedIds: number[] = [];
    let previewCalledWith: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();

      if (url.endsWith("/api/notify") && method === "GET") {
        return jsonResponse({
          principals: ["admin", "alice"],
          rules: [
            {
              id: "r1",
              name: "prod_failures",
              enabled: true,
              events: ["run.failed"],
              min_level: "warning",
              to: [{ kind: "email", target: "ops@example.com" }],
            },
          ],
          smtp: {
            host: "smtp.example.com",
            port: 587,
            tls: "starttls",
            user: "virca",
            from: "virca@example.com",
            password_set: true,
            ready: true,
          },
          webhooks: [],
          slack_ready: false,
          kinds: [
            {
              kind: "run.failed",
              level: "warning",
              perm: "view",
              silence: true,
              description: "Run failed",
            },
            {
              kind: "approval.needed",
              level: "info",
              perm: "run.approve",
              silence: false,
              description: "Approval requested",
            },
          ],
          levels: ["info", "warning", "critical"],
          destinations: ["slack", "slack_dm", "email", "webhook", "mcp"],
          origins: ["manual", "schedule", "flow", "mcp"],
        });
      }
      if (url.endsWith("/api/notify/silences") && method === "GET") {
        return jsonResponse({ silences });
      }
      if (url.endsWith("/api/notify/silences") && method === "POST") {
        createdSilenceBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
        silences = [
          {
            id: 11,
            scope: {
              events: (createdSilenceBody.events as string[]) || [],
              filter: (createdSilenceBody.filter as Record<string, string[]>) || {},
            },
            reason: String(createdSilenceBody.reason || ""),
            created_by: "admin",
            created_ms: Date.now(),
            until_ms: Date.now() + 7_200_000,
            ended_ms: 0,
            active: true,
            muted: 0,
          },
          ...silences,
        ];
        return jsonResponse({ id: 11, scope: silences[0].scope, until_ms: silences[0].until_ms });
      }
      if (url.endsWith("/api/notify/silences/10") && method === "DELETE") {
        endedIds.push(10);
        silences = silences.map((s) => (s.id === 10 ? { ...s, active: false, ended_ms: Date.now() } : s));
        return jsonResponse({ ended: 10 });
      }
      if (url.endsWith("/api/notify/preview") && method === "POST") {
        previewCalledWith = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
        return jsonResponse({
          days: 7,
          events: 4,
          messages_per_destination: 4,
          repeats_folded: 1,
          silenced: 0,
          trial_skipped: 0,
          by_kind: { "run.failed": 4 },
          samples: ["nginx_check failed on web1"],
          destinations: 1,
          hint: "",
        });
      }
      if (url.includes("/api/config-history")) {
        return jsonResponse({ history: [] });
      }
      if (url.endsWith("/api/notify/log")) {
        return jsonResponse({ events: [] });
      }
      return jsonResponse({});
    });

    renderWithProviders(<NotificationsSettingsPage me={ADMIN_ME} />);

    // Wait for page load then switch to Rules tab and trigger preview
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: /Rules/i })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("tab", { name: /Rules/i }));

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Preview" })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));

    await waitFor(() => {
      expect(screen.getByTestId("notify-preview-0")).toHaveTextContent("nginx_check failed on web1");
    });
    expect(previewCalledWith).not.toBeNull();
    expect((previewCalledWith!.rule as { name: string }).name).toBe("prod_failures");

    // Switch to Silences tab: create a silence, then end the existing silence #10
    fireEvent.click(screen.getByRole("tab", { name: /Silences/i }));

    await waitFor(() => {
      expect(screen.getByText("planned failover")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Groups"), { target: { value: "prod" } });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "db upgrade window" } });
    fireEvent.click(screen.getByRole("button", { name: "Mute" }));

    await waitFor(() => {
      expect(screen.getByText("db upgrade window")).toBeInTheDocument();
    });
    expect(createdSilenceBody).toMatchObject({
      reason: "db upgrade window",
      hours: 2,
      filter: { groups: ["prod"] },
    });

    // End silence #10 ("planned failover")
    const endButtons = screen.getAllByRole("button", { name: "End now" });
    fireEvent.click(endButtons[endButtons.length - 1]);

    await waitFor(() => {
      expect(endedIds).toEqual([10]);
    });
  });

  it("AskSourcesPage & EventSourcesPage handle one-time token creation and revocation", async () => {
    let askSources = [
      {
        name: "existing_portal",
        owner: "admin",
        signed: false,
        created_by: "admin",
        created_ms: Date.now() - 60_000,
        last_ms: 0,
      },
    ];
    let eventSources = [
      {
        name: "existing_whatap",
        channel: "webhook",
        adapter: "whatap",
        overrides: {},
        config: { signed: false },
        created_by: "admin",
        created_ms: Date.now() - 60_000,
        last_ms: 0,
      },
    ];
    const revokedAsk: string[] = [];
    const revokedEvent: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();

      if (url.endsWith("/api/users")) {
        return jsonResponse([{ username: "admin", disabled: false }]);
      }
      if (url.endsWith("/api/ask-sources") && method === "GET") {
        return jsonResponse({ sources: askSources });
      }
      if (url.endsWith("/api/ask-sources") && method === "POST") {
        const body = JSON.parse(String(init?.body || "{}")) as { name: string; owner: string; secret: string };
        askSources = [
          ...askSources,
          {
            name: body.name,
            owner: body.owner,
            signed: Boolean(body.secret),
            created_by: "admin",
            created_ms: Date.now(),
            last_ms: 0,
          },
        ];
        return jsonResponse({
          name: body.name,
          token: "vsrc_one_time_ask_token_xyz",
          url: `/api/hook/ask/${body.name}`,
        });
      }
      if (url.endsWith("/api/ask-sources/existing_portal/revoke") && method === "POST") {
        revokedAsk.push("existing_portal");
        askSources = askSources.filter((s) => s.name !== "existing_portal");
        return jsonResponse({ revoked: true });
      }

      if (url.endsWith("/api/event-sources") && method === "GET") {
        return jsonResponse({ sources: eventSources });
      }
      if (url.endsWith("/api/event-sources") && method === "POST") {
        const body = JSON.parse(String(init?.body || "{}")) as { name: string; adapter: string };
        eventSources = [
          ...eventSources,
          {
            name: body.name,
            channel: "webhook",
            adapter: body.adapter,
            overrides: {},
            config: { signed: false },
            created_by: "admin",
            created_ms: Date.now(),
            last_ms: 0,
          },
        ];
        return jsonResponse({
          name: body.name,
          channel: "webhook",
          adapter: body.adapter,
          token: "vevt_one_time_event_token_999",
          url: `/api/hook/event/${body.name}`,
        });
      }
      if (url.endsWith("/api/event-sources/existing_whatap/revoke") && method === "POST") {
        revokedEvent.push("existing_whatap");
        eventSources = eventSources.filter((s) => s.name !== "existing_whatap");
        return jsonResponse({ revoked: true });
      }
      if (url.endsWith("/api/event-adapters")) {
        return jsonResponse({
          adapters: [
            { name: "whatap", version: 1, description: "WhaTap", builtin: true, by: "library", ms: Date.now() },
          ],
        });
      }
      if (url.endsWith("/api/incident-status")) {
        return jsonResponse({
          processor: { enabled: false, principal: "" },
          queued: 0,
          waiting_alerts: 0,
          dead: [],
          last_tick_ms: 0,
          last_tick_took_ms: 0,
          parsed_total: 0,
          incidents_total: 0,
          rejected_rate_total: 0,
          rejected_full_total: 0,
          settings: {
            tick_sec: 15,
            session_gap_min: 10,
            session_max_hours: 24,
            reopen_min: 60,
            fingerprint_by: ["name"],
            rate_per_sec: 10,
            rate_burst: 50,
            queue_max: 5000,
            body_max_kb: 256,
          },
        });
      }
      return jsonResponse({});
    });

    // 1) AskSourcesPage create + revoke
    const askView = renderWithProviders(<AskSourcesPage me={ADMIN_ME} />);
    await waitFor(() => {
      expect(screen.getByText("existing_portal")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /New source/i }));
    fireEvent.change(screen.getByLabelText("Source name"), { target: { value: "jira_hook" } });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() => {
      expect(screen.getByTestId("ask-created-token-banner")).toHaveTextContent("vsrc_one_time_ask_token_xyz");
    });
    fireEvent.click(screen.getByRole("button", { name: "Fill in example" }));
    expect(screen.getByTestId("ask-curl-example")).toHaveTextContent("vsrc_one_time_ask_token_xyz");

    const askRevokeBtns = screen.getAllByRole("button", { name: "Revoke" });
    fireEvent.click(askRevokeBtns[0]);
    await waitFor(() => {
      expect(screen.getByText("Revoke source existing_portal?")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke source" }));
    await waitFor(() => {
      expect(revokedAsk).toEqual(["existing_portal"]);
    });
    askView.unmount();

    // 2) EventSourcesPage create + revoke
    renderWithProviders(<EventSourcesPage me={ADMIN_ME} />);
    await waitFor(() => {
      expect(screen.getByRole("cell", { name: "existing_whatap" })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /New source/i }));
    fireEvent.change(screen.getByLabelText("Source name"), { target: { value: "whatap_shop" } });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    // The new source opens on its connection, the token shown once on top.
    await waitFor(() => {
      expect(screen.getByTestId("event-created-token-banner")).toHaveTextContent("vevt_one_time_event_token_999");
    });
    expect(screen.getByRole("tab", { name: "Connection" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tab", { name: "Grouping" })).toBeNull();
    expect(screen.getByTestId("event-curl-example")).toHaveTextContent("vevt_one_time_event_token_999");
    expect(screen.getByTestId("event-curl-example")).toHaveTextContent("/api/hook/event/whatap_shop");
    fireEvent.click(screen.getAllByRole("button", { name: "Close" }).at(-1)!);
    expect(screen.queryByTestId("event-created-token-banner")).toBeNull();

    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(screen.getByLabelText("Open existing_whatap"));
    const whatap = await screen.findByRole("dialog", { name: "Webhook source existing_whatap" });
    fireEvent.click(within(whatap).getByRole("button", { name: "Revoke" }));
    await waitFor(() => {
      expect(screen.getByText("Revoke event source existing_whatap?")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke source" }));
    await waitFor(() => {
      expect(revokedEvent).toEqual(["existing_whatap"]);
    });
  });


});

describe("event source receiving modes", () => {
  it("the preset fills mode and close, stays editable and sends only what differs", async () => {
    const posts: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (url.endsWith("/api/event-sources") && method === "POST") {
        posts.push(JSON.parse(String(init?.body)));
        return jsonResponse({ name: "tool", token: "vevt_x", url: "/api/hook/event/tool", adapter: "incident-webhook" });
      }
      if (url.endsWith("/api/event-sources")) {
        return jsonResponse({ sources: [{ name: "am", channel: "webhook", adapter: "alertmanager", overrides: {}, config: {},
          receive: { mode: "alerts", close: "sender" }, created_by: "admin", created_ms: 0, last_ms: 0 }] });
      }
      if (url.endsWith("/api/event-adapters")) {
        return jsonResponse({ adapters: [
          { name: "alertmanager", version: 1, description: "", builtin: true, by: "library", ms: 0,
            defaults: { mode: "alerts", close: "sender", incidents: false } },
          { name: "incident-webhook", version: 1, description: "", builtin: true, by: "library", ms: 0,
            defaults: { mode: "incidents", close: "sender", incidents: true } },
        ] });
      }
      if (url.endsWith("/api/incident-status")) {
        return jsonResponse({ processor: { enabled: true }, queued: 0, waiting_alerts: 0, dead: [], last_tick_ms: 0, last_tick_took_ms: 0,
          parsed_total: 0, incidents_total: 0, rejected_rate_total: 0, rejected_full_total: 0, settings: { tick_sec: 60 } });
      }
      return jsonResponse({});
    });
    renderWithProviders(<EventSourcesPage me={ADMIN_ME} />);
    expect(await screen.findByText("alerts · close: sender")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /New source/i }));
    fireEvent.change(screen.getByLabelText("Source name"), { target: { value: "tool" } });
    fireEvent.change(screen.getByLabelText("Preset (adapter)"), { target: { value: "incident-webhook" } });
    expect(screen.getByLabelText("Mode")).toHaveValue("incidents");
    expect(screen.queryByLabelText("By")).toBeNull();
    // Editable: this tool never sends a resolve, so its incidents close manually.
    fireEvent.change(screen.getByLabelText("Closed by"), { target: { value: "manual" } });
    // It signs its requests in a header of its own, with several values while it rotates its secret.
    fireEvent.change(screen.getByLabelText(/HMAC secret/), { target: { value: "s3cret" } });
    fireEvent.change(screen.getByLabelText("Signature header"), { target: { value: "X-Tool-Signature" } });
    fireEvent.change(screen.getByLabelText("Format"), { target: { value: "v1=<hex>" } });
    fireEvent.click(screen.getByLabelText("several values (rotation)"));
    fireEvent.click(screen.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0]).toMatchObject({
      name: "tool",
      adapter: "incident-webhook",
      config: { secret: "s3cret" },
      overrides: { close: "manual", signature: { header: "X-Tool-Signature", format: "v1=<hex>", list: true } },
    });
    expect((posts[0].overrides as Record<string, unknown>).mode).toBeUndefined();
  });

});

describe("event sources: edit and built-in rows", () => {
  const adapters = {
    adapters: [
      { name: "generic", version: 1, description: "", builtin: true, by: "library", ms: 0,
        defaults: { mode: "alerts", close: "sender", incidents: false } },
    ],
  };
  const status = { processor: { enabled: true }, queued: 0, waiting_alerts: 0, dead: [], last_tick_ms: 0, last_tick_took_ms: 0,
    parsed_total: 0, incidents_total: 0, rejected_rate_total: 0, rejected_full_total: 0, settings: { tick_sec: 60 } };

  it("edits a source's receiving settings; built-in sources are switched, not edited; the processor is switched here", async () => {
    const patches: Array<{ url: string; body: Record<string, unknown> }> = [];
    const posts: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (method === "PATCH") {
        patches.push({ url, body: JSON.parse(String(init?.body)) });
        return jsonResponse({ name: "tool", receive: { mode: "alerts", close: "manual" } });
      }
      if (method === "PUT") {
        posts.push(url);
        return jsonResponse({ enabled: false });
      }
      if (method === "POST") {
        posts.push(url);
        if (url.endsWith("/token")) return jsonResponse({ name: "tool", token: "vevt_fresh_token_7777", url: "/api/hook/event/tool" });
        return jsonResponse({});
      }
      if (url.endsWith("/api/incident-processor")) return jsonResponse({ enabled: false });
      if (url.endsWith("/recent")) return jsonResponse({ name: "watcher", alerts_7d: 12 });
      if (url.endsWith("/api/event-sources")) {
        return jsonResponse({ sources: [
          { name: "tool", channel: "webhook", adapter: "generic", overrides: {}, config: { url: "/api/hook/event/tool", token_hint: "vevt_…ab12" },
            builtin: false, enabled: true,
            receive: { mode: "alerts", close: "sender" }, created_by: "admin", created_ms: 0, last_ms: 0 },
          { name: "watcher", channel: "watcher", adapter: "native", overrides: {}, config: { built_in: "AI schedule findings" }, builtin: true,
            enabled: true, receive: { mode: "alerts", close: "sender" }, created_by: "vserv", created_ms: 0, last_ms: 0 },
        ] });
      }
      if (url.endsWith("/api/event-adapters")) return jsonResponse(adapters);
      if (url.endsWith("/api/incident-status")) return jsonResponse(status);
      return jsonResponse({});
    });
    renderWithProviders(<EventSourcesPage me={ADMIN_ME} />);
    await screen.findByText("alerts · close: sender");
    // The incident processor is switched here.
    fireEvent.click(screen.getByRole("switch", { name: "Incident processor" }));
    await waitFor(() => expect(posts).toContain("/api/incident-processor"));
    // Built-in sources: a switch, no token and no revoke.
    const builtins = screen.getByRole("table", { name: "Built-in sources" });
    expect(within(builtins).getByText("watcher")).toBeInTheDocument();
    fireEvent.click(within(builtins).getByRole("switch", { name: "watcher enabled" }));
    await waitFor(() => expect(posts).toContain("/api/event-sources/watcher/disable"));
    const webhooks = screen.getByRole("table", { name: "Webhook sources" });
    expect(within(webhooks).queryByText("watcher")).toBeNull();
    // A built-in row opens its own detail: switch, last event, alerts in 7 days.
    fireEvent.click(within(builtins).getByLabelText("Open watcher"));
    expect(window.location.hash).toBe("#settings/event/watcher");
    const bi = await screen.findByRole("dialog", { name: "Built-in source watcher" });
    expect(await within(bi).findByTestId("builtin-recent")).toHaveTextContent("12");
    fireEvent.click(within(bi).getAllByRole("button", { name: "Close" }).at(-1)!);
    expect(window.location.hash).toBe("#settings/event");
    // The whole row opens it, also from the keyboard; the hash keeps it.
    fireEvent.keyDown(within(webhooks).getByLabelText("Open tool"), { key: "Enter" });
    expect(window.location.hash).toBe("#settings/event/tool");
    const dialog = await screen.findByRole("dialog", { name: "Webhook source tool" });
    // Connection: the hint only; a new token is shown once and fills the example.
    expect(within(dialog).getByTestId("token-hint")).toHaveTextContent("vevt_…ab12");
    expect(within(dialog).getByTestId("event-curl-example")).toHaveTextContent("TOKEN='<token>'");
    fireEvent.click(within(dialog).getByRole("button", { name: "Issue new token" }));
    expect(screen.getByText("The current token stops working immediately; update the sending tool with the new one.")).toBeInTheDocument();
    // The panels hold their own controls: not a tab stop, no panel-wide focus ring.
    expect(within(dialog).getByRole("tabpanel", { name: "Connection" })).toHaveAttribute("tabindex", "-1");
    fireEvent.click(screen.getAllByRole("button", { name: "Issue new token" }).at(-1)!);
    await waitFor(() => expect(posts).toContain("/api/event-sources/tool/token"));
    expect(await within(dialog).findByTestId("event-created-token-banner")).toHaveTextContent("vevt_fresh_token_7777");
    expect(within(dialog).getByTestId("event-curl-example")).toHaveTextContent("vevt_fresh_token_7777");
    fireEvent.click(within(dialog).getByRole("tab", { name: /Receiving/ }));
    fireEvent.change(within(dialog).getByLabelText("Closed by"), { target: { value: "manual" } });
    expect(within(dialog).queryByLabelText("Group by")).toBeNull();
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(patches).toHaveLength(1));
    expect(patches[0].url).toContain("/api/event-sources/tool");
    expect(patches[0].body).toEqual({ adapter: "generic", close: "manual" });
  });

  it("re-configures a source whole: adapter with a warning, write-only secret, limits with defaults and resets", async () => {
    const patches: Array<Record<string, unknown>> = [];
    let signed = true;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method || "GET").toUpperCase();
      if (method === "PATCH") {
        const b = JSON.parse(String(init?.body));
        patches.push(b);
        if (b.secret !== undefined) signed = b.secret !== "";
        return jsonResponse({ name: "tool", adapter: b.adapter, signed });
      }
      if (url.endsWith("/api/event-sources")) {
        return jsonResponse({ sources: [
          { name: "tool", channel: "webhook", adapter: "generic", builtin: false, enabled: true,
            overrides: { rate_per_sec: 5 }, config: { url: "/api/hook/event/tool", signed, token_hint: "vevt_…ab12" },
            receive: { mode: "alerts", close: "sender" }, created_by: "admin", created_ms: 0, last_ms: 0 },
        ] });
      }
      if (url.endsWith("/api/event-adapters")) {
        return jsonResponse({ adapters: [
          { name: "generic", version: 1, description: "", builtin: true, by: "library", ms: 0, defaults: { mode: "alerts", close: "sender", incidents: false } },
          { name: "incident-webhook", version: 1, description: "", builtin: true, by: "library", ms: 0, defaults: { mode: "incidents", close: "sender", incidents: true } },
        ] });
      }
      if (url.endsWith("/api/incident-status")) {
        return jsonResponse({ ...status, settings: { tick_sec: 60, rate_per_sec: 100, rate_burst: 1000, fingerprint_by: ["source", "name", "host"] } });
      }
      return jsonResponse({});
    });
    // A deep link opens the source straight away.
    window.history.replaceState(null, "", "#settings/event/tool");
    renderWithProviders(<EventSourcesPage me={ADMIN_ME} />);
    const dialog = await screen.findByRole("dialog", { name: "Webhook source tool" });
    // A stored secret is never filled into the example.
    expect(within(dialog).getByTestId("event-curl-example")).toHaveTextContent("SECRET='<secret>'");
    fireEvent.click(within(dialog).getByRole("tab", { name: /Receiving/ }));
    // Another adapter: values at the old adapter's defaults follow the new one, with a warning.
    fireEvent.change(within(dialog).getByLabelText("Adapter"), { target: { value: "incident-webhook" } });
    expect(within(dialog).getByTestId("adapter-change-warning")).toHaveTextContent("fingerprints change");
    expect(within(dialog).getByLabelText("Mode")).toHaveValue("incidents");
    // Limits show the global default; a reset goes back to it.
    expect(within(dialog).getByLabelText("Rate (events per second)")).toHaveValue("5");
    expect(within(dialog).getByText("Rate default:")).toHaveTextContent("100");
    fireEvent.click(within(dialog).getByRole("button", { name: "Reset Rate to the default" }));
    expect(within(dialog).getByLabelText("Rate (events per second)")).toHaveValue("");
    expect(within(dialog).queryByLabelText("Open at level")).toBeNull();
    // The secret is write-only: replace it with one typed here.
    expect(within(dialog).getByText(/HMAC secret: set \(never shown\)/)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByLabelText("Replace"));
    fireEvent.change(within(dialog).getByLabelText("New secret"), { target: { value: "typed-here-123" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(patches).toHaveLength(1));
    expect(patches[0]).toEqual({ adapter: "incident-webhook", secret: "typed-here-123" });
    // Only a secret typed in this session fills the example.
    fireEvent.click(await within(dialog).findByRole("tab", { name: "Connection" }));
    expect(within(dialog).getByTestId("event-curl-example")).toHaveTextContent("SECRET='typed-here-123'");
  });



});

describe("Slack setup", () => {
  const chat = "/api/settings/chat";
  const initial = {
    mode: "socket",
    configured: true,
    bot_token_hint: "1234",
    app_token_hint: "abcd",
    app_home_decide_max: "warning",
    rules: [],
    links: 1,
    allow_email_match: true,
    events: ["approvals", "deploys", "proposals", "results"],
  };
  function renderChat(
    handler: (url: string, init?: RequestInit) => Response | Promise<Response> | undefined,
    admin = true,
  ) {
    const mock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const response = handler(url, init);
      if (response) return response;
      if (url === chat) return jsonResponse(initial);
      if (url === chat + "/status")
        return jsonResponse({
          mode: "socket",
          configured: true,
          status: "connected",
          team_name: "Test team",
          bot_name: "virca",
        });
      if (url === chat + "/channels")
        return jsonResponse({
          channels: [
            { id: "C1", name: "ops", is_private: true },
            { id: "C2", name: "alerts" },
          ],
        });
      if (url === "/api/roles") return jsonResponse({ roles: [{ name: "operator" }] });
      return jsonResponse({});
    });
    const me = admin ? ADMIN_ME : { ...ADMIN_ME, permissions: ["settings.manage"] };
    renderWithProviders(<SettingsLayout me={me} route={parseHash("#settings/chat")} />);
    return mock;
  }
  it("switches Socket, HTTP and Off, saves only connection fields and retains auth errors after reloading", async () => {
    let config = initial;
    let saved: unknown;
    const mock = renderChat((url, init) => {
      if (url !== chat) return;
      if (init?.method === "PUT") {
        saved = JSON.parse(String(init.body));
        config = { ...config, mode: "http", app_home_decide_max: "minor" };
        return jsonResponse({ ...config, auth: { ok: false, error: "invalid_auth" } });
      }
      return jsonResponse(config);
    }, false);
    const mode = await screen.findByLabelText("Connection mode");
    expect(mode).toHaveValue("socket");
    expect(screen.getByLabelText(/App-level token/)).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("App Home decision ceiling")).toHaveValue("warning");
    expect(screen.queryByText("Step 4 · Link people")).toBeNull();
    fireEvent.change(mode, { target: { value: "off" } });
    expect(screen.queryByLabelText(/App-level token/)).toBeNull();
    expect(screen.queryByText("Create Slack App & copy tokens")).toBeNull();
    fireEvent.change(mode, { target: { value: "http" } });
    fireEvent.change(screen.getByLabelText(/Bot token/), { target: { value: "mock-bot" } });
    fireEvent.change(screen.getByLabelText(/Signing secret/), { target: { value: "mock-signing" } });
    fireEvent.change(screen.getByLabelText("VIRCA address"), { target: { value: " https://ui.test/ " } });
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    expect(await screen.findByText("invalid_auth")).toBeInTheDocument();
    expect(saved).toEqual({
      mode: "http",
      agent_view: false,
      bot_token: "mock-bot",
      signing_secret: "mock-signing",
      app_token: null,
      web_url: "https://ui.test",
      api_base: "",
    });
    expect(screen.getByLabelText(/Bot token/)).toHaveValue("");
    expect(screen.getByLabelText(/Signing secret/)).toHaveValue("");
    expect(screen.getByLabelText("App Home decision ceiling")).toHaveValue("minor");
    expect(mock.mock.calls.filter(([url, init]) => url === chat && init?.method === "GET")).toHaveLength(2);
    expect(mock.mock.calls.some(([url]) => url === "/api/chat/links")).toBe(false);
  });
  it("clears secondary secrets when leaving a mode and sends only the active one", async () => {
    let saved: unknown;
    renderChat((url, init) => {
      if (url !== chat || init?.method !== "PUT") return;
      saved = JSON.parse(String(init.body));
      return jsonResponse({ ...initial, mode: "http" });
    });
    const mode = await screen.findByLabelText("Connection mode");
    fireEvent.change(screen.getByLabelText(/App-level token/), { target: { value: "xapp-draft" } });
    fireEvent.change(mode, { target: { value: "http" } });
    fireEvent.change(screen.getByLabelText(/Signing secret/), { target: { value: "mock-draft" } });
    fireEvent.change(mode, { target: { value: "socket" } });
    expect(screen.getByLabelText(/App-level token/)).toHaveValue("");
    fireEvent.change(screen.getByLabelText(/App-level token/), { target: { value: "xapp-unused" } });
    fireEvent.change(mode, { target: { value: "http" } });
    expect(screen.getByLabelText(/Signing secret/)).toHaveValue("");
    fireEvent.change(screen.getByLabelText(/Signing secret/), { target: { value: " mock-active " } });
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await screen.findByText("Slack settings saved.");
    expect(saved).toMatchObject({ mode: "http", app_token: null, signing_secret: "mock-active" });
  });
  it("preserves the other section's draft and the sent banner across both saves", async () => {
    let config = { ...initial, web_url: "" };
    let connectionBody: unknown;
    renderChat((url, init) => {
      if (url === chat + "/test") return jsonResponse({ sent: true });
      if (url !== chat) return;
      if (init?.method === "PUT") {
        const body = JSON.parse(String(init.body));
        if (body.rules) config = { ...config, rules: body.rules, app_home_decide_max: "minor" };
        else {
          connectionBody = body;
          config = { ...config, mode: body.mode, web_url: body.web_url };
        }
      }
      return jsonResponse(config);
    });
    await screen.findByText("[private] #ops (C1)");
    fireEvent.change(screen.getByLabelText("Channel"), { target: { value: "C1" } });
    fireEvent.click(screen.getByRole("button", { name: "Send test" }));
    await screen.findByText(/^Sent\. Next/);
    fireEvent.change(screen.getByLabelText("Connection mode"), { target: { value: "http" } });
    fireEvent.change(screen.getByLabelText("VIRCA address"), { target: { value: "https://draft.test" } });
    fireEvent.click(screen.getByText("Add channel"));
    fireEvent.change(screen.getAllByLabelText("Channel")[1], { target: { value: "C1" } });
    fireEvent.change(screen.getByLabelText("Name (note)"), { target: { value: " saved " } });
    fireEvent.click(screen.getByText("Save rules"));
    await waitFor(() => expect(screen.getByLabelText("Name (note)")).toHaveValue("saved"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save connection" })).toBeEnabled());
    expect(screen.getByLabelText("Connection mode")).toHaveValue("http");
    expect(screen.getByLabelText("VIRCA address")).toHaveValue("https://draft.test");
    expect(screen.getByLabelText("App Home decision ceiling")).toHaveValue("minor");
    expect(screen.getByText(/^Sent\. Next/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Name (note)"), { target: { value: "unsaved" } });
    fireEvent.change(screen.getByLabelText(/Signing secret/), { target: { value: "mock-signing" } });
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() => expect(screen.getByLabelText(/Signing secret/)).toHaveValue(""));
    expect(connectionBody).not.toHaveProperty("app_home_decide_max");
    expect(screen.getByLabelText("Name (note)")).toHaveValue("unsaved");
    expect(screen.getByText(/^Sent\. Next/)).toBeInTheDocument();
  });
  it("sends the App Home decision ceiling only when changed", async () => {
    const writes: unknown[] = [];
    renderChat((url, init) => {
      if (url !== chat || init?.method !== "PUT") return;
      writes.push(JSON.parse(String(init.body)));
      return jsonResponse(initial);
    });
    await screen.findByLabelText("App Home decision ceiling");
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await screen.findByText("Slack settings saved.");
    expect(writes[0]).not.toHaveProperty("app_home_decide_max");
    await waitFor(() => expect(screen.getByRole("button", { name: "Save connection" })).toBeEnabled());
    fireEvent.change(screen.getByLabelText("App Home decision ceiling"), { target: { value: "minor" } });
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() => expect(writes[1]).toHaveProperty("app_home_decide_max", "minor"));
  });
  it("keeps credentials when switching off and removes them only with the explicit command", async () => {
    const writes: unknown[] = [];
    let config = { ...initial };
    renderChat((url, init) => {
      if (url !== chat) return;
      if (init?.method === "PUT") {
        const payload = JSON.parse(String(init.body));
        writes.push(payload);
        config = payload.remove_secrets
          ? { ...config, bot_token_hint: "", app_token_hint: "" }
          : { ...config, mode: "off", configured: false };
      }
      return jsonResponse(config);
    });
    fireEvent.change(await screen.findByLabelText("Connection mode"), { target: { value: "off" } });
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Send test" })).toBeDisabled());
    expect(writes[0]).toEqual({
      mode: "off",
      bot_token: null,
      app_token: null,
      signing_secret: null,
      web_url: "",
      api_base: "",
      agent_view: false,
    });
    expect(screen.getByLabelText(/Bot token/)).toHaveValue("");
    fireEvent.click(screen.getByText("Remove secrets"));
    fireEvent.click(within(await screen.findByRole("dialog")).getByText("Remove secrets"));
    await waitFor(() => expect(screen.queryByText("Remove secrets")).toBeNull());
    expect(writes[1]).toEqual({ remove_secrets: true });
  });
  it("renders the HTTP manifest using the edited origin, ignores stale responses and skips Off", async () => {
    let resolveOld!: (r: Response) => void;
    const pending = new Promise<Response>((resolve) => {
      resolveOld = resolve;
    });
    const urls: string[] = [];
    renderChat((url) => {
      if (url === chat + "/status") return jsonResponse({ mode: "socket", status: "disconnected", configured: false });
      if (!url.startsWith(chat + "/manifest?")) return;
      urls.push(url);
      return urls.length === 1
        ? pending
        : jsonResponse({ yaml: "http manifest", deep_link: "https://slack.test/create" });
    });
    const mode = await screen.findByLabelText("Connection mode");
    await waitFor(() => expect(urls).toHaveLength(1));
    fireEvent.change(mode, { target: { value: "http" } });
    fireEvent.click(screen.getByLabelText(/Include Slack AI Agent View/));
    fireEvent.change(screen.getByLabelText("VIRCA address"), { target: { value: "https://public.test/" } });
    const link = await screen.findByRole("link", { name: "Create Slack App" });
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(link).toHaveAttribute("target", "_blank");
    expect(urls[1]).toBe(chat + "/manifest?mode=http&agent_view=1&web_url=https%3A%2F%2Fpublic.test");
    expect(screen.getByText("https://public.test/api/chat/slack/interact")).toBeInTheDocument();
    resolveOld(jsonResponse({ yaml: "stale", deep_link: "https://stale.test" }));
    fireEvent.click(screen.getByText("Copy YAML"));
    expect(await screen.findByText(/Clipboard unavailable/)).toBeInTheDocument();
    expect(screen.getByText("http manifest")).toBeInTheDocument();
    fireEvent.change(mode, { target: { value: "off" } });
    expect(screen.queryByText("Copy YAML")).toBeNull();
    expect(urls).toHaveLength(2);
  });
  it("keeps unknown channel IDs through refresh, shows test hints and submits only normalized rules", async () => {
    let sent: unknown;
    let ruleBody: unknown;
    let tests = 0;
    renderChat((url, init) => {
      if (url === chat + "/channels?refresh=1") return jsonResponse({ error: "scope missing" }, 502);
      if (url === chat + "/test") {
        sent = JSON.parse(String(init?.body));
        return ++tests === 1 ? jsonResponse({ error: "not_in_channel" }, 502) : jsonResponse({ sent: true });
      }
      if (url === chat && init?.method === "PUT") {
        ruleBody = JSON.parse(String(init.body));
        return jsonResponse(initial);
      }
    });
    await screen.findByText("[private] #ops (C1)");
    fireEvent.change(screen.getByLabelText("Channel id"), { target: { value: " CNEW " } });
    fireEvent.click(screen.getByText("Refresh channels"));
    expect(await screen.findByText(/Could not load channels: scope missing/)).toBeInTheDocument();
    expect(screen.getByLabelText("Channel")).toHaveValue("CNEW");
    fireEvent.click(screen.getByRole("button", { name: "Send test" }));
    expect(await screen.findByText(/not_in_channel.*invite @virca/)).toBeInTheDocument();
    expect(sent).toEqual({ channel: "CNEW" });
    fireEvent.click(screen.getByRole("button", { name: "Send test" }));
    await screen.findByText("Sent. Next: add a channel rule below (Step 3).");
    expect(screen.getByText("✓ 2. Invite & test")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Add channel"));
    fireEvent.change(screen.getAllByLabelText("Channel")[1], { target: { value: "C1" } });
    expect(screen.getByLabelText("Name (note)")).toHaveValue("#ops");
    fireEvent.change(screen.getByLabelText("Name (note)"), { target: { value: "Notes" } });
    fireEvent.change(screen.getAllByLabelText("Channel")[1], { target: { value: "C2" } });
    fireEvent.change(screen.getByLabelText("Groups (any)"), { target: { value: "dev, , prod" } });
    fireEvent.change(screen.getByLabelText("Who decides here"), { target: { value: " operator " } });
    fireEvent.click(screen.getByLabelText("results"));
    fireEvent.click(screen.getByLabelText(/Notify only/));
    fireEvent.click(screen.getByText("Save rules"));
    await waitFor(() =>
      expect(ruleBody).toEqual({
        rules: [
          {
            channel: "C2",
            name: "Notes",
            events: ["approvals", "results"],
            groups: ["dev", "prod"],
            tags: [],
            roles: ["operator"],
            notify_only: true,
          },
        ],
      }),
    );
  });
  it("polls until connected and keeps delivery history when a refresh fails", async () => {
    let count = 0,
      errors = 0;
    renderChat((url) => {
      if (url === chat + "/status" && count++ === 0)
        return jsonResponse({ mode: "socket", status: "reconnecting", last_error: "network interrupted" });
      if (url === chat + "/errors")
        return errors++
          ? jsonResponse({ error: "history unavailable" }, 502)
          : jsonResponse({
              errors: [{ id: 1, op: "send", kind: "approval", error: "channel_missing", failed_ms: 100 }],
            });
    });
    await screen.findByText("Reconnecting");
    await screen.findByText("Connected via Socket Mode · @virca · Test team");
    expect(count).toBe(2);
    fireEvent.click(screen.getAllByText("Refresh")[1]);
    await screen.findByText("history unavailable");
    expect(screen.getByText("channel_missing")).toBeInTheDocument();
  });
});

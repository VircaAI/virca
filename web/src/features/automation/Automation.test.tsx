// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FlowRunStarted, GroupRunStarted, MeResponse, PendingApproval, SyntaxResponse } from "../../api/types";
import type { CodeEditorProps } from "../../components/editor/LazyCodeEditor";
import { parseServerDiagnostics } from "../../components/editor/LazyCodeEditor";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { busyRuns, parseParamSpecs, RunScriptDialog } from "./RunScriptDialog";
import { BooksPage, FlowsPage } from "./ScriptsPage";

// Keep real parseServerDiagnostics, replace the lazy CodeMirror DOM wrapper with a controlled textarea in jsdom.
vi.mock("../../components/editor/LazyCodeEditor", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../components/editor/LazyCodeEditor")>();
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

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const ADMIN_ME: MeResponse = {
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions: [
    "view",
    "function.write",
    "function.undeploy",
    "function.delete",
    "deploy.request",
    "book.write",
    "book.delete",
    "flow.review",
    "run.execute",
    "self.decide",
  ],
  level: "critical",
  csrf: "csrf-tok",
  welcome_seen: true, vgent_port: 7800,
};

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

describe("Automation editors & RunScriptDialog", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockReset();
    window.location.hash = "";
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const groupsFixture = {
    groups: [
      {
        name: "app-linux",
        os: "linux",
        hosts: [{ id: "vid-1", hostname: "app-01", tags: ["prod"], connected: false }],
      },
      { name: "empty", hosts: [] },
    ],
  };

  describe("1. @param header parser and host picker in RunScriptDialog", () => {
    it("parses typed @param directives including defaults, min/max, enum, required, and hosts", () => {
      const src = `/**
 * @description = Checks disk usage
 * @param       = threshold: number = 85, required, min 10, max 100, "Usage % threshold"
 * @param       = mode: enum(fast|full) = fast, optional, "Scan mode"
 * @param       = dry_run: bool = true, "Dry run only"
 * @param       = hosts: hosts, required, "Target hosts"
 */
ACTION "Disk Check" {
  STEP "check" { ok(); }
}`;
      const specs = parseParamSpecs(src);
      expect(specs).toHaveLength(4);
      expect(specs[0]).toEqual({
        name: "threshold",
        type: "number",
        defaultValue: "85",
        required: true,
        min: 10,
        max: 100,
        label: "Usage % threshold",
        choices: [],
      });
      expect(specs[1]).toEqual({
        name: "mode",
        type: "enum",
        defaultValue: "fast",
        required: false,
        min: undefined,
        max: undefined,
        label: "Scan mode",
        choices: ["fast", "full"],
      });
      expect(specs[2]).toEqual({
        name: "dry_run",
        type: "bool",
        defaultValue: "true",
        required: false,
        min: undefined,
        max: undefined,
        label: "Dry run only",
        choices: [],
      });
      expect(specs[3]).toEqual({
        name: "hosts",
        type: "hosts",
        defaultValue: undefined,
        required: true,
        min: undefined,
        max: undefined,
        label: "Target hosts",
        choices: [],
      });
    });

    it("defaults to all hosts of a nonempty group and generates typed param inputs", async () => {
      fetchMock.mockImplementation(async () => jsonRes(groupsFixture));
      const bookSrc = `/**
 * @param = who: string = world, optional, "Name to greet"
 * @param = count: number = 3, min 1, max 10, "Repeat count"
 */
ACTION "Hello" { STEP "greet" { ok(); } }`;

      renderWithProviders(<RunScriptDialog open onOpenChange={() => {}} kind="book" name="hello" source={bookSrc} />);

      expect(await screen.findByLabelText("Action group")).toHaveValue("app-linux");
      expect(screen.queryByText(/empty/)).toBeNull();
      const all = screen.getByLabelText("All hosts in the group");
      expect(all).toBeChecked();
      fireEvent.click(all);
      fireEvent.click(screen.getByLabelText(/app-01/));
      fireEvent.click(all);
      fireEvent.click(all);
      expect(screen.getByLabelText(/app-01/)).not.toBeChecked();
      fireEvent.click(screen.getByRole("button", { name: "Run" }));
      expect(await screen.findByText("Pick at least one host, or All hosts.")).toBeInTheDocument();
      // Typed parameter inputs rendered with defaults
      const whoInput = screen.getByLabelText(/who/) as HTMLInputElement;
      const countInput = screen.getByLabelText(/count/) as HTMLInputElement;
      expect(whoInput.value).toBe("world");
      expect(countInput.type).toBe("number");
      expect(countInput.value).toBe("3");
    });
  });

  describe("2. /api/syntax starter template injection on #books/new and #flows/new", () => {
    const syntaxPayload: SyntaxResponse = {
      book_builtins: ["report", "ok", "param"],
      flow_builtins: ["book_run", "report", "ok"],
      functions: [{ name: "disk_usage", import: "disk", severity: "normal", description: "Disk use per mount" }],
      templates: {
        book: '/**\n */\nACTION "Hello" { STEP "s" { ok(); } }\n',
        flow: '/**\n * @param = hosts: hosts, required, "Hosts"\n */\nACTION "Flow" { STEP "s" { ok(); } }\n',
      },
    };

    it("injects templates.book from /api/syntax on #books/new", async () => {
      fetchMock.mockImplementation(async (input) => {
        if (String(input) === "/api/syntax") return jsonRes(syntaxPayload);
        return jsonRes({});
      });

      renderWithProviders(<BooksPage me={ADMIN_ME} route={parseHash("#books/new")} />);

      const editor = (await screen.findByTestId("code-editor-input")) as HTMLTextAreaElement;
      await waitFor(() => {
        expect(editor.value).toBe(syntaxPayload.templates.book);
      });
      expect(screen.getByTestId("function-catalog-sidebar")).toHaveTextContent("disk_usage");
    });

    it("injects templates.flow from /api/syntax on #flows/new", async () => {
      fetchMock.mockImplementation(async (input) => {
        if (String(input) === "/api/syntax") return jsonRes(syntaxPayload);
        return jsonRes({});
      });

      renderWithProviders(<FlowsPage me={ADMIN_ME} route={parseHash("#flows/new")} />);

      const editor = (await screen.findByTestId("code-editor-input")) as HTMLTextAreaElement;
      await waitFor(() => {
        expect(editor.value).toBe(syntaxPayload.templates.flow);
      });
    });
  });

  describe("3. Server validation error line mapping & rendering", () => {
    it("maps ActionBook line:col errors, YAML line/col messages, and warnings to diagnostics", () => {
      const diags = parseServerDiagnostics(
        ["12:5: error: unknown function disk_clean", "YAML error at line 4 column 3: bad indent"],
        ["7:2: warning: unused variable tmp"],
      );
      expect(diags).toEqual([
        { line: 12, col: 5, severity: "error", message: "unknown function disk_clean" },
        { line: 4, col: 3, severity: "error", message: "YAML error at line 4 column 3: bad indent" },
        { line: 7, col: 2, severity: "warning", message: "unused variable tmp" },
      ]);
    });

    it("renders validation errors in banner and passes mapped diagnostics to LazyCodeEditor", async () => {
      fetchMock.mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === "/api/syntax") {
          return jsonRes({
            book_builtins: ["ok"],
            flow_builtins: ["ok"],
            functions: [],
            templates: { book: 'ACTION "Bad" {\n  STEP "s" {\n    bad_call();\n  }\n}\n', flow: "" },
          });
        }
        if (url === "/api/scripts/book/validate" && init?.method === "POST") {
          return jsonRes({
            valid: false,
            errors: ["3:5: error: unknown function bad_call"],
            warnings: ["1:1: warning: missing @description"],
            severity: "normal",
          });
        }
        return jsonRes({});
      });

      renderWithProviders(<BooksPage me={ADMIN_ME} route={parseHash("#books/new")} />);

      await waitFor(() => {
        expect((screen.getByTestId("code-editor-input") as HTMLTextAreaElement).value).toContain("bad_call");
      });

      fireEvent.click(screen.getByRole("button", { name: "Validate" }));

      const banner = await screen.findByTestId("validation-banner");
      expect(banner).toHaveTextContent("L3:5");
      expect(banner).toHaveTextContent("unknown function bad_call");
      expect(banner).toHaveTextContent("L1:1");
      expect(banner).toHaveTextContent("missing @description");

      const diagItems = screen.getAllByTestId("editor-diagnostic-item");
      expect(diagItems).toHaveLength(2);
      expect(diagItems[0]).toHaveTextContent("3:5:error:unknown function bad_call");
      expect(diagItems[1]).toHaveTextContent("1:1:warning:missing @description");
    });
  });

  describe("4. Run response branching (pending_approval vs immediate execution)", () => {
    const hostsFixture = [
      {
        virca_id: "vid-1",
        hostname: "app-01",
        action_group: "app-linux",
        os_type: "linux",
        state: "accepted",
        connected: true,
      },
    ];

    it("navigates to #approvals/:id when book execution returns pending_approval", async () => {
      fetchMock.mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === "/api/action-groups") return jsonRes(groupsFixture);
        if (url === "/api/executions" && init?.method === "POST") {
          const pending: PendingApproval = {
            status: "pending_approval",
            approval_id: "apr-42",
            severity: "major",
            run_limit: "minor",
            assignees: ["lead"],
            assign_reason: "chain",
            message: "major severity is above minor",
            person: "",
          };
          return jsonRes(pending);
        }
        return jsonRes({});
      });

      const onOpenChange = vi.fn();
      renderWithProviders(
        <RunScriptDialog
          open
          onOpenChange={onOpenChange}
          kind="book"
          name="restart_app"
          source='ACTION "R" { STEP "s" { ok(); } }'
        />,
      );

      await waitFor(() => {
        expect((screen.getByLabelText("Action group") as HTMLSelectElement).value).toBe("app-linux");
      });

      fireEvent.click(screen.getByRole("button", { name: "Run" }));

      await waitFor(() => {
        expect(window.location.hash).toBe("#approvals/apr-42");
      });
      expect(onOpenChange).toHaveBeenCalledWith(false);
    });

    it("navigates to #runs/exec/:br_exid on immediate book execution", async () => {
      fetchMock.mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === "/api/action-groups") return jsonRes(groupsFixture);
        if (url === "/api/executions" && init?.method === "POST") {
          const started: GroupRunStarted = {
            group: "app-linux",
            runs: [
              {
                br_exid: "9988776655443322",
                host_id: "vid-1",
                hostname: "app-01",
                book: "check_app",
                sent: true,
                status: "sent",
                err_code: "",
                err_msg: "",
              },
            ],
          };
          return jsonRes(started);
        }
        return jsonRes({});
      });

      const onOpenChange = vi.fn();
      renderWithProviders(
        <RunScriptDialog
          open
          onOpenChange={onOpenChange}
          kind="book"
          name="check_app"
          source='ACTION "C" { STEP "s" { ok(); } }'
        />,
      );

      await waitFor(() => {
        expect((screen.getByLabelText("Action group") as HTMLSelectElement).value).toBe("app-linux");
      });

      fireEvent.click(screen.getByRole("button", { name: "Run" }));

      await waitFor(() => {
        expect(window.location.hash).toBe("#runs/exec/9988776655443322");
      });
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/executions",
        expect.objectContaining({
          body: JSON.stringify({ group: "app-linux", targets: "all", book: "check_app", params: {}, purpose: "" }),
        }),
      );
      expect(onOpenChange).toHaveBeenCalledWith(false);
    });

    it("shows each host's error when a group run reached no host", async () => {
      fetchMock.mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === "/api/action-groups") return jsonRes(groupsFixture);
        if (url === "/api/executions" && init?.method === "POST") {
          const started: GroupRunStarted = {
            group: "app-linux",
            runs: [
              {
                br_exid: "1",
                host_id: "vid-1",
                hostname: "app-01",
                book: "check_app",
                sent: false,
                status: "rejected",
                err_code: "offline",
                err_msg: "host is not connected",
              },
            ],
          };
          return jsonRes(started);
        }
        return jsonRes({});
      });
      window.location.hash = "";
      const onOpenChange = vi.fn();
      renderWithProviders(
        <RunScriptDialog open onOpenChange={onOpenChange} kind="book" name="check_app" source='ACTION "C" { STEP "s" { ok(); } }' />,
      );
      await waitFor(() => {
        expect((screen.getByLabelText("Action group") as HTMLSelectElement).value).toBe("app-linux");
      });
      fireEvent.click(screen.getByRole("button", { name: "Run" }));
      expect(await screen.findByText("app-01: offline host is not connected")).toBeInTheDocument();
      expect(onOpenChange).not.toHaveBeenCalled();
      expect(window.location.hash).toBe("");
    });

    it("navigates to #runs/flow/:fw_exid when a flow starts", async () => {
      fetchMock.mockImplementation(async (input, init) => {
        if (String(input) === "/api/hosts") return jsonRes([]);
        if (String(input) === "/api/flows/hello_all/run" && init?.method === "POST") {
          const started: FlowRunStarted = { fw_exid: "fw-77" };
          return jsonRes(started);
        }
        return jsonRes({});
      });
      const onOpenChange = vi.fn();
      renderWithProviders(
        <RunScriptDialog open onOpenChange={onOpenChange} kind="flow" name="hello_all" source='ACTION "F" { STEP "s" { ok(); } }' />,
      );
      fireEvent.click(await screen.findByRole("button", { name: "Run" }));
      await waitFor(() => {
        expect(window.location.hash).toBe("#runs/flow/fw-77");
      });
      expect(onOpenChange).toHaveBeenCalledWith(false);
    });

    it("a flow at its @concurrency is refused with links to the running runs", async () => {
      const msg =
        "flow_busy: flow scan allows 1 run at a time (@concurrency = 1); running: run 1767170000000001 by kim since 2026-12-31 09:30 UTC";
      fetchMock.mockImplementation(async (input, init) => {
        if (String(input) === "/api/hosts") return jsonRes([]);
        if (String(input) === "/api/flows/scan/run" && init?.method === "POST") {
          return new Response(JSON.stringify({ error: msg }), { status: 400, headers: { "content-type": "application/json" } });
        }
        return jsonRes({});
      });
      renderWithProviders(<RunScriptDialog open onOpenChange={() => {}} kind="flow" name="scan" source='/**\n * @concurrency = 1\n */\nACTION "S" { ok(); }' />);
      fireEvent.click(await screen.findByRole("button", { name: "Run" }));
      const link = await screen.findByRole("link", { name: "View running run 1767170000000001" });
      expect(link).toHaveAttribute("href", "#runs/flow/1767170000000001");
      expect(screen.getByText(/allows 1 run at a time/)).toBeInTheDocument();
    });

    it("reads the running runs of a flow_busy refusal only", () => {
      expect(busyRuns("flow_busy: flow a allows 2 runs at once (@concurrency = 2); running: run 11 by kim since x, run 12 by mcp:ai since y")).toEqual(["11", "12"]);
      expect(busyRuns("max_flows_exceeded: run 11 by kim")).toEqual([]);
      expect(busyRuns(null)).toEqual([]);
    });

    it("intersects independent filters, retains hidden selections and sends full host IDs before conditions", async () => {
      let body: unknown;
      fetchMock.mockImplementation(async (input, init) => {
        if (String(input) === "/api/hosts")
          return jsonRes([
            { ...hostsFixture[0], virca_id: "abcdefghijkl", tags: ["prod"] },
            {
              ...hostsFixture[0],
              hostname: "db-02",
              action_group: "db",
              virca_id: "mnopqrstuvwx",
              tags: ["test"],
              connected: false,
            },
            { ...hostsFixture[0], hostname: "forbidden", state: "pending" },
          ]);
        body = JSON.parse(String(init?.body));
        return jsonRes({ fw_exid: "9988776655443321" });
      });
      renderWithProviders(
        <RunScriptDialog
          open
          onOpenChange={() => {}}
          kind="flow"
          name="release"
          source={"@param = leader: host\n@param = nodes: hosts\n@param = 1bad: host\n@param = bad: hostname"}
        />,
      );
      const one = within(await screen.findByRole("group", { name: /leader/ }));
      const many = within(screen.getByRole("group", { name: /nodes/ }));
      expect(screen.getAllByRole("group")).toHaveLength(2);
      expect(one.queryByText("Select shown")).toBeNull();
      expect(one.queryByPlaceholderText("group:web&tag:prod")).toBeNull();
      expect(one.getAllByRole("radio")).toHaveLength(2);
      fireEvent.click(one.getByRole("radio", { name: /db-02/ }));
      fireEvent.change(one.getByLabelText("Group"), { target: { value: "app-linux" } });
      expect(one.getByText("1 selected · 1 shown")).toBeInTheDocument();
      fireEvent.change(many.getByLabelText("Tag"), { target: { value: "prod" } });
      fireEvent.change(many.getByLabelText("Search hostname"), { target: { value: "APP" } });
      fireEvent.click(many.getByText("Select shown"));
      expect(many.getByRole("checkbox")).toBeChecked();
      fireEvent.change(many.getByPlaceholderText("group:web&tag:prod"), {
        target: { value: " tag:stage, , group:db " },
      });
      fireEvent.change(screen.getByLabelText(/Other params/), {
        target: { value: "leader=ignored\nkey=1\nkey=a=b\nflag" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Run" }));
      await waitFor(() =>
        expect(body).toEqual({
          params: { leader: "mnopqrstuvwx", nodes: "abcdefghijkl,tag:stage,group:db", key: "a=b", flag: "" },
          purpose: "",
        }),
      );
    });

    it("navigates to #runs/flow/:id on immediate flow execution", async () => {
      fetchMock.mockImplementation(async (input, init) => {
        const url = String(input);
        if (url === "/api/hosts") return jsonRes(hostsFixture);
        if (url === "/api/flows/rolling_check/run" && init?.method === "POST") {
          return jsonRes({ fw_exid: "9988776655443321" });
        }
        return jsonRes({});
      });

      const onOpenChange = vi.fn();
      const flowSrc = `/**
 * @param = hosts: hosts, required, "Hosts"
 */
ACTION "Rolling" { STEP "s" { ok(); } }`;
      renderWithProviders(
        <RunScriptDialog open onOpenChange={onOpenChange} kind="flow" name="rolling_check" source={flowSrc} />,
      );

      const checkbox = await screen.findByRole("checkbox");
      fireEvent.click(checkbox);
      fireEvent.click(screen.getByRole("button", { name: "Run" }));

      await waitFor(() => {
        expect(window.location.hash).toBe("#runs/flow/9988776655443321");
      });
      expect(onOpenChange).toHaveBeenCalledWith(false);
    });
  });
});

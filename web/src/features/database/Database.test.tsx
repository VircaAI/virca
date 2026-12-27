// SPDX-License-Identifier: AGPL-3.0-only

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeResponse } from "../../api/types";
import { Sidebar } from "../../components/layout/Sidebar";
import { ToastProvider } from "../../components/ui/Toast";
import { parseHash } from "../../router/hashRouter";
import { formatCell, localInputToMs, msToLocalInput, type ColumnInfo } from "./api";
import { DatabasePage, fieldProblem, fieldValue } from "./DatabasePage";

const me = (permissions: string[]): MeResponse => ({
  username: "admin",
  role: "admin",
  roles: ["admin"],
  permissions,
  decide_max: "critical",
  csrf: "t",
  welcome_seen: true,
  vgent_port: 7800,
});

const col = (name: string, kind: ColumnInfo["kind"], extra: Partial<ColumnInfo> = {}): ColumnInfo => ({
  name,
  type: kind === "integer" || kind === "bool" || kind === "timestamp_ms" || kind === "id" ? "INTEGER" : "TEXT",
  pk: 0,
  notnull: true,
  secret: kind === "secret",
  kind,
  label: name,
  description: "",
  values: [],
  ...extra,
});

const columns = [
  col("id", "id", { pk: 1 }),
  col("os", "enum", { values: ["linux", "darwin"], description: "operating system" }),
  col("enabled", "bool"),
  col("created_ms", "timestamp_ms"),
  col("api_key", "secret"),
];
const table = {
  name: "demo",
  description: "Demo table",
  group: "Demo group",
  screens: [],
  rows: 2,
  without_rowid: false,
  read_only: false,
  read_only_reason: null,
  key: ["rowid"],
  columns,
  indexes: [],
};
const rows = [
  { key: { rowid: 1 }, hash: "h1", values: [1, "linux", 1, 1_700_000_000_000, { masked: true, len: 8 }] },
  { key: { rowid: 2 }, hash: "h2", values: [2, "darwin", 0, 0, null] },
];

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

function setup(route: string) {
  const calls = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    if (url === "/api/admin/db") {
      return json({ databases: [{ name: "main", file: "main.db", tables: [table] }], page_max: 500, query_max_rows: 1000, query_timeout_sec: 10 });
    }
    if (url.startsWith("/api/admin/db/main/demo/rows?")) {
      return json({ table: "demo", columns, key: ["rowid"], read_only: false, total: 2, offset: 0, limit: 50, rows });
    }
    return json({ updated: 1, deleted: 1 });
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <DatabasePage me={me(["db.manage"])} route={parseHash(route)} />
      </ToastProvider>
    </QueryClientProvider>,
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("DB Explorer menu", () => {
  it("shows DB Explorer only with db.manage", () => {
    const { unmount } = render(<Sidebar me={me(["audit.read"])} activeView="audit" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.queryByText("DB Explorer")).toBeNull();
    unmount();
    render(<Sidebar me={me(["audit.read", "db.manage"])} activeView="audit" pendingApprovals={0} pendingRequests={0} />);
    expect(screen.getByText("DB Explorer").closest("a")).toHaveAttribute("href", "#database");
  });
});

describe("Table tree", () => {
  it("folds the group of the open table when clicked", async () => {
    setup("#database/main/demo");
    const link = await screen.findByRole("link", { name: /demo/ });
    const group = screen.getByRole("button", { name: /Demo group/ });
    expect(group).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(group);
    await waitFor(() => expect(screen.queryByRole("link", { name: /demo/ })).toBeNull());
    expect(group).toHaveAttribute("aria-expanded", "false");
    expect(link).not.toBeInTheDocument();
  });
});

describe("Database screen", () => {
  it("lists tables, formats cells, edits a row and deletes the selection", async () => {
    const calls = setup("#database/main/demo");
    const link = await screen.findByRole("link", { name: /demo/ });
    expect(link).toHaveAttribute("title", "Demo table");
    expect(await screen.findByText("linux")).toBeInTheDocument();
    expect(screen.getByText("•••• (8)")).toBeInTheDocument();
    expect(screen.getByText("yes")).toBeInTheDocument();
    expect(screen.getByTestId("page-info")).toHaveTextContent("Page 1 of 1 · 2 rows");

    // Row editor: enum select, only changed columns sent with the hash.
    fireEvent.click(screen.getByText("linux"));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/secret, not editable here/)).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^os/), { target: { value: "darwin" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => {
      const put = calls.mock.calls.find(([, init]) => init?.method === "PUT");
      expect(put).toBeTruthy();
      expect(JSON.parse(String(put![1]!.body))).toEqual({ key: { rowid: 1 }, hash: "h1", values: { os: "darwin" } });
    });

    // Select both rows and delete them after confirming.
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(screen.getByLabelText("Select all on this page"));
    fireEvent.click(screen.getByRole("button", { name: /Delete selected \(2\)/ }));
    const confirm = await screen.findByRole("dialog");
    expect(within(confirm).getByText("Delete 2 rows?")).toBeInTheDocument();
    fireEvent.click(within(confirm).getByRole("button", { name: "Delete" }));
    await waitFor(() => {
      const del = calls.mock.calls.find(([url]) => String(url).endsWith("/demo/delete"));
      expect(JSON.parse(String(del![1]!.body)).rows).toHaveLength(2);
    });
  });
});

describe("value kinds", () => {
  it("converts and validates by kind", () => {
    expect(fieldValue(col("n", "integer"), { text: "42", isNull: false })).toBe(42);
    expect(fieldValue(col("b", "bool"), { text: "1", isNull: false })).toBe(1);
    expect(fieldValue(col("s", "text"), { text: "42", isNull: false })).toBe("42");
    expect(fieldValue(col("s", "text"), { text: "x", isNull: true })).toBeNull();
    expect(fieldProblem(col("j", "json"), { text: "{bad", isNull: false })).toMatch(/JSON/);
    expect(fieldProblem(col("j", "json"), { text: '{"a":1}', isNull: false })).toBe("");
    expect(fieldProblem(col("n", "integer"), { text: "1.5", isNull: false })).toMatch(/whole/);
    const ms = 1_700_000_000_000;
    expect(localInputToMs(msToLocalInput(ms))).toBe(ms);
    expect(formatCell(col("t", "timestamp_ms"), 0)).toBe("—");
    expect(formatCell(col("b", "bool"), 0)).toBe("no");
    expect(formatCell(col("d", "duration_sec"), 5)).toBe("5 s");
  });
});

describe("screenLabel", () => {
  it("names views and settings pages, folding aliases", async () => {
    const { screenLabel } = await import("./DatabasePage");
    expect(screenLabel("#books")).toBe("Host Books");
    expect(screenLabel("#settings/limits")).toBe("Settings › Action log limits");
    expect(screenLabel("#lines")).toBe("Approval lines");
    expect(screenLabel("#roles")).toBe("Roles and permissions");
    expect(screenLabel("#settings/alert")).toBe("Settings › Webhook - Event");
  });
});

describe("groupTables", () => {
  it("groups by purpose with internals last", async () => {
    const { groupTables } = await import("./DatabasePage");
    const t = (name: string, group: string) => ({ name, group }) as never;
    const g = groupTables([t("execution", "Runs"), t("sqlite_schema", ""), t("user", "Access"), t("flow_run", "Runs")]);
    expect(g.map((x) => [x.group, x.tables.map((y: { name: string }) => y.name)])).toEqual([
      ["Access", ["user"]],
      ["Runs", ["execution", "flow_run"]],
      ["SQLite internals", ["sqlite_schema"]],
    ]);
  });
});

// SPDX-License-Identifier: AGPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { categoryRows, lastValues, niceTicks, pieSlices, stackSeries, statusRuns } from "./chartMath";
import { parseChartSpec, parseInline, parseMarkdown, safeHref, splitRow } from "./markdown";
import { ReportMarkdown } from "./ReportMarkdown";
import { buildParams } from "./RunPageDialog";
import { splitRunError } from "./api";

// Exact fragments as the page runtime emits them (see the Java reference tests).
const VALUE = '```value\n{"v":1,"label":"Answer","value":42,"fmt":"num0","text":"42"}\n```\n';
const PIE = '```chart\n{"v":1,"type":"pie","title":"OS","series":[{"id":"value","points":[["linux",3],["win",1]]}]}\n```\n';
const TABLE = "| Host | CPU % |\n|---|---:|\n| web\\_1 | 12.5 |\n| a\\|b | 3 |\n\n_2 of 5 rows_\n";
const CALLOUT = "> [!WARNING]\n> **2** disks are over 90%.\n>\n> | Host |\n> |---|\n> | db |\n";

describe("markdown parser", () => {
  it("parses value and chart fences into blocks", () => {
    const blocks = parseMarkdown(VALUE + "\n" + PIE);
    expect(blocks.map((b) => b.t)).toEqual(["value", "chart"]);
    const v = blocks[0]!;
    expect(v.t === "value" && v.spec).toMatchObject({ label: "Answer", value: 42, text: "42" });
    const c = blocks[1]!;
    expect(c.t === "chart" && c.spec.type).toBe("pie");
    expect(c.t === "chart" && c.spec.series[0]!.points).toEqual([["linux", 3], ["win", 1]]);
  });

  it("keeps a broken block visible instead of failing", () => {
    const [b] = parseMarkdown("```chart\n{not json\n```");
    expect(b!.t).toBe("badBlock");
    expect(() => parseChartSpec('{"type":"radar","series":[]}')).toThrow(/unknown chart type/);
  });

  it("parses GFM tables with alignment and escaped pipes", () => {
    const blocks = parseMarkdown(TABLE);
    const t = blocks[0]!;
    expect(t.t).toBe("table");
    if (t.t !== "table") return;
    expect(t.align).toEqual([null, "right"]);
    expect(t.rows[1]).toEqual(["a\\|b", "3"]);
    expect(blocks[1]).toEqual({ t: "para", text: "_2 of 5 rows_" });
    expect(splitRow("| `a|b` | c |")).toEqual(["`a|b`", "c"]);
  });

  it("maps GFM alerts to callout levels and parses their body", () => {
    const [b] = parseMarkdown(CALLOUT);
    expect(b!.t).toBe("callout");
    if (b!.t !== "callout") return;
    expect(b.level).toBe("warn");
    expect(b.blocks.map((x) => x.t)).toEqual(["para", "table"]);
    expect((parseMarkdown("> [!CAUTION]\n> x")[0] as { level: string }).level).toBe("error");
    expect((parseMarkdown("> [!NOTE]\n> x")[0] as { level: string }).level).toBe("info");
  });

  it("parses headings, lists, hr, code and quotes", () => {
    const md = "# Title\n\n- a\n- b\n  - c\n\n1. one\n2. two\n\n---\n\n```sh\nls *\n```\n\n> quoted\n";
    expect(parseMarkdown(md).map((b) => b.t)).toEqual(["heading", "list", "list", "hr", "code", "quote"]);
    const list = parseMarkdown("- a\n- b\n  - c")[0]!;
    expect(list.t === "list" && list.items[1]!.map((b) => b.t)).toEqual(["para", "list"]);
  });

  it("parses inline marks and unescapes runtime escapes", () => {
    expect(parseInline("**bold** and _em_ `co*de` web\\_1")).toEqual([
      { t: "strong", c: [{ t: "text", v: "bold" }] },
      { t: "text", v: " and " },
      { t: "em", c: [{ t: "text", v: "em" }] },
      { t: "text", v: " " },
      { t: "code", v: "co*de" },
      { t: "text", v: " web_1" },
    ]);
    expect(parseInline("snake_case_name")).toEqual([{ t: "text", v: "snake_case_name" }]);
  });

  it("allows only http(s) and hash links", () => {
    expect(safeHref("https://example.com/a")).toBe("https://example.com/a");
    expect(safeHref("#runs/exec/1")).toBe("#runs/exec/1");
    expect(safeHref("javascript:alert(1)")).toBeNull();
    expect(parseInline("[x](javascript:alert(1))")).toEqual([{ t: "text", v: "x" }]);
  });
});

describe("chart math", () => {
  it("computes ticks, stacks and categories", () => {
    expect(niceTicks(0, 87)).toEqual([0, 25, 50, 75, 100]);
    const stacked = stackSeries([
      { id: "a", points: [{ x: 1, y: 1 }, { x: 2, y: 2 }] },
      { id: "b", points: [{ x: 1, y: 3 }] },
    ]);
    expect(stacked[1]!.points).toEqual([{ x: 1, y0: 1, y1: 4 }, { x: 2, y0: 2, y1: 2 }]);
    const spec = parseChartSpec(PIE.split("\n")[1]!);
    expect(categoryRows(spec)).toEqual({ labels: ["linux", "win"], values: [[3, 1]] });
    expect(pieSlices(spec).map((s) => s.share)).toEqual([0.75, 0.25]);
    expect(lastValues({ ...spec, series: [{ id: "x", points: [[1, 5], [2, null]] }] })).toEqual([{ id: "x", value: 5 }]);
    expect(statusRuns([{ x: 0, y: 0 }, { x: 1, y: 0 }, { x: 2, y: 3 }], "zero")).toEqual([
      { from: 0, to: 2, ok: true },
      { from: 2, to: 2, ok: false },
    ]);
  });
});

describe("ReportMarkdown", () => {
  it("renders blocks as components and never injects HTML", () => {
    const md = "# Daily <b>x</b>\n\n" + VALUE + "\n" + PIE + "\n" + TABLE + "\n" + CALLOUT + "\n<script>alert(1)</script>\n";
    const { container } = render(<ReportMarkdown markdown={md} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Daily <b>x</b>");
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(screen.getByText("Answer")).toBeInTheDocument();
    expect(screen.getByText("42")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "OS" })).toBeInTheDocument();
    expect(screen.getByText("web_1")).toBeInTheDocument();
    expect(screen.getByText("a|b")).toBeInTheDocument();
    expect(container.querySelector('.report-callout[data-level="warn"]')).not.toBeNull();
    expect(container.querySelector("td.num")?.textContent).toBe("12.5");
  });

  it("renders a line chart as SVG", () => {
    const md = '```chart\n{"v":1,"type":"line","title":"CPU","unit":"%","series":[{"id":"a","points":[[1700000000000,1],[1700000060000,5]]},{"id":"b","points":[[1700000000000,2]]}]}\n```\n';
    const { container } = render(<ReportMarkdown markdown={md} />);
    expect(container.querySelector("svg polyline")).not.toBeNull();
    expect(screen.getByText("b")).toBeInTheDocument();
  });
});

describe("run params", () => {
  const params = [
    { name: "days", type: "number", min: 1, max: 31, required: true },
    { name: "window", type: "duration" },
    { name: "deep", type: "bool" },
    { name: "level", type: "enum", options: ["a", "b"] },
  ];
  it("types values and checks limits", () => {
    expect(buildParams(params, { days: "7", window: "24h", deep: "true", level: "" })).toEqual({ days: 7, window: "24h", deep: true });
    expect(() => buildParams(params, { days: "40" })).toThrow(/at most 31/);
    expect(() => buildParams(params, { days: "" })).toThrow(/required/);
    expect(() => buildParams(params, { days: "1", window: "soon" })).toThrow(/duration/);
  });
  it("splits line:col from run errors", () => {
    expect(splitRunError("12:5: unknown source")).toEqual({ line: 12, col: 5, message: "unknown source" });
    expect(splitRunError("timeout")).toEqual({ message: "timeout" });
    expect(splitRunError("Line 12:5 - bad", 12, 5)).toEqual({ line: 12, col: 5, message: "bad" });
    expect(splitRunError("param days: required", 0, 0)).toEqual({ message: "param days: required" });
  });
});

describe("pages routes", () => {
  it("routes #pages, #pages/<name> and #pages/run/<id>", async () => {
    const { parseHash } = await import("../../router/hashRouter");
    expect(parseHash("#pages")).toMatchObject({ view: "pages", segments: [] });
    expect(parseHash("#pages/daily_summary")).toMatchObject({ view: "pages", segments: ["daily_summary"] });
    expect(parseHash("#pages/run/pg-1")).toMatchObject({ view: "pages", segments: ["run", "pg-1"] });
    expect(parseHash("#reports").view).toBe("reports");
  });
});

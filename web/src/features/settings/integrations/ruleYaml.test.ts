// SPDX-License-Identifier: AGPL-3.0-only

import { describe, expect, it } from "vitest";
import FIXTURES from "./ruleYaml.fixtures.json";
import { addStep, fixedNote, formatRule, specToYaml, type FormatResult, type RuleKind } from "./ruleYaml";

function ok(f: FormatResult) {
  if (!f.ok) throw new Error(`not formatted: ${JSON.stringify(f.errors)}`);
  return f;
}

describe("rule Format (schema-aware)", () => {
  it("repairs the nested step key on one line and writes steps one key per line", () => {
    const text = [
      "when:",
      "  incident: web-*",
      "do:",
      "- ai: guide: Several alerts in the web group. Find the common cause first; ...",
      "- notify: {}",
      "- book: {name: my_book, host: '{{by.host}}'}",
      "",
    ].join("\n");
    const f = ok(formatRule(text, "responses"));
    expect(f.text).toBe([
      "when:",
      "  incident: web-*",
      "do:",
      "- ai:",
      "    guide: Several alerts in the web group. Find the common cause first; ...",
      "- notify: {}",
      "- book:",
      "    name: my_book",
      "    host: '{{by.host}}'",
      "",
    ].join("\n"));
    expect(fixedNote(f.fixed)).toBe("Format fixed: line 4 ai: guide nested");
    expect(ok(formatRule(f.text, "responses"))).toEqual({ ok: true, text: f.text, fixed: [], warnings: [] });
  });

  it("keeps a value with colons whole, quoted so it stays text", () => {
    const f = ok(formatRule("do:\n- ai: guide: Check: disk first; then logs\n", "responses"));
    expect(f.text).toBe("do:\n- ai:\n    guide: 'Check: disk first; then logs'\n");
    const g = ok(formatRule("do:\n- ask:\n    text: Note: {{incident.title}}\n", "responses"));
    expect(g.text).toBe("do:\n- ask:\n    text: 'Note: {{incident.title}}'\n");
    expect(g.fixed).toEqual([{ line: 3, message: "text: kept the whole value as text" }]);
  });

  it("moves a step key at the wrong indent under the step above that takes it", () => {
    // Valid YAML, wrong place: guide is on the step, not under ai.
    const a = ok(formatRule("do:\n- ai:\n  guide: Look first\n", "responses"));
    expect(a.text).toBe("do:\n- ai:\n    guide: Look first\n");
    expect(a.fixed).toEqual([{ line: 3, message: "moved 'guide' under ai" }]);
    // Not valid YAML: level at the list's indent.
    const b = ok(formatRule("do:\n- book: {name: x}\n- notify: {}\nlevel: critical\n", "responses"));
    expect(b.text).toBe("do:\n- book:\n    name: x\n- notify:\n    level: critical\n");
    expect(fixedNote(b.fixed)).toBe("Format fixed: line 4 moved 'level' under notify");
    // A step key as an item of its own.
    const c = ok(formatRule("do:\n- notify: {}\n- level: warning\n", "responses"));
    expect(c.text).toBe("do:\n- notify:\n    level: warning\n");
    // A step key at the top: the last step that takes it.
    const d = ok(formatRule("do:\n- notify: {}\nlevel: warning\n", "responses"));
    expect(d.text).toBe("do:\n- notify:\n    level: warning\n");
  });

  it("moves when keys and outcomes from the top under when and on", () => {
    const f = ok(formatRule("incident: disk-*\ndo:\n- record: {}\nfailed:\n- notify: {level: critical}\nrecurred: true\n", "responses"));
    expect(f.text).toBe("when:\n  incident: disk-*\n  recurred: true\ndo:\n- record: {}\non:\n  failed:\n  - notify:\n      level: critical\n");
    // recurred is a when key and an outcome: under when when it is a value, under on when it is steps.
    expect(f.fixed.map((d) => d.message)).toEqual(["moved 'incident' under when", "moved 'failed' under on", "moved 'recurred' under when"]);
    expect(f.warnings).toEqual([]);
    const r = ok(formatRule("do:\n- record: {}\nrecurred:\n- ask: {text: back}\n", "responses"));
    expect(r.text).toBe("do:\n- record: {}\non:\n  recurred:\n  - ask:\n      text: back\n");
  });

  it("orders keys by the schema: in a step the kind's keys, then if, then run_as", () => {
    const f = ok(formatRule(
      "run_as: ops\ndo:\n- if: \"{{steps.1.status}} == done\"\n  book: {run_as: me, if: \"a == b\", host: h1, name: n}\non: {failed: [record: {}]}\nwhen: {incident: x}\n",
      "responses",
    ));
    expect(f.text).toBe([
      "when:", "  incident: x",
      "do:", "- book:", "    name: n", "    host: h1", '    if: "a == b"', "    run_as: me",
      '  if: "{{steps.1.status}} == done"',
      "on:", "  failed:", "  - record: {}",
      "run_as: ops", "",
    ].join("\n"));
  });

  it("writes one-line maps and lists as blocks but keeps empty ones", () => {
    const f = ok(formatRule("when: {incident: db, action_groups: [db, web]}\ndo: [notify: {}, record: {}]\n", "responses"));
    expect(f.text).toBe("when:\n  incident: db\n  action_groups:\n  - db\n  - web\ndo:\n- notify: {}\n- record: {}\n");
  });

  it("keeps unknown keys last, with a warning", () => {
    const f = ok(formatRule("color: red\nwhen:\n  incident: x\n  colour: blue\ndo:\n- notify: {lvl: 1}\n", "responses"));
    expect(f.text).toBe("when:\n  incident: x\n  colour: blue\ndo:\n- notify:\n    lvl: 1\ncolor: red\n");
    expect(f.warnings).toEqual([
      { line: 1, message: "unknown key color" },
      { line: 4, message: "unknown key colour in when" },
      { line: 6, message: "unknown key lvl in notify" },
    ]);
  });

  it("keeps comments with the key after them and never folds long strings", () => {
    const long = "x".repeat(150);
    const f = ok(formatRule(`# why this rule\nwhen:\n  incident: disk # the grouping rule\ndo:\n  # first look\n  - ai: {guide: '${long}'}\n`, "responses"));
    expect(f.text).toBe(`# why this rule\nwhen:\n  incident: disk # the grouping rule\ndo:\n# first look\n- ai:\n    guide: '${long}'\n`);
  });

  it("changes nothing when a line still cannot be read, and says where", () => {
    const text = "when:\n  incident: [disk\ndo:\n- notify: {}\n";
    const f = formatRule(text, "responses");
    expect(f.ok).toBe(false);
    if (!f.ok) expect(f.errors[0].line).toBeGreaterThan(1);
    expect(formatRule("- just\n- a list\n", "responses").ok).toBe(false);
  });

  it("formats grouping rules and response defaults by their own keys", () => {
    const g = ok(formatRule("open: {at_least: warning}\nby: [host]\nname: db-*\ntitle: 'db: {{host}}'\ngap: 10m\n", "grouping"));
    expect(g.text).toBe("when:\n  name: db-*\nby:\n- host\ntime:\n  gap: 10m\ntitle: 'db: {{host}}'\nopen:\n  at_least: warning\n");
    const d = ok(formatRule("notify: {to: [{slack: '#ops'}]}\nrun_as: ops_ai\nlevel: warning\n", "defaults"));
    expect(d.text).toBe("run_as: ops_ai\nnotify:\n  to:\n  - slack: '#ops'\n  level: warning\n");
  });

  it("is idempotent, and a canonical rule stays as it is", () => {
    for (const fx of FIXTURES) {
      const f = ok(formatRule(fx.yaml, fx.kind as RuleKind));
      expect({ text: f.text, fixed: f.fixed }, fx.name).toEqual({ text: fx.yaml, fixed: [] });
      expect(ok(formatRule(f.text, fx.kind as RuleKind)).text).toBe(f.text);
    }
  });

  it("writes a stored definition exactly as the server does (fixtures shared with rulesets.rs)", () => {
    for (const fx of FIXTURES) expect(specToYaml(fx.spec, fx.kind as RuleKind), fx.name).toBe(fx.yaml);
  });

  it("Add step appends to do: in the same style", () => {
    const a = ok(addStep("when:\n  incident: db\n", { book: { name: "abc", host: "{{by.host}}" } }));
    expect(a.text).toBe("when:\n  incident: db\ndo:\n- book:\n    name: abc\n    host: '{{by.host}}'\n");
    const b = ok(addStep("do: []\non:\n  failed: [record: {}]\n", { notify: {} }));
    expect(b.text).toBe("do:\n- notify: {}\non:\n  failed:\n  - record: {}\n");
    const c = ok(addStep("do:\n- notify: {}  # first\n", { ai: { guide: "Look: then act" } }));
    expect(c.text).toBe("do:\n- notify: {} # first\n- ai:\n    guide: 'Look: then act'\n");
    expect(ok(addStep("", { record: {} })).text).toBe("do:\n- record: {}\n");
    expect(addStep("when: [x\n", { record: {} }).ok).toBe(false);
  });
});

// SPDX-License-Identifier: AGPL-3.0-only

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const REQUIRED = 'one ancestor element with className "overflow-x-auto", role="region", a non-empty aria-label and tabIndex={0}';

/**
 * Files whose `.virca-table`s predate the rule and are not yet inside a keyboard-scrollable named
 * region, with how many each has. A new unwrapped table anywhere, or a fixed one whose count here
 * was not lowered, fails the test below.
 */
const LEGACY_UNWRAPPED_TABLES: Record<string, number> = {
  "features/about/AboutPage.tsx": 1,
  "features/account/AccountPage.tsx": 2,
  "features/action-logs/ActionLogsPage.tsx": 1,
  "features/ask/AskDetailPage.tsx": 1,
  "features/ask/AskPage.tsx": 1,
  "features/audit/AuditPage.tsx": 1,
  "features/automation/FunctionsPage.tsx": 1,
  "features/automation/ScriptsPage.tsx": 1,
  "features/decisions/ApprovalDetailPane.tsx": 1,
  "features/decisions/DeployDetailPane.tsx": 1,
  "features/decisions/FunctionRequestPane.tsx": 2,
  "features/fleet/ActionGroupsPage.tsx": 1,
  "features/fleet/HostInspectPage.tsx": 2,
  "features/fleet/HostsPage.tsx": 1,
  "features/help/ApprovalHelp.tsx": 1,
  "features/help/HelpPage.tsx": 7,
  "features/help/StepOptions.tsx": 1,
  "features/help/VgentHelp.tsx": 2,
  "features/incidents/IncidentDetailPage.tsx": 3,
  "features/incidents/IncidentsPage.tsx": 3,
  "features/mcp/McpPage.tsx": 1,
  "features/reports/ReportRunPage.tsx": 1,
  "features/reports/ReportsPage.tsx": 2,
  "features/runs/ExecDetailPage.tsx": 2,
  "features/runs/FlowVariables.tsx": 1,
  "features/runs/RunLogPage.tsx": 1,
  "features/runs/RunSignals.tsx": 1,
  "features/schedules/ScheduleDetailPage.tsx": 2,
  "features/schedules/SchedulesPage.tsx": 1,
  "features/server-log/LogViewer.tsx": 1,
  "features/settings/core/ChainPage.tsx": 2,
  "features/settings/core/GeneralPage.tsx": 1,
  "features/settings/core/LimitsPage.tsx": 1,
  "features/settings/core/LinesPage.tsx": 2,
  "features/settings/core/PolicyRules.tsx": 1,
  "features/settings/core/ProposalsPage.tsx": 2,
  "features/settings/integrations/AskSourcesPage.tsx": 1,
  "features/settings/integrations/EventSourcesPage.tsx": 3,
  "features/settings/integrations/IncidentRulesPage.tsx": 2,
  "features/settings/integrations/NotificationsSettingsPage.tsx": 5,
  "features/settings/integrations/SlackDeliveryErrors.tsx": 1,
  "features/users/SlackLinks.tsx": 1,
  "features/users/SlackMapping.tsx": 1,
  "features/users/UsersPage.tsx": 1,
};

type Violation = { file: string; line: number };

/** `const` names in the file bound to a string or template literal, with every initializer seen for each. */
type Consts = Map<string, ts.Expression[]>;

function unwrap(e: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e)) {
    e = e.expression;
  }
  return e;
}

function isStringish(e: ts.Expression): boolean {
  return ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isTemplateExpression(e);
}

function fileConsts(sf: ts.SourceFile): Consts {
  const out: Consts = new Map();
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclarationList(n) && n.flags & ts.NodeFlags.Const) {
      for (const d of n.declarations) {
        const init = d.initializer && unwrap(d.initializer);
        if (ts.isIdentifier(d.name) && init && isStringish(init)) out.set(d.name.text, [...(out.get(d.name.text) ?? []), init]);
      }
    }
    n.forEachChild(visit);
  };
  visit(sf);
  return out;
}

/** The single string const an identifier names, when the file has exactly one. */
function resolved(e: ts.Expression, consts: Consts): ts.Expression | undefined {
  const hits = ts.isIdentifier(e) ? consts.get(e.text) : undefined;
  return hits?.length === 1 ? hits[0] : undefined;
}

/** Every literal text an attribute value could produce (`cn(...)`, ternaries, templates, same-file consts). */
function possibleText(node: ts.Node | undefined, consts: Consts, seen = new Set<string>()): string[] {
  if (!node) return [];
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return [node.text];
  if (ts.isTemplateExpression(node)) {
    return [node.head.text, ...node.templateSpans.flatMap((s) => [...possibleText(s.expression, consts, seen), s.literal.text])];
  }
  if (ts.isIdentifier(node)) {
    const property = ts.isPropertyAccessExpression(node.parent) && node.parent.name === node;
    if (property || seen.has(node.text)) return [];
    const next = new Set(seen).add(node.text);
    return (consts.get(node.text) ?? []).flatMap((init) => possibleText(init, consts, next));
  }
  const out: string[] = [];
  node.forEachChild((child) => {
    out.push(...possibleText(child, consts, seen));
  });
  return out;
}

/**
 * Class tokens an attribute value produces on every path: literals, both branches of a ternary,
 * unconditional helper arguments, and static template or `+` text that whitespace separates from
 * any substitution. `&&`, `||`, object keys and other expressions guarantee nothing.
 */
function guaranteedTokens(node: ts.Node | undefined, consts: Consts, seen = new Set<string>()): Set<string> {
  if (!node) return new Set();
  if (ts.isJsxExpression(node)) return guaranteedTokens(node.expression, consts, seen);
  if (!ts.isExpression(node)) return new Set();
  const e = unwrap(node);
  const joined = (parts: Array<string | null>) =>
    new Set(
      parts
        .map((p) => p ?? "\0")
        .join("")
        .split(/\s+/)
        .filter((t) => t !== "" && !t.includes("\0")),
    );
  const parts = (x: ts.Expression, seen: Set<string>): Array<string | null> => {
    x = unwrap(x);
    if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) return [x.text];
    if (ts.isTemplateExpression(x)) return [x.head.text, ...x.templateSpans.flatMap((s) => [null, s.literal.text])];
    if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken) return [...parts(x.left, seen), ...parts(x.right, seen)];
    const r = resolved(x, consts);
    if (r && ts.isIdentifier(x) && !seen.has(x.text)) return parts(r, new Set(seen).add(x.text));
    return [null];
  };
  if (isStringish(e) || (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) || resolved(e, consts)) {
    return joined(parts(e, seen));
  }
  if (ts.isConditionalExpression(e)) {
    const no = guaranteedTokens(e.whenFalse, consts, seen);
    return new Set([...guaranteedTokens(e.whenTrue, consts, seen)].filter((t) => no.has(t)));
  }
  if (ts.isCallExpression(e)) return new Set(e.arguments.flatMap((a) => [...guaranteedTokens(a, consts, seen)]));
  if (ts.isArrayLiteralExpression(e)) return new Set(e.elements.flatMap((a) => [...guaranteedTokens(a, consts, seen)]));
  return new Set();
}

function attribute(el: ts.JsxOpeningLikeElement, name: string): ts.JsxAttribute | undefined {
  return el.attributes.properties.find(
    (p): p is ts.JsxAttribute => ts.isJsxAttribute(p) && p.name.getText() === name,
  );
}

/** The attribute's value when it is a plain string, `{"..."}`, `{`...`}` or a number literal. */
function constantValue(attr: ts.JsxAttribute | undefined): string | undefined {
  const init = attr?.initializer;
  if (!init) return undefined;
  if (ts.isStringLiteral(init)) return init.text;
  if (!ts.isJsxExpression(init) || !init.expression) return undefined;
  const e = unwrap(init.expression);
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isNumericLiteral(e)) return e.text;
  return undefined;
}

/** A label that renders: non-blank text, or an expression that is not `undefined`, `null`, a boolean or `void`. */
function hasLabel(el: ts.JsxOpeningLikeElement, consts: Consts): boolean {
  const attr = attribute(el, "aria-label");
  if (!attr?.initializer) return false;
  const value = constantValue(attr);
  if (value !== undefined) return value.trim() !== "";
  if (!ts.isJsxExpression(attr.initializer) || !attr.initializer.expression) return false;
  const e = unwrap(attr.initializer.expression);
  const r = resolved(e, consts);
  if (r && !ts.isTemplateExpression(r)) return (r as ts.StringLiteral).text.trim() !== "";
  const k = e.kind;
  const empty = k === ts.SyntaxKind.NullKeyword || k === ts.SyntaxKind.TrueKeyword || k === ts.SyntaxKind.FalseKeyword;
  return !empty && !ts.isVoidExpression(e) && !(ts.isIdentifier(e) && e.text === "undefined");
}

function isScrollRegion(el: ts.JsxOpeningElement, consts: Consts): boolean {
  return (
    guaranteedTokens(attribute(el, "className")?.initializer, consts).has("overflow-x-auto") &&
    constantValue(attribute(el, "role")) === "region" &&
    hasLabel(el, consts) &&
    constantValue(attribute(el, "tabIndex")) === "0"
  );
}

function isVircaTable(el: ts.JsxOpeningLikeElement, consts: Consts): boolean {
  const init = attribute(el, "className")?.initializer;
  return el.tagName.getText() === "table" && possibleText(init, consts).some((text) => text.split(/\s+/).includes("virca-table"));
}

/** `<table className="... virca-table ...">`s with no ancestor element that is a keyboard-scrollable named region. */
function unwrappedVircaTables(file: string, source: string): Violation[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const consts = fileConsts(sf);
  const out: Violation[] = [];
  const wrapped = (table: ts.Node): boolean => {
    for (let child = table, cur = table.parent; cur; child = cur, cur = cur.parent) {
      // A table passed in the element's own attributes is not among its children.
      if (ts.isJsxElement(cur) && child !== cur.openingElement && isScrollRegion(cur.openingElement, consts)) return true;
    }
    return false;
  };
  const visit = (node: ts.Node) => {
    const opening = ts.isJsxElement(node) ? node.openingElement : ts.isJsxSelfClosingElement(node) ? node : undefined;
    if (opening && isVircaTable(opening, consts) && !wrapped(node)) {
      out.push({ file, line: sf.getLineAndCharacterOfPosition(opening.getStart()).line + 1 });
    }
    node.forEachChild(visit);
  };
  visit(sf);
  return out;
}

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) return sourceFiles(full);
    return e.isFile() && e.name.endsWith(".tsx") && !e.name.endsWith(".test.tsx") ? [full] : [];
  });
}

describe("unwrappedVircaTables", () => {
  const count = (body: string) => unwrappedVircaTables("x.tsx", `export const X = () => (${body});`).length;
  const table = '<table className="virca-table"><tbody /></table>';

  it("accepts a table inside one element with all four attributes", () => {
    expect(count(`<div className="overflow-x-auto" role="region" aria-label="Hosts" tabIndex={0}>${table}</div>`)).toBe(0);
    expect(
      count(
        `<section><div className={cn("min-w-0", "overflow-x-auto")} role={"region"} aria-label={t("hosts")} tabIndex="0"><div>${table}</div></div></section>`,
      ),
    ).toBe(0);
    expect(
      count(
        `<div className="overflow-x-auto" role="region" aria-label="Rows" tabIndex={0}>{rows.length ? ${table} : null}</div>`,
      ),
    ).toBe(0);
  });

  it.each([
    ["role", `<div className="overflow-x-auto" aria-label="Hosts" tabIndex={0}>${table}</div>`],
    ["aria-label", `<div className="overflow-x-auto" role="region" tabIndex={0}>${table}</div>`],
    ["blank aria-label", `<div className="overflow-x-auto" role="region" aria-label=" " tabIndex={0}>${table}</div>`],
    ["empty aria-label expression", `<div className="overflow-x-auto" role="region" aria-label={""} tabIndex={0}>${table}</div>`],
    ["tabIndex", `<div className="overflow-x-auto" role="region" aria-label="Hosts">${table}</div>`],
    ["tabIndex={-1}", `<div className="overflow-x-auto" role="region" aria-label="Hosts" tabIndex={-1}>${table}</div>`],
    ["overflow-x-auto", `<div role="region" aria-label="Hosts" tabIndex={0}>${table}</div>`],
    ["split across two ancestors", `<div role="region" aria-label="Hosts"><div className="overflow-x-auto" tabIndex={0}>${table}</div></div>`],
    ["no wrapper", table],
    ["template className", "<table className={`virca-table ${extra}`}><tbody /></table>"],
    ["table in the wrapper's own attributes", `<div className="overflow-x-auto" role="region" aria-label="Hosts" tabIndex={0} render={() => ${table}} />`],
  ])("flags a table whose wrapper lacks %s", (_, body) => {
    expect(count(body)).toBe(1);
  });

  const region = (attrs: string, inner = table) => `<div role="region" tabIndex={0} ${attrs}>${inner}</div>`;
  const scroll = 'className="overflow-x-auto"';

  it.each([
    ["{undefined}", region(`aria-label={undefined} ${scroll}`)],
    ["{null}", region(`aria-label={null} ${scroll}`)],
    ["{false}", region(`aria-label={false} ${scroll}`)],
    ['{"   "}', region(`aria-label={"   "} ${scroll}`)],
    ["{(undefined)}", region(`aria-label={(undefined)} ${scroll}`)],
    ["{``}", region(`aria-label={\`\`} ${scroll}`)],
  ])("flags a wrapper whose aria-label is %s", (_, body) => {
    expect(count(body)).toBe(1);
  });

  it.each([
    ["one ternary branch", region('aria-label="Rows" className={active ? "overflow-x-auto" : ""}')],
    ["&&", region('aria-label="Rows" className={active && "overflow-x-auto"}')],
    ["&& inside cn()", region('aria-label="Rows" className={cn("min-w-0", active && "overflow-x-auto")}')],
    ["an object key", region('aria-label="Rows" className={cn({ "overflow-x-auto": active })}')],
    ["a token joined to a substitution", region("aria-label=\"Rows\" className={`overflow-x-auto${extra}`}")],
  ])("flags a wrapper whose overflow-x-auto is only in %s", (_, body) => {
    expect(count(body)).toBe(1);
  });

  it("accepts overflow-x-auto present on every path", () => {
    for (const cls of [
      'className={wide ? "overflow-x-auto w-full" : "overflow-x-auto"}',
      'className={cn(active && "p-2", "overflow-x-auto")}',
      "className={`overflow-x-auto ${extra}`}",
      'className={"min-w-0 " + "overflow-x-auto"}',
    ]) {
      expect(count(region(`aria-label={label} ${cls}`)), cls).toBe(0);
    }
  });

  it("resolves className consts declared in the same file", () => {
    const file = (decl: string, body: string) => unwrappedVircaTables("x.tsx", `${decl}\nexport const X = () => (${body});`).length;
    expect(file('const style = "virca-table";', "<table className={style} />")).toBe(1);
    expect(file("const style = `virca-table ${dense}`;", "<table className={style} />")).toBe(1);
    expect(file('const style = "virca-table" as const;', '<table className={cn(style, "w-full")} />')).toBe(1);
    expect(file('const style = "w-full";', "<table className={style} />")).toBe(0);
    expect(file('let style = "w-full"; style = "virca-table";', "<table className={style} />")).toBe(0);
    expect(file('const wrap = "overflow-x-auto";', region('aria-label="Rows" className={wrap}', "<table className=\"virca-table\" />"))).toBe(0);
  });

  it("ignores tables without the virca-table class", () => {
    expect(count('<table className="w-full"><tbody /></table>')).toBe(0);
    expect(count('<table className="virca-table-ish"><tbody /></table>')).toBe(0);
    expect(count("<table><tbody /></table>")).toBe(0);
  });
});

describe("virca-table keyboard-scrollable region", () => {
  it("wraps every .virca-table in web/src, apart from the frozen legacy sites", () => {
    const files = sourceFiles(SRC);
    expect(files.length).toBeGreaterThan(50);
    const violations = files.flatMap((f) => unwrappedVircaTables(path.relative(SRC, f).split(path.sep).join("/"), fs.readFileSync(f, "utf8")));
    const actualCounts: Record<string, number> = {};
    for (const v of violations) actualCounts[v.file] = (actualCounts[v.file] ?? 0) + 1;

    const problems: string[] = [];
    for (const file of new Set([...Object.keys(actualCounts), ...Object.keys(LEGACY_UNWRAPPED_TABLES)])) {
      const actual = actualCounts[file] ?? 0;
      const frozen = LEGACY_UNWRAPPED_TABLES[file] ?? 0;
      if (actual > frozen) {
        const lines = violations.filter((v) => v.file === file).map((v) => `src/${file}:${v.line}`);
        problems.push(`${file}: ${actual} unwrapped, ${frozen} allowed (${lines.join(", ")})`);
      } else if (actual < frozen) {
        problems.push(`${file}: ${actual} unwrapped; lower LEGACY_UNWRAPPED_TABLES["${file}"] from ${frozen} to ${actual}`);
      }
    }
    expect(problems, `each <table className="virca-table"> needs ${REQUIRED}:\n${problems.join("\n")}`).toEqual([]);
    expect(actualCounts).toEqual(LEGACY_UNWRAPPED_TABLES);
  });
});

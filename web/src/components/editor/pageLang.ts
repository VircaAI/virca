// SPDX-License-Identifier: AGPL-3.0-only

import { StreamLanguage, type StringStream } from "@codemirror/language";

// ActionPage (.page) highlighting: Markdown text with {%@ %} header, {% %} code and {%= %} print tags.

interface PageState {
  tag: "" | "header" | "code" | "print";
  inBlockComment: boolean;
  inTripleString: boolean;
}

const CONTROL = new Set(["if", "else", "for", "in", "break", "continue", "return", "let"]);
const CONSTANTS = new Set(["true", "false", "null"]);
const VARIABLES = new Set(["params", "this"]);
const OUTPUT_FNS = new Set(["query", "table", "chart", "value", "callout", "fmt", "md_escape", "len"]);

function codeToken(stream: StringStream, state: PageState): string | null {
  if (state.inTripleString) {
    while (!stream.eol()) {
      if (stream.match('"""')) {
        state.inTripleString = false;
        break;
      }
      stream.next();
    }
    return "string";
  }
  if (state.inBlockComment) {
    while (!stream.eol()) {
      if (stream.match("*/")) {
        state.inBlockComment = false;
        break;
      }
      stream.next();
    }
    return "comment";
  }
  if (stream.eatSpace()) return null;
  if (stream.match("%}")) {
    state.tag = "";
    return "meta";
  }
  if (stream.match("//")) {
    // A line comment ends at the closing tag on the same line.
    while (!stream.eol() && !stream.match("%}", false)) stream.next();
    return "comment";
  }
  if (stream.match("/*")) {
    state.inBlockComment = true;
    return "comment";
  }
  if (state.tag === "header" && stream.match(/^@\w+/)) return "keyword";
  if (stream.match('"""')) {
    state.inTripleString = true;
    return "string";
  }
  if (stream.peek() === '"') {
    stream.next();
    while (!stream.eol()) {
      const ch = stream.next();
      if (ch === "\\") stream.next();
      else if (ch === '"') break;
    }
    return "string";
  }
  if (stream.match(/^\d+(?:\.\d+)?\b/)) return "number";
  if (stream.match(/^[A-Za-z_]\w*/)) {
    const word = stream.current();
    if (CONTROL.has(word)) return "controlKeyword";
    if (CONSTANTS.has(word)) return "atom";
    if (VARIABLES.has(word)) return "variableName.special";
    if (/^\s*\(/.test(stream.string.slice(stream.pos))) {
      return OUTPUT_FNS.has(word) ? "variableName.standard" : "variableName.function";
    }
    return state.tag === "header" ? "typeName" : "variableName";
  }
  if (stream.match(/^(?:==|!=|<=|>=|&&|\|\||[<>!?:+\-*/%=|])/)) return "operator";
  if (stream.match(/^[{}()[\];,.]/)) return "punctuation";
  stream.next();
  return null;
}

function textToken(stream: StringStream): string | null {
  if (stream.sol()) {
    if (stream.match(/^#{1,6}\s.*?(?=\{%|$)/)) return "heading";
    if (stream.match(/^>\s*\[![A-Z]+\]/)) return "keyword";
    if (stream.match(/^(?:[-*+]|\d+\.)\s/)) return "list";
    if (stream.match(/^```.*$/)) return "meta";
    if (stream.match(/^\|/)) return "punctuation";
  }
  if (stream.match(/^\*\*[^*]+?\*\*/)) return "strong";
  if (stream.match(/^_[^_]+?_(?!\w)/) || stream.match(/^\*[^*]+?\*/)) return "emphasis";
  if (stream.match(/^`[^`]+`/)) return "monospace";
  if (stream.match(/^\[[^\]]*\]\([^)]*\)/)) return "link";
  // Plain text up to the next tag or inline mark.
  if (!stream.match(/^[^{*_`[|]+/)) stream.next();
  return null;
}

export function pageLanguage() {
  return StreamLanguage.define<PageState>({
    name: "actionpage",
    startState: (): PageState => ({ tag: "", inBlockComment: false, inTripleString: false }),
    token(stream, state) {
      if (state.tag) return codeToken(stream, state);
      if (stream.match("{%@")) {
        state.tag = "header";
        return "meta";
      }
      if (stream.match("{%=")) {
        state.tag = "print";
        return "meta";
      }
      if (stream.match("{%")) {
        state.tag = "code";
        return "meta";
      }
      return textToken(stream);
    },
    languageData: { commentTokens: { line: "//", block: { open: "/*", close: "*/" } } },
  });
}

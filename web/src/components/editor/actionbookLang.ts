// SPDX-License-Identifier: AGPL-3.0-only

import { StreamLanguage, type StringStream } from "@codemirror/language";

export interface ActionLangOptions {
  builtins?: ReadonlySet<string>;
  functions?: ReadonlySet<string>;
}

interface ActionState {
  inBlockComment: boolean;
  inDocComment: boolean;
  inTripleString: boolean;
}

const KEYWORDS = new Set(["action", "step", "rollback", "import"]);
const STORAGE = new Set(["let", "const", "var"]);
const CONTROL = new Set(["if", "else", "for", "in", "break", "continue", "return", "while", "try", "catch"]);
const VARIABLES = new Set(["this", "parent", "params"]);
const CONSTANTS = new Set(["true", "false", "null"]);

export function actionbookLanguage(options: ActionLangOptions = {}) {
  const builtins = options.builtins ?? new Set<string>();
  const catalogFns = options.functions ?? new Set<string>();

  return StreamLanguage.define<ActionState>({
    name: "actionbook",
    startState(): ActionState {
      return {
        inBlockComment: false,
        inDocComment: false,
        inTripleString: false,
      };
    },
    token(stream: StringStream, state: ActionState): string | null {
      // Multiline triple-quoted string
      if (state.inTripleString) {
        while (!stream.eol()) {
          if (stream.match('"""')) {
            state.inTripleString = false;
            return "string";
          }
          if (stream.peek() === "\\") {
            stream.next();
            stream.next();
          } else {
            stream.next();
          }
        }
        return "string";
      }

      // Block / doc comment
      if (state.inBlockComment) {
        if (state.inDocComment) {
          if (stream.match(/^@\w+/)) {
            return "meta";
          }
          while (!stream.eol()) {
            if (stream.match("*/")) {
              state.inBlockComment = false;
              state.inDocComment = false;
              return "comment";
            }
            if (stream.peek() === "@") {
              break;
            }
            stream.next();
          }
          return "comment";
        }
        while (!stream.eol()) {
          if (stream.match("*/")) {
            state.inBlockComment = false;
            return "comment";
          }
          stream.next();
        }
        return "comment";
      }

      if (stream.eatSpace()) {
        return null;
      }

      // Line comment
      if (stream.match("//")) {
        stream.skipToEnd();
        return "comment";
      }

      // Doc comment /**
      if (stream.match("/**")) {
        if (stream.peek() === "/") {
          stream.next();
          return "comment";
        }
        state.inBlockComment = true;
        state.inDocComment = true;
        return "comment";
      }

      // Regular block comment /*
      if (stream.match("/*")) {
        state.inBlockComment = true;
        state.inDocComment = false;
        return "comment";
      }

      // Triple-quoted string
      if (stream.match('"""')) {
        state.inTripleString = true;
        return "string";
      }

      // Single-line double-quoted string
      if (stream.peek() === '"') {
        stream.next();
        while (!stream.eol()) {
          const ch = stream.next();
          if (ch === "\\") {
            stream.next();
          } else if (ch === '"') {
            break;
          }
        }
        return "string";
      }

      // Numbers
      if (stream.match(/^\d+(?:\.\d+)?\b/)) {
        return "number";
      }

      // Identifiers, keywords, and calls
      if (stream.match(/^[A-Za-z_]\w*/)) {
        const word = stream.current();
        const lower = word.toLowerCase();
        if (KEYWORDS.has(lower)) return "keyword";
        if (STORAGE.has(word)) return "keyword";
        if (CONTROL.has(word)) return "controlKeyword";
        if (VARIABLES.has(word)) return "variableName.special";
        if (CONSTANTS.has(word)) return "atom";

        // Lookahead for function call: optional spaces then '('
        const rest = stream.string.slice(stream.pos);
        if (/^\s*\(/.test(rest)) {
          if (builtins.has(word)) return "variableName.standard";
          if (catalogFns.has(word)) return "variableName.function";
          return "variableName.function";
        }
        return "variableName";
      }

      // Operators
      if (stream.match(/^(?:==|!=|<=|>=|&&|\|\||[<>!?:+\-*/%=])/)) {
        return "operator";
      }

      // Punctuation
      if (stream.match(/^[{}()[\];,.]/)) {
        return "punctuation";
      }

      stream.next();
      return null;
    },
    languageData: {
      commentTokens: { line: "//", block: { open: "/*", close: "*/" } },
    },
  });
}

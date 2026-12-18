// SPDX-License-Identifier: AGPL-3.0-only

import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { yaml } from "@codemirror/lang-yaml";
import {
  bracketMatching,
  defaultHighlightStyle,
  foldGutter,
  foldKeymap,
  HighlightStyle,
  indentOnInput,
  syntaxHighlighting,
} from "@codemirror/language";
import { lintGutter, setDiagnostics, type Diagnostic } from "@codemirror/lint";
import { Compartment, EditorState, type Extension } from "@codemirror/state";
import { color, oneDarkHighlightStyle, oneDarkTheme } from "@codemirror/theme-one-dark";
import {
  drawSelection,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  placeholder as placeholderExt,
} from "@codemirror/view";
import { useEffect, useRef } from "react";
import { cn } from "../../lib/format";
import { actionbookLanguage } from "./actionbookLang";
import { pageLanguage } from "./pageLang";
import type { CodeEditorProps, EditorDiagnostic, EditorLanguage, EditorSyntaxHints } from "./LazyCodeEditor";

function readDomTheme(): "light" | "dark" {
  if (typeof document === "undefined") return "light";
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

function buildLanguageExt(language: EditorLanguage, hints?: EditorSyntaxHints): Extension {
  if (language === "yaml") {
    return yaml();
  }
  if (language === "page") {
    return pageLanguage();
  }
  if (language === "sql") {
    return [];
  }
  return actionbookLanguage({
    builtins: hints?.builtins ? new Set(hints.builtins) : undefined,
    functions: hints?.functions ? new Set(hints.functions) : undefined,
  });
}

// Keep One Dark's token precedence and font styles. These three colors need
// extra contrast on the editor's active line as well as on its base surface.
const darkMuted = "#a1aaba";
const darkHighlight = HighlightStyle.define(oneDarkHighlightStyle.specs.map((spec) => {
  if (spec.color === color.stone) return { ...spec, color: darkMuted };
  if (spec.color === color.coral) return { ...spec, color: "#f68b95" };
  if (spec.color === color.violet) return { ...spec, color: "#d48be8" };
  return spec;
}));
const darkGutters = EditorView.theme({
  ".cm-gutters .cm-gutterElement": { color: darkMuted },
});

function buildThemeExt(theme: "light" | "dark", minHeight: string): Extension {
  const baseChrome = EditorView.theme({
    "&": {
      fontSize: "12.5px",
      fontFamily: "var(--font-mono)",
      minHeight,
      maxHeight: "65vh",
      borderRadius: "0.5rem",
      border: "1px solid var(--border-default)",
      overflow: "hidden",
    },
    ".cm-scroller": {
      overflow: "auto",
      fontFamily: "var(--font-mono)",
      lineHeight: "1.55",
    },
    ".cm-content": {
      minHeight,
      padding: "8px 0",
    },
    ".cm-gutters": {
      borderRight: "1px solid var(--border-default)",
    },
    "&.cm-focused": {
      outline: "2px solid var(--accent)",
      outlineOffset: "-1px",
    },
  });

  if (theme === "dark") {
    return [oneDarkTheme, darkGutters, syntaxHighlighting(darkHighlight), baseChrome];
  }
  const lightSurface = EditorView.theme({
    "&": {
      backgroundColor: "var(--bg-surface)",
      color: "var(--text-primary)",
    },
    ".cm-gutters": {
      backgroundColor: "var(--bg-subtle)",
      color: "var(--text-muted)",
    },
    ".cm-activeLine": {
      backgroundColor: "rgba(29, 78, 216, 0.05)",
    },
    ".cm-activeLineGutter": {
      backgroundColor: "rgba(29, 78, 216, 0.08)",
    },
  });
  return [lightSurface, syntaxHighlighting(defaultHighlightStyle, { fallback: true }), baseChrome];
}

function toCodeMirrorDiagnostics(doc: EditorState["doc"], diagnostics: readonly EditorDiagnostic[]): Diagnostic[] {
  if (!diagnostics.length) return [];
  const lineCount = Math.max(1, doc.lines);
  return diagnostics.map((d) => {
    const lineNo = Math.min(Math.max(1, d.line || 1), lineCount);
    const line = doc.line(lineNo);
    const colOffset = Math.max(0, (d.col || 1) - 1);
    const from = Math.min(line.from + colOffset, line.to);
    const to = Math.min(Math.max(from + 1, line.to), doc.length);
    return {
      from,
      to: Math.max(from, to),
      severity: d.severity,
      message: d.message,
    };
  });
}

export default function CodeMirrorEditor({
  value,
  onChange,
  language,
  readOnly = false,
  diagnostics = [],
  syntaxHints,
  placeholder,
  minHeight = "320px",
  className,
  ariaLabel,
}: CodeEditorProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  const langCompartment = useRef(new Compartment());
  const themeCompartment = useRef(new Compartment());
  const readOnlyCompartment = useRef(new Compartment());
  const placeholderCompartment = useRef(new Compartment());
  const initialValueRef = useRef(value);
  const initialLangRef = useRef(language);
  const initialReadOnlyRef = useRef(readOnly);
  const initialHintsRef = useRef(syntaxHints);
  const initialPlaceholderRef = useRef(placeholder);
  const initialMinHeightRef = useRef(minHeight);
  const initialAriaLabelRef = useRef(ariaLabel);

  // Mount CodeMirror once
  useEffect(() => {
    const parent = hostRef.current;
    if (!parent) return;

    const extensions: Extension[] = [
      lineNumbers(),
      highlightActiveLineGutter(),
      history(),
      foldGutter(),
      drawSelection(),
      indentOnInput(),
      bracketMatching(),
      highlightActiveLine(),
      lintGutter(),
      keymap.of([...defaultKeymap, ...historyKeymap, ...foldKeymap, indentWithTab]),
      langCompartment.current.of(buildLanguageExt(initialLangRef.current, initialHintsRef.current)),
      themeCompartment.current.of(buildThemeExt(readDomTheme(), initialMinHeightRef.current)),
      readOnlyCompartment.current.of([
        EditorState.readOnly.of(initialReadOnlyRef.current),
        EditorView.editable.of(!initialReadOnlyRef.current),
      ]),
      placeholderCompartment.current.of(initialPlaceholderRef.current ? placeholderExt(initialPlaceholderRef.current) : []),
      EditorView.contentAttributes.of(initialAriaLabelRef.current ? { "aria-label": initialAriaLabelRef.current } : {}),
      EditorView.updateListener.of((update) => {
        if (update.docChanged && onChangeRef.current) {
          onChangeRef.current(update.state.doc.toString());
        }
      }),
    ];

    const state = EditorState.create({
      doc: initialValueRef.current,
      extensions,
    });
    const view = new EditorView({ state, parent });
    viewRef.current = view;

    // Observe light/dark theme flips on <html data-theme="...">
    const observer = new MutationObserver(() => {
      const nextTheme = readDomTheme();
      view.dispatch({
        effects: themeCompartment.current.reconfigure(buildThemeExt(nextTheme, initialMinHeightRef.current)),
      });
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });

    return () => {
      observer.disconnect();
      view.destroy();
      viewRef.current = null;
    };
  }, []);

  // Sync external value changes without clobbering active typing
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    }
  }, [value]);

  // Sync language / syntax hints
  const builtinsKey = syntaxHints?.builtins?.join(",") ?? "";
  const functionsKey = syntaxHints?.functions?.join(",") ?? "";
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: langCompartment.current.reconfigure(buildLanguageExt(language, syntaxHints)),
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [language, builtinsKey, functionsKey]);

  // Sync readOnly
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: readOnlyCompartment.current.reconfigure([
        EditorState.readOnly.of(readOnly),
        EditorView.editable.of(!readOnly),
      ]),
    });
  }, [readOnly]);

  // Sync placeholder
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: placeholderCompartment.current.reconfigure(placeholder ? placeholderExt(placeholder) : []),
    });
  }, [placeholder]);

  // Sync theme / minHeight
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    initialMinHeightRef.current = minHeight;
    view.dispatch({
      effects: themeCompartment.current.reconfigure(buildThemeExt(readDomTheme(), minHeight)),
    });
  }, [minHeight]);

  // Push server validation diagnostics into CodeMirror lint markers
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const cmDiags = toCodeMirrorDiagnostics(view.state.doc, diagnostics);
    view.dispatch(setDiagnostics(view.state, cmDiags));
  }, [diagnostics, value]);

  return <div ref={hostRef} className={cn("w-full", className)} data-testid="code-mirror-editor" />;
}

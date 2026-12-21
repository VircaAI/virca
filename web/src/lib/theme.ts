// SPDX-License-Identifier: AGPL-3.0-only

import {
  DEFAULT_THEME_STORAGE_KEY,
  applyThemeToDocument,
  bootThemeSync,
  readStoredTheme as readStoredThemeNullable,
  readSystemPrefersDark,
  resolveInitialTheme,
  writeStoredTheme,
  type ResolvedThemeMode,
} from "@virca/ui/theme";

export type Theme = ResolvedThemeMode;

const THEME_EVENT = "virca:theme-change";

export function readStoredTheme(): Theme {
  return resolveInitialTheme({
    search: typeof window !== "undefined" ? window.location?.search : "",
    storedTheme: readStoredThemeNullable(undefined, DEFAULT_THEME_STORAGE_KEY),
    prefersDark: readSystemPrefersDark(),
  });
}

export function applyTheme(theme: Theme): void {
  applyThemeToDocument(theme);
  writeStoredTheme(theme, undefined, DEFAULT_THEME_STORAGE_KEY);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent<Theme>(THEME_EVENT, { detail: theme }));
  }
}

export function toggleTheme(current: Theme): Theme {
  const next: Theme = current === "dark" ? "light" : "dark";
  applyTheme(next);
  return next;
}

export function subscribeTheme(listener: (theme: Theme) => void): () => void {
  if (typeof window === "undefined") return () => {};
  const handler = (ev: Event) => {
    const mode = (ev as CustomEvent<Theme>).detail;
    if (mode === "light" || mode === "dark") listener(mode);
  };
  window.addEventListener(THEME_EVENT, handler);
  return () => window.removeEventListener(THEME_EVENT, handler);
}

export { bootThemeSync };

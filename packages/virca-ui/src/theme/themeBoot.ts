// SPDX-License-Identifier: AGPL-3.0-only

export type ResolvedThemeMode = "light" | "dark";
export type ThemePreference = ResolvedThemeMode | "system";

export const DEFAULT_THEME_STORAGE_KEY = "virca.theme";

export interface ThemeResolveInput {
  search?: string;
  storedTheme?: string | null;
  prefersDark?: boolean;
}

export function isResolvedThemeMode(value: unknown): value is ResolvedThemeMode {
  return value === "light" || value === "dark";
}

export function resolveInitialTheme(input: ThemeResolveInput): ResolvedThemeMode {
  if (input.search) {
    const queryTheme = new URLSearchParams(input.search).get("theme");
    if (isResolvedThemeMode(queryTheme)) {
      return queryTheme;
    }
  }
  if (isResolvedThemeMode(input.storedTheme)) {
    return input.storedTheme;
  }
  return input.prefersDark ? "dark" : "light";
}

export function readStoredTheme(
  storage?: Pick<Storage, "getItem">,
  key: string = DEFAULT_THEME_STORAGE_KEY,
): ResolvedThemeMode | null {
  try {
    const store = storage ?? (typeof window !== "undefined" ? window.localStorage : undefined);
    const value = store?.getItem(key);
    return isResolvedThemeMode(value) ? value : null;
  } catch {
    return null;
  }
}

export function writeStoredTheme(
  mode: ResolvedThemeMode,
  storage?: Pick<Storage, "setItem">,
  key: string = DEFAULT_THEME_STORAGE_KEY,
): void {
  try {
    const store = storage ?? (typeof window !== "undefined" ? window.localStorage : undefined);
    store?.setItem(key, mode);
  } catch {
    // Ignore storage access errors in restricted environments.
  }
}

export function readSystemPrefersDark(win?: Pick<Window, "matchMedia">): boolean {
  const target = win ?? (typeof window !== "undefined" ? window : undefined);
  if (!target || typeof target.matchMedia !== "function") {
    return false;
  }
  return target.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function applyThemeToDocument(
  mode: ResolvedThemeMode,
  doc: Document = document,
): ResolvedThemeMode {
  const root = doc.documentElement;
  const changed = Boolean(root.dataset.theme && root.dataset.theme !== mode);
  if (changed) {
    root.dataset.themeSwitching = "true";
  }
  root.dataset.theme = mode;
  root.dataset.astryxTheme = "virca";
  root.classList.toggle("dark", mode === "dark");
  root.style.colorScheme = mode;
  if (changed) {
    void root.offsetHeight;
    setTimeout(() => {
      delete root.dataset.themeSwitching;
    }, 40);
  }
  return mode;
}

export function bootThemeSync(
  doc: Document = document,
  win: Window = window,
  storageKey: string = DEFAULT_THEME_STORAGE_KEY,
): ResolvedThemeMode {
  const resolved = resolveInitialTheme({
    search: win.location?.search ?? "",
    storedTheme: readStoredTheme(win.localStorage, storageKey),
    prefersDark: readSystemPrefersDark(win),
  });
  return applyThemeToDocument(resolved, doc);
}

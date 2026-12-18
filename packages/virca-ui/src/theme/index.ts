// SPDX-License-Identifier: AGPL-3.0-only

export { Theme } from "@astryxdesign/core/theme";
export { vircaTheme, VIRCA_FONT_SANS, VIRCA_FONT_MONO } from "./vircaTheme";
export {
  DEFAULT_THEME_STORAGE_KEY,
  applyThemeToDocument,
  bootThemeSync,
  isResolvedThemeMode,
  readStoredTheme,
  readSystemPrefersDark,
  resolveInitialTheme,
  writeStoredTheme,
  type ResolvedThemeMode,
  type ThemePreference,
  type ThemeResolveInput,
} from "./themeBoot";

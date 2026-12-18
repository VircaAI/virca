// SPDX-License-Identifier: AGPL-3.0-only

export function isLicenseExprAllowed(expr: string): boolean;
export function checkLockfileLicenses(
  lockfilePath: string,
  webDir?: string,
): { checked: number; violations: string[] };
export function checkSpdxAndCdn(webDir: string): { spdxChecked: number; violations: string[] };
export function checkRadixReferences(webDir: string): { violations: string[] };
export const ALLOWED_LICENSES: Set<string>;
export const REQUIRED_DIRS: string[];
/** The legacy per-file copyright line that the one-line SPDX header replaced. */
export const LEGACY_COPYRIGHT: string;
/** The leading comment and blank lines of `lines`, for a line marker and an open/close block pair. */
export function headerBlock(lines: string[], style: { line: string[]; open: string; close: string }): string[];
/** Whether `line` is a copyright line naming the project's own holder, in any spelling. */
export function isSelfCopyright(line: string): boolean;
/** The project copyright statement in a header block, on one line or split across two, or null. */
export function selfCopyrightStatement(block: string[]): string | null;
export function listSourceFiles(webDir: string): { root: string; missing: string[]; files: string[] };
/** The SPDX problem with one file, null when it is fine, undefined for unchecked file types. */
export function spdxProblem(rel: string, text: string): string | null | undefined;

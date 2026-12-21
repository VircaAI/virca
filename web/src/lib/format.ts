// SPDX-License-Identifier: AGPL-3.0-only

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export function ago(ms?: number | null): string {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function when(ms?: number | null): string {
  if (!ms) return "—";
  return new Date(ms).toLocaleString();
}

export function fmtDuration(startMs?: number | null, endMs?: number | null): string {
  if (!startMs) return "—";
  const end = endMs || Date.now();
  const ms = Math.max(0, end - startMs);
  if (ms < 1000) return `${ms}ms`;
  const s = Math.round(ms / 100) / 10;
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  return `${m}m ${rem}s`;
}

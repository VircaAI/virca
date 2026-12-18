// SPDX-License-Identifier: AGPL-3.0-only

import type { ChartPoint, ChartSpec } from "./markdown";

/** Pure helpers for the hand-written SVG charts (kept apart from React so they are easy to test). */

export const PALETTE_SIZE = 8;

export function seriesColor(index: number): string {
  return `var(--chart-${(index % PALETTE_SIZE) + 1})`;
}

export function num(v: ChartPoint[number] | undefined): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

/** Compact number for axes and cards: 1234 -> 1.23k, 0.5 -> 0.5. */
export function compact(v: number): string {
  const a = Math.abs(v);
  if (a >= 1e12) return trim(v / 1e12) + "T";
  if (a >= 1e9) return trim(v / 1e9) + "G";
  if (a >= 1e6) return trim(v / 1e6) + "M";
  if (a >= 1e4) return trim(v / 1e3) + "k";
  return trim(v);
}

function trim(v: number): string {
  const a = Math.abs(v);
  const digits = a >= 100 ? 0 : a >= 10 ? 1 : 2;
  return String(Number(v.toFixed(digits)));
}

export function withUnit(v: number, unit?: string): string {
  if (!unit) return compact(v);
  return unit === "%" ? `${compact(v)}%` : `${compact(v)} ${unit}`;
}

/** Nice axis ticks covering [min, max]. */
export function niceTicks(min: number, max: number, count = 4): number[] {
  if (!Number.isFinite(min) || !Number.isFinite(max)) return [0];
  if (min === max) {
    if (min === 0) return [0, 1];
    min = Math.min(0, min);
    max = Math.max(0, max);
  }
  const raw = (max - min) / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? raw;
  const start = Math.floor(min / step) * step;
  const ticks: number[] = [];
  for (let t = start; t <= max + step * 1e-9; t += step) ticks.push(Number(t.toPrecision(12)));
  if (ticks[ticks.length - 1]! < max) ticks.push(Number((start + ticks.length * step).toPrecision(12)));
  return ticks;
}

/** True when x values look like epoch milliseconds (or seconds). */
export function timeScale(xs: number[]): "ms" | "s" | null {
  if (!xs.length) return null;
  if (xs.every((x) => x > 1e11 && x < 1e14)) return "ms";
  if (xs.every((x) => x > 1e8 && x < 1e11)) return "s";
  return null;
}

export function formatTime(x: number, scale: "ms" | "s", spanMs: number): string {
  const d = new Date(scale === "s" ? x * 1000 : x);
  const pad = (n: number) => String(n).padStart(2, "0");
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const md = `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  if (spanMs <= 36 * 3600_000) return hm;
  if (spanMs <= 10 * 86400_000) return `${md} ${hm}`;
  return md;
}

export interface XY {
  x: number;
  y: number;
}

/** Numeric series for line/area/status charts; non-numeric x values fall back to the point index. */
export function numericSeries(spec: ChartSpec): { id: string; points: XY[] }[] {
  return spec.series.map((s) => {
    const pts: XY[] = [];
    s.points.forEach((p, idx) => {
      const y = num(p[1]);
      if (y === null) return;
      const x = num(p[0]) ?? idx;
      pts.push({ x, y });
    });
    pts.sort((a, b) => a.x - b.x);
    return { id: s.id, points: pts };
  });
}

/**
 * Stack series on shared x values (area with stack: true). Missing values count as 0.
 * Returns per series the lower and upper y at every x.
 */
export function stackSeries(series: { id: string; points: XY[] }[]): { id: string; points: { x: number; y0: number; y1: number }[] }[] {
  const xs = [...new Set(series.flatMap((s) => s.points.map((p) => p.x)))].sort((a, b) => a - b);
  const base = new Map<number, number>(xs.map((x) => [x, 0]));
  return series.map((s) => {
    const byX = new Map(s.points.map((p) => [p.x, p.y]));
    return {
      id: s.id,
      points: xs.map((x) => {
        const y0 = base.get(x) ?? 0;
        const y1 = y0 + (byX.get(x) ?? 0);
        base.set(x, y1);
        return { x, y0, y1 };
      }),
    };
  });
}

/** Category rows for bar charts: the union of labels in first-seen order, one value per series. */
export function categoryRows(spec: ChartSpec): { labels: string[]; values: (number | null)[][] } {
  const labels: string[] = [];
  const index = new Map<string, number>();
  for (const s of spec.series)
    for (const p of s.points) {
      const label = p[0] === null || p[0] === undefined ? "" : String(p[0]);
      if (!index.has(label)) {
        index.set(label, labels.length);
        labels.push(label);
      }
    }
  const values = spec.series.map((s) => {
    const row: (number | null)[] = labels.map(() => null);
    for (const p of s.points) {
      const label = p[0] === null || p[0] === undefined ? "" : String(p[0]);
      const y = num(p[1]);
      const k = index.get(label)!;
      row[k] = y === null ? row[k]! : (row[k] ?? 0) + y;
    }
    return row;
  });
  return { labels, values };
}

/** Pie slices: labels summed across series, negatives and zeros dropped. */
export function pieSlices(spec: ChartSpec): { label: string; value: number; share: number }[] {
  const { labels, values } = categoryRows(spec);
  const sums = labels.map((label, k) => ({
    label,
    value: values.reduce((acc, row) => acc + Math.max(0, row[k] ?? 0), 0),
  }));
  const kept = sums.filter((s) => s.value > 0);
  const total = kept.reduce((acc, s) => acc + s.value, 0);
  return kept.map((s) => ({ ...s, share: total > 0 ? s.value / total : 0 }));
}

/** Number chart: the last value of each series. */
export function lastValues(spec: ChartSpec): { id: string; value: number | null }[] {
  return spec.series.map((s) => {
    for (let k = s.points.length - 1; k >= 0; k -= 1) {
      const y = num(s.points[k]?.[1]);
      if (y !== null) return { id: s.id, value: y };
    }
    return { id: s.id, value: null };
  });
}

/** Status bands: consecutive runs of good/bad over x. */
export function statusRuns(points: XY[], good: "zero" | "nonzero"): { from: number; to: number; ok: boolean }[] {
  const runs: { from: number; to: number; ok: boolean }[] = [];
  points.forEach((p, k) => {
    const ok = good === "zero" ? p.y === 0 : p.y > 0;
    const to = points[k + 1]?.x ?? p.x;
    const last = runs[runs.length - 1];
    if (last && last.ok === ok) last.to = to;
    else runs.push({ from: p.x, to, ok });
  });
  return runs;
}

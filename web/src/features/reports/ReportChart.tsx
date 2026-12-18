// SPDX-License-Identifier: AGPL-3.0-only

import type { ReactNode } from "react";
import {
  categoryRows,
  compact,
  formatTime,
  lastValues,
  num,
  numericSeries,
  pieSlices,
  seriesColor,
  stackSeries,
  statusRuns,
  timeScale,
  withUnit,
  niceTicks,
} from "./chartMath";
import type { ChartSpec } from "./markdown";

const W = 640;
const PAD = { top: 10, right: 12, bottom: 24, left: 48 };

function Frame({ spec, children, legend }: { spec: ChartSpec; children: ReactNode; legend?: string[] }) {
  return (
    <figure className="report-chart" data-kind={spec.type}>
      {spec.title && <figcaption className="report-chart-title">{spec.title}</figcaption>}
      {children}
      {legend && legend.length > 1 && (
        <ul className="report-legend">
          {legend.map((id, k) => (
            <li key={`${id}-${k}`}>
              <span className="report-swatch" style={{ background: seriesColor(k) }} />
              {id}
            </li>
          ))}
        </ul>
      )}
    </figure>
  );
}

function Empty({ spec }: { spec: ChartSpec }) {
  return (
    <Frame spec={spec}>
      <div className="report-chart-empty">No data</div>
    </Frame>
  );
}

/** Line and area charts over a numeric (usually time) x axis. */
function XYChart({ spec }: { spec: ChartSpec }) {
  const series = numericSeries(spec).filter((s) => s.points.length > 0);
  if (!series.length) return <Empty spec={spec} />;
  const area = spec.type === "area";
  const stacked = area && spec.stack ? stackSeries(series) : null;
  const H = Math.max(120, Math.min(600, spec.height ?? 200));
  const xs = series.flatMap((s) => s.points.map((p) => p.x));
  const ys = stacked ? stacked.flatMap((s) => s.points.map((p) => p.y1)) : series.flatMap((s) => s.points.map((p) => p.y));
  const xMin = Math.min(...xs);
  const xMax = Math.max(...xs);
  const ticks = niceTicks(Math.min(0, ...ys), Math.max(...ys));
  const yMin = ticks[0]!;
  const yMax = ticks[ticks.length - 1]!;
  const sx = (x: number) => PAD.left + (xMax === xMin ? 0.5 : (x - xMin) / (xMax - xMin)) * (W - PAD.left - PAD.right);
  const sy = (y: number) => PAD.top + (1 - (y - yMin) / (yMax - yMin || 1)) * (H - PAD.top - PAD.bottom);
  const scale = timeScale(xs);
  const span = scale === "s" ? (xMax - xMin) * 1000 : xMax - xMin;
  const xTicks = xMax === xMin ? [xMin] : [0, 0.25, 0.5, 0.75, 1].map((f) => xMin + f * (xMax - xMin));
  const xLabel = (x: number) => (scale ? formatTime(x, scale, span) : compact(x));
  return (
    <Frame spec={spec} legend={series.map((s) => s.id)}>
      <svg viewBox={`0 0 ${W} ${H}`} className="report-svg" role="img" aria-label={spec.title || `${spec.type} chart`}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={PAD.left} x2={W - PAD.right} y1={sy(t)} y2={sy(t)} className="report-grid" />
            <text x={PAD.left - 6} y={sy(t)} className="report-axis" textAnchor="end" dominantBaseline="middle">
              {withUnit(t, spec.unit)}
            </text>
          </g>
        ))}
        {xTicks.map((x, k) => (
          <text
            key={k}
            x={sx(x)}
            y={H - 6}
            className="report-axis"
            textAnchor={k === 0 ? "start" : k === xTicks.length - 1 ? "end" : "middle"}
          >
            {xLabel(x)}
          </text>
        ))}
        {stacked
          ? stacked.map((s, k) => {
              const top = s.points.map((p) => `${sx(p.x)},${sy(p.y1)}`);
              const bottom = [...s.points].reverse().map((p) => `${sx(p.x)},${sy(p.y0)}`);
              return (
                <g key={s.id}>
                  <polygon points={[...top, ...bottom].join(" ")} fill={seriesColor(k)} fillOpacity={0.35} />
                  <polyline points={top.join(" ")} fill="none" stroke={seriesColor(k)} strokeWidth={1.5} />
                </g>
              );
            })
          : series.map((s, k) => {
              const line = s.points.map((p) => `${sx(p.x)},${sy(p.y)}`);
              const first = s.points[0]!;
              const last = s.points[s.points.length - 1]!;
              return (
                <g key={s.id}>
                  {area && (
                    <polygon
                      points={[...line, `${sx(last.x)},${sy(Math.max(yMin, 0))}`, `${sx(first.x)},${sy(Math.max(yMin, 0))}`].join(" ")}
                      fill={seriesColor(k)}
                      fillOpacity={0.18}
                    />
                  )}
                  {s.points.length === 1 ? (
                    <circle cx={sx(first.x)} cy={sy(first.y)} r={3} fill={seriesColor(k)} />
                  ) : (
                    <polyline points={line.join(" ")} fill="none" stroke={seriesColor(k)} strokeWidth={1.75} strokeLinejoin="round" />
                  )}
                </g>
              );
            })}
      </svg>
    </Frame>
  );
}

/** Horizontal bars: one row per category, series side by side (or stacked). */
function BarChart({ spec }: { spec: ChartSpec }) {
  const { labels, values } = categoryRows(spec);
  if (!labels.length) return <Empty spec={spec} />;
  const stack = !!spec.stack && values.length > 1;
  const totals = labels.map((_, k) =>
    stack ? values.reduce((acc, row) => acc + Math.max(0, row[k] ?? 0), 0) : Math.max(0, ...values.map((row) => row[k] ?? 0)),
  );
  const max = Math.max(...totals, 0) || 1;
  return (
    <Frame spec={spec} legend={spec.series.map((s) => s.id)}>
      <div className="report-bars" role="img" aria-label={spec.title || "bar chart"}>
        {labels.map((label, k) => (
          <div className="report-bar-row" key={`${label}-${k}`}>
            <span className="report-bar-label" title={label}>
              {label || "—"}
            </span>
            <div className="report-bar-track">
              {stack ? (
                <div className="report-bar-stack">
                  {values.map((row, s) => {
                    const v = Math.max(0, row[k] ?? 0);
                    return v > 0 ? (
                      <span key={s} style={{ width: `${(v / max) * 100}%`, background: seriesColor(s) }} title={`${spec.series[s]?.id}: ${withUnit(v, spec.unit)}`} />
                    ) : null;
                  })}
                </div>
              ) : (
                values.map((row, s) => {
                  const v = row[k];
                  return (
                    <div className="report-bar-line" key={s}>
                      <span style={{ width: `${(Math.max(0, v ?? 0) / max) * 100}%`, background: seriesColor(s) }} />
                    </div>
                  );
                })
              )}
            </div>
            <span className="report-bar-value">
              {stack
                ? withUnit(totals[k] ?? 0, spec.unit)
                : values.map((row) => (row[k] === null ? "—" : withUnit(row[k]!, spec.unit))).join(" / ")}
            </span>
          </div>
        ))}
      </div>
    </Frame>
  );
}

function arc(cx: number, cy: number, r: number, inner: number, a0: number, a1: number): string {
  const p = (r0: number, a: number) => `${cx + r0 * Math.sin(a)},${cy - r0 * Math.cos(a)}`;
  const large = a1 - a0 > Math.PI ? 1 : 0;
  return `M${p(r, a0)} A${r},${r} 0 ${large} 1 ${p(r, a1)} L${p(inner, a1)} A${inner},${inner} 0 ${large} 0 ${p(inner, a0)} Z`;
}

function PieChart({ spec }: { spec: ChartSpec }) {
  const slices = pieSlices(spec);
  if (!slices.length) return <Empty spec={spec} />;
  let angle = 0;
  const total = slices.reduce((acc, s) => acc + s.value, 0);
  return (
    <Frame spec={spec}>
      <div className="report-pie">
        <svg viewBox="0 0 160 160" className="report-pie-svg" role="img" aria-label={spec.title || "pie chart"}>
          {slices.length === 1 ? (
            <>
              <circle cx={80} cy={80} r={70} fill={seriesColor(0)} />
              <circle cx={80} cy={80} r={42} className="report-pie-hole" />
            </>
          ) : (
            slices.map((s, k) => {
              const a0 = angle;
              angle += s.share * Math.PI * 2;
              return <path key={`${s.label}-${k}`} d={arc(80, 80, 70, 42, a0, angle)} fill={seriesColor(k)} />;
            })
          )}
          <text x={80} y={80} textAnchor="middle" dominantBaseline="middle" className="report-pie-total">
            {withUnit(total, spec.unit)}
          </text>
        </svg>
        <ul className="report-legend report-legend-col">
          {slices.map((s, k) => (
            <li key={`${s.label}-${k}`}>
              <span className="report-swatch" style={{ background: seriesColor(k) }} />
              <span>{s.label || "—"}</span>
              <span className="report-legend-num">
                {withUnit(s.value, spec.unit)} · {(s.share * 100).toFixed(1)}%
              </span>
            </li>
          ))}
        </ul>
      </div>
    </Frame>
  );
}

function NumberChart({ spec }: { spec: ChartSpec }) {
  const values = lastValues(spec);
  if (!values.length) return <Empty spec={spec} />;
  return (
    <Frame spec={spec}>
      <div className="report-values">
        {values.map((v, k) => (
          <div className="report-value" key={`${v.id}-${k}`}>
            <div className="report-value-label">{v.id}</div>
            <div className="report-value-num">{v.value === null ? "—" : withUnit(v.value, spec.unit)}</div>
          </div>
        ))}
      </div>
    </Frame>
  );
}

/** One band per series: green while good, red while not. */
function StatusChart({ spec }: { spec: ChartSpec }) {
  const series = numericSeries(spec).filter((s) => s.points.length > 0);
  if (!series.length) return <Empty spec={spec} />;
  const xs = series.flatMap((s) => s.points.map((p) => p.x));
  const xMin = Math.min(...xs);
  const xMax = Math.max(...xs);
  const width = xMax - xMin || 1;
  const scale = timeScale(xs);
  const span = scale === "s" ? (xMax - xMin) * 1000 : xMax - xMin;
  const good = spec.good ?? "nonzero";
  return (
    <Frame spec={spec}>
      <div className="report-status" role="img" aria-label={spec.title || "status chart"}>
        {series.map((s) => (
          <div className="report-status-row" key={s.id}>
            <span className="report-bar-label" title={s.id}>
              {s.id}
            </span>
            <div className="report-status-track">
              {statusRuns(s.points, good).map((r, k) => (
                <span
                  key={k}
                  data-ok={r.ok ? "1" : "0"}
                  style={{
                    left: `${((r.from - xMin) / width) * 100}%`,
                    width: `max(2px, ${((r.to - r.from) / width) * 100}%)`,
                  }}
                />
              ))}
            </div>
          </div>
        ))}
        {scale && (
          <div className="report-status-axis">
            <span>{formatTime(xMin, scale, span)}</span>
            <span>{formatTime(xMax, scale, span)}</span>
          </div>
        )}
      </div>
    </Frame>
  );
}

/** Scatter and treemap are shown as a table of their points in P1. */
function PointTable({ spec }: { spec: ChartSpec }) {
  const scatter = spec.type === "scatter";
  const head = scatter
    ? [spec.xTitle || "x", spec.yTitle || "y", "label", "size"]
    : ["label", "area", "color"];
  const multi = spec.series.length > 1;
  const rows = spec.series.flatMap((s) => s.points.map((p) => ({ id: s.id, p })));
  if (!rows.length) return <Empty spec={spec} />;
  const cell = (v: unknown, unit?: string) => {
    const n = num(v as number);
    return n !== null ? withUnit(n, unit) : v === null || v === undefined ? "" : String(v);
  };
  return (
    <Frame spec={spec}>
      <div className="report-table-wrap">
        <table className="report-table">
          <thead>
            <tr>
              {multi && <th>series</th>}
              {head.map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map(({ id, p }, k) => (
              <tr key={k}>
                {multi && <td>{id}</td>}
                {head.map((_, c) => (
                  <td key={c} className={typeof p[c] === "number" ? "num" : undefined}>
                    {cell(p[c], scatter ? (c === 0 ? spec.xUnit : c === 1 ? spec.unit : undefined) : c === 2 ? spec.unit : undefined)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Frame>
  );
}

export function ReportChart({ spec }: { spec: ChartSpec }) {
  switch (spec.type) {
    case "line":
    case "area":
      return <XYChart spec={spec} />;
    case "bar":
      return <BarChart spec={spec} />;
    case "pie":
      return <PieChart spec={spec} />;
    case "number":
      return <NumberChart spec={spec} />;
    case "status":
      return <StatusChart spec={spec} />;
    case "scatter":
    case "treemap":
      return <PointTable spec={spec} />;
  }
}

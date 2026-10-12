import { useCallback, useMemo, useState } from "react";
import { Table2, LineChart } from "lucide-react";
import { shortDate } from "@/lib/format";

// The label resolution follows the time span, so neighbouring ticks never read the same.
const tickLabel = (t: number, spanMs: number) =>
  spanMs < 10 * 60_000
    ? new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : spanMs < 36 * 3600_000
      ? new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })
      : shortDate(new Date(t).toISOString());
import { axisLabel, niceTicks, useWidth } from "./utils";

export interface TrendPoint {
  t: number; // epoch ms
  total: number;
  urgent: number; // critical + high
}

const M = { top: 14, right: 20, bottom: 26, left: 36 };

/**
 * Two-series line chart (all findings, critical+high) with a snapping crosshair, a single shared tooltip,
 * keyboard stepping (←/→) and a table alternative. One y-axis, hairline grid, 2px lines, 8px end markers
 * with a 2px surface ring, ~10% area wash under the primary series.
 */
export function TrendChart({ points, height = 240 }: { points: TrendPoint[]; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const [view, setView] = useState<"chart" | "table">("chart");

  const geo = useMemo(() => {
    const xs = points.map((p) => p.t);
    const minT = Math.min(...xs);
    const maxT = Math.max(...xs);
    const span = Math.max(maxT - minT, 1);
    const maxY = Math.max(1, ...points.map((p) => p.total));
    const ticks = niceTicks(maxY, 4);
    const yMax = ticks[ticks.length - 1] ?? maxY;
    const iw = width - M.left - M.right;
    const ih = height - M.top - M.bottom;
    // a single scan has no time extent: centre it
    const x = (t: number) => (points.length === 1 ? M.left + iw / 2 : M.left + ((t - minT) / span) * iw);
    const y = (v: number) => M.top + ih - (v / yMax) * ih;
    return { x, y, ticks, iw, ih, minT, maxT };
  }, [points, width, height]);

  const path = useCallback(
    (key: "total" | "urgent") => points.map((p, i) => `${i ? "L" : "M"}${geo.x(p.t).toFixed(1)},${geo.y(p[key]).toFixed(1)}`).join(" "),
    [points, geo],
  );

  const last = points[points.length - 1];
  const nearest = (clientX: number, rect: DOMRect) => {
    const px = clientX - rect.left;
    let best = 0;
    let bd = Infinity;
    points.forEach((p, i) => {
      const d = Math.abs(geo.x(p.t) - px);
      if (d < bd) {
        bd = d;
        best = i;
      }
    });
    return best;
  };

  if (!points.length) return <p className="muted barlist-empty">Run a scan to start the trend.</p>;
  const ap = active !== null ? points[active] : undefined;
  const xTickCount = Math.min(points.length, Math.max(2, Math.floor(geo.iw / 90)));
  const xTicks = Array.from({ length: xTickCount }, (_, i) =>
    xTickCount === 1 ? geo.minT : geo.minT + ((geo.maxT - geo.minT) * i) / (xTickCount - 1),
  );

  return (
    <div className="chart" ref={ref}>
      <div className="chart-toolbar">
        <ul className="chart-legend" aria-label="Legend">
          <li>
            <i className="key key--line" style={{ background: "var(--series-1)" }} />
            All findings
          </li>
          <li>
            <i className="key key--line" style={{ background: "var(--sev-critical)" }} />
            Critical + High
          </li>
        </ul>
        <button className="btn btn--ghost btn--sm" onClick={() => setView(view === "chart" ? "table" : "chart")} aria-pressed={view === "table"}>
          {view === "chart" ? <Table2 /> : <LineChart />}
          {view === "chart" ? "Table" : "Chart"}
        </button>
      </div>

      {view === "table" ? (
        <div className="chart-table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Date</th>
                <th className="num">All findings</th>
                <th className="num">Critical + High</th>
              </tr>
            </thead>
            <tbody>
              {[...points].reverse().map((p) => (
                <tr key={p.t}>
                  <td>{new Date(p.t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}</td>
                  <td className="num">{p.total}</td>
                  <td className="num">{p.urgent}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="chart-plot" style={{ height }}>
          <svg
            width={width}
            height={height}
            role="img"
            tabIndex={0}
            aria-label={`Findings over time. Latest: ${last?.total} total, ${last?.urgent} critical or high. Use left and right arrow keys to inspect points.`}
            onPointerMove={(e) => setActive(nearest(e.clientX, e.currentTarget.getBoundingClientRect()))}
            onPointerLeave={() => setActive(null)}
            onBlur={() => setActive(null)}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight") setActive((a) => Math.min(points.length - 1, (a ?? -1) + 1));
              else if (e.key === "ArrowLeft") setActive((a) => Math.max(0, (a ?? points.length) - 1));
              else if (e.key === "Escape") setActive(null);
            }}
          >
            {geo.ticks.map((v) => (
              <g key={v}>
                <line x1={M.left} x2={width - M.right} y1={geo.y(v)} y2={geo.y(v)} stroke={v === 0 ? "var(--axis)" : "var(--grid)"} strokeWidth={1} />
                <text x={M.left - 8} y={geo.y(v)} dy="0.32em" textAnchor="end" className="axis-text">
                  {axisLabel(v)}
                </text>
              </g>
            ))}
            {xTicks.map((t, i) => (
              <text
                key={i}
                x={points.length === 1 ? geo.x(t) : geo.minT === geo.maxT ? geo.x(t) : M.left + ((t - geo.minT) / (geo.maxT - geo.minT)) * geo.iw}
                y={height - 6}
                textAnchor={i === 0 && xTicks.length > 1 ? "start" : i === xTicks.length - 1 && xTicks.length > 1 ? "end" : "middle"}
                className="axis-text"
              >
                {tickLabel(t, geo.maxT - geo.minT)}
              </text>
            ))}

            {points.length > 1 && (
              <path
                d={`${path("total")} L${geo.x(points[points.length - 1]!.t)},${geo.y(0)} L${geo.x(points[0]!.t)},${geo.y(0)} Z`}
                fill="var(--series-1)"
                opacity={0.1}
              />
            )}
            {points.length > 1 && <path d={path("total")} fill="none" stroke="var(--series-1)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />}
            {points.length > 1 && <path d={path("urgent")} fill="none" stroke="var(--sev-critical)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />}

            {ap && <line x1={geo.x(ap.t)} x2={geo.x(ap.t)} y1={M.top} y2={height - M.bottom} stroke="var(--axis)" strokeWidth={1} />}
            {(["total", "urgent"] as const).map((k) => {
              const p = ap ?? last;
              if (!p) return null;
              return (
                <circle
                  key={k}
                  cx={geo.x(p.t)}
                  cy={geo.y(p[k])}
                  r={5}
                  fill={k === "total" ? "var(--series-1)" : "var(--sev-critical)"}
                  stroke="var(--surface-1)"
                  strokeWidth={2}
                />
              );
            })}
          </svg>
          {ap && (
            <div
              className="chart-tip"
              style={{
                left: Math.min(Math.max(geo.x(ap.t), 90), width - 90),
                top: 6,
              }}
              role="status"
            >
              <div className="chart-tip-date">{new Date(ap.t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}</div>
              <div className="chart-tip-row">
                <i className="key key--line" style={{ background: "var(--series-1)" }} />
                <strong className="tabular">{ap.total}</strong> all findings
              </div>
              <div className="chart-tip-row">
                <i className="key key--line" style={{ background: "var(--sev-critical)" }} />
                <strong className="tabular">{ap.urgent}</strong> critical + high
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

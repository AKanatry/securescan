import { useState } from "react";
import { SEVERITIES, type Counts, type Severity } from "@/api/types";
import { SEVERITY_META, totalOf } from "@/lib/severity";

/**
 * Stacked horizontal bar of findings per severity.
 * Segments are separated by a 2px surface gap (no strokes), the bar ends are rounded and every
 * segment is also listed in the legend with its count, so colour is never the only channel.
 */
export function SeverityBar({
  counts,
  height = 12,
  legend = true,
  onSelect,
  selected,
}: {
  counts: Partial<Counts>;
  height?: number;
  legend?: boolean;
  onSelect?: (s: Severity) => void;
  selected?: Severity[];
}) {
  const total = totalOf(counts);
  const [hover, setHover] = useState<Severity | null>(null);
  const segs = SEVERITIES.filter((s) => (counts[s] ?? 0) > 0);

  return (
    <div className="sevbar">
      <div
        className="sevbar-track"
        style={{ height }}
        role={onSelect && total > 0 ? "group" : "img"}
        aria-label={
          total === 0 ? "No findings" : SEVERITIES.map((s) => `${counts[s] ?? 0} ${s}`).join(", ")
        }
      >
        {total === 0 ? (
          <span className="sevbar-empty" />
        ) : (
          segs.map((s, i) => {
            const common = {
              className: "sevbar-seg",
              "data-active": hover === s || undefined,
              style: {
                flexGrow: counts[s] ?? 0,
                background: SEVERITY_META[s].color,
                borderTopLeftRadius: i === 0 ? 4 : 0,
                borderBottomLeftRadius: i === 0 ? 4 : 0,
                borderTopRightRadius: i === segs.length - 1 ? 4 : 0,
                borderBottomRightRadius: i === segs.length - 1 ? 4 : 0,
              } as React.CSSProperties,
              onMouseEnter: () => setHover(s),
              onMouseLeave: () => setHover(null),
              title: `${SEVERITY_META[s].label}: ${counts[s]}`,
            };
            // purely presentational bars contain no interactive elements at all (they may sit inside a link)
            return onSelect ? (
              <button
                key={s}
                type="button"
                {...common}
                onFocus={() => setHover(s)}
                onBlur={() => setHover(null)}
                onClick={() => onSelect(s)}
                aria-label={`${counts[s]} ${s} findings`}
              />
            ) : (
              <span key={s} {...common} />
            );
          })
        )}
      </div>
      {legend && (
        <ul className="sevbar-legend">
          {SEVERITIES.map((s) => {
            const Icon = SEVERITY_META[s].icon;
            const n = counts[s] ?? 0;
            const row = (
              <>
                <Icon aria-hidden style={{ color: SEVERITY_META[s].color }} />
                <span className="sevbar-name">{SEVERITY_META[s].label}</span>
                <span className="sevbar-count tabular">{n}</span>
              </>
            );
            return (
              <li key={s} data-dim={n === 0 || undefined}>
                {onSelect ? (
                  <button type="button" onClick={() => onSelect(s)} aria-pressed={selected?.includes(s)}>
                    {row}
                  </button>
                ) : (
                  <div>{row}</div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

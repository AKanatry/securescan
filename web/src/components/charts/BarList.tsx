import type { ReactNode } from "react";

export interface BarItem {
  key: string;
  label: ReactNode;
  sublabel?: ReactNode;
  value: number;
  color?: string;
  href?: string;
  onClick?: () => void;
  title?: string;
}

/**
 * Ranked horizontal bars. Single series, so no legend: the card title names it.
 * Bars are capped at 8px here (a list, not a plot), rounded at the data end and square at the baseline,
 * and the value sits at the tip as text in the primary ink colour.
 */
export function BarList({ items, empty = "Nothing to show yet." }: { items: BarItem[]; empty?: string }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <p className="muted barlist-empty">{empty}</p>;
  return (
    <ol className="barlist">
      {items.map((it) => {
        const inner = (
          <>
            <div className="barlist-meta">
              <span className="barlist-label truncate" title={it.title}>
                {it.label}
              </span>
              <span className="barlist-value tabular">{it.value}</span>
            </div>
            <div className="barlist-track" aria-hidden>
              <div className="barlist-fill" style={{ width: `${(it.value / max) * 100}%`, background: it.color ?? "var(--series-1)" }} />
            </div>
            {it.sublabel && <div className="barlist-sub truncate">{it.sublabel}</div>}
          </>
        );
        return (
          <li key={it.key}>
            {it.href || it.onClick ? (
              <button type="button" className="barlist-row barlist-row--link" onClick={it.onClick}>
                {inner}
              </button>
            ) : (
              <div className="barlist-row">{inner}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

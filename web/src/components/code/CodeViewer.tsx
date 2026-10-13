import { useEffect, useMemo, useRef, useState } from "react";
import type { Severity } from "@/api/types";
import { highlight, languageOf } from "./highlight";

export interface LineMark {
  line: number;
  /** step number inside a data-flow trace, shown as a numbered pin in the gutter */
  step?: number;
  kind?: string;
  severity?: Severity;
  label?: string;
}

const WINDOW = 160; // lines shown on each side of the focus line for very large files
const WINDOW_THRESHOLD = 700;

export function CodeViewer({
  source,
  marks = [],
  focusLine,
  startLine = 1,
  maxHeight = 520,
  onLineClick,
  ariaLabel = "Source code",
  path,
}: {
  source: string;
  marks?: LineMark[];
  focusLine?: number;
  startLine?: number;
  maxHeight?: number | string;
  onLineClick?: (line: number) => void;
  ariaLabel?: string;
  /** the file's path, which decides how it is highlighted */
  path?: string;
}) {
  const tokens = useMemo(() => highlight(source, languageOf(path)), [source, path]);
  const total = tokens.length;
  const [expanded, setExpanded] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);

  const windowed = !expanded && total > WINDOW_THRESHOLD;
  const focusIdx = Math.min(Math.max((focusLine ?? startLine) - startLine, 0), total - 1);
  const from = windowed ? Math.max(0, focusIdx - WINDOW) : 0;
  const to = windowed ? Math.min(total, focusIdx + WINDOW) : total;

  const byLine = useMemo(() => {
    const m = new Map<number, LineMark[]>();
    for (const mk of marks) {
      const arr = m.get(mk.line) ?? [];
      arr.push(mk);
      m.set(mk.line, arr);
    }
    return m;
  }, [marks]);

  useEffect(() => {
    if (focusLine === undefined) return;
    const el = scroller.current?.querySelector<HTMLElement>(`[data-line="${focusLine}"]`);
    if (el && scroller.current) {
      const box = scroller.current;
      box.scrollTop = Math.max(0, el.offsetTop - box.clientHeight / 2 + 20);
    }
  }, [focusLine, source, from]);

  const gutterW = String(startLine + total).length;

  return (
    <div className="code" ref={scroller} style={{ maxHeight }} role="region" aria-label={ariaLabel} tabIndex={0}>
      {from > 0 && (
        <button className="code-more" onClick={() => setExpanded(true)}>
          {from} lines above - show the whole file
        </button>
      )}
      <table className="code-table" style={{ ["--gw" as string]: `${gutterW}ch` }}>
        <tbody>
          {tokens.slice(from, to).map((toks, k) => {
            const idx = from + k;
            const ln = startLine + idx;
            const ms = byLine.get(ln);
            const sev = ms?.find((m) => m.severity)?.severity;
            const steps = ms?.filter((m) => m.step !== undefined) ?? [];
            return (
              <tr
                key={ln}
                data-line={ln}
                className={[ms ? "code-row--marked" : "", sev ? `code-row--${sev}` : "", ln === focusLine ? "code-row--focus" : ""].join(" ")}
                onClick={onLineClick ? () => onLineClick(ln) : undefined}
              >
                <td className="code-pins">
                  {steps.slice(0, 3).map((m) => (
                    <span key={m.step} className={`pin pin--${m.kind ?? "assign"}`} title={m.label}>
                      {m.step}
                    </span>
                  ))}
                </td>
                <td className="code-ln" aria-hidden>
                  {ln}
                </td>
                <td className="code-src">
                  {toks.length === 0 ? (
                    "​"
                  ) : (
                    toks.map((t, j) => (
                      <span key={j} className={t.cls ? `tk-${t.cls}` : undefined}>
                        {t.text}
                      </span>
                    ))
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {to < total && (
        <button className="code-more" onClick={() => setExpanded(true)}>
          {total - to} more lines - show the whole file
        </button>
      )}
    </div>
  );
}

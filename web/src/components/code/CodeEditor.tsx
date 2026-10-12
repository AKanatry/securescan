import { useMemo, useRef } from "react";
import type { Severity } from "@/api/types";
import { highlight } from "./highlight";

/**
 * A lightweight code editor: a transparent <textarea> on top of a highlighted <pre>.
 * Both share the same metrics, so the caret, selection and native accessibility all keep working.
 */
export function CodeEditor({
  value,
  onChange,
  flagged = {},
  height = 460,
  label,
}: {
  value: string;
  onChange: (v: string) => void;
  flagged?: Record<number, Severity>;
  height?: number;
  label: string;
}) {
  const tokens = useMemo(() => highlight(value), [value]);
  const preRef = useRef<HTMLDivElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);

  const sync = (e: React.UIEvent<HTMLTextAreaElement>) => {
    const t = e.currentTarget;
    if (preRef.current) {
      preRef.current.scrollTop = t.scrollTop;
      preRef.current.scrollLeft = t.scrollLeft;
    }
    if (gutterRef.current) gutterRef.current.scrollTop = t.scrollTop;
  };

  return (
    <div className="editor" style={{ height }}>
      <div className="editor-gutter" ref={gutterRef} aria-hidden>
        {tokens.map((_, i) => (
          <div key={i} className={flagged[i + 1] ? `editor-ln editor-ln--${flagged[i + 1]}` : "editor-ln"}>
            {i + 1}
          </div>
        ))}
      </div>
      <div className="editor-stack">
        <div className="editor-hl" ref={preRef} aria-hidden>
          {tokens.map((toks, i) => (
            <div key={i} className={flagged[i + 1] ? `editor-line editor-line--${flagged[i + 1]}` : "editor-line"}>
              {toks.length === 0
                ? "​"
                : toks.map((t, j) => (
                    <span key={j} className={t.cls ? `tk-${t.cls}` : undefined}>
                      {t.text}
                    </span>
                  ))}
            </div>
          ))}
        </div>
        <textarea
          className="editor-input"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onScroll={sync}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          wrap="off"
          aria-label={label}
          onKeyDown={(e) => {
            if (e.key === "Tab" && !e.shiftKey) {
              e.preventDefault();
              const t = e.currentTarget;
              const { selectionStart: s, selectionEnd: en } = t;
              onChange(value.slice(0, s) + "    " + value.slice(en));
              requestAnimationFrame(() => (t.selectionStart = t.selectionEnd = s + 4));
            }
          }}
        />
      </div>
    </div>
  );
}

import { ArrowRightLeft, Circle, CornerDownRight, Crosshair, ShieldCheck, Undo2, type LucideIcon } from "lucide-react";
import type { Trace, TraceStep } from "@/api/types";
import { basename } from "@/lib/format";

const KIND: Record<TraceStep["kind"], { icon: LucideIcon; label: string }> = {
  source: { icon: Crosshair, label: "Source" },
  assign: { icon: CornerDownRight, label: "Flows into" },
  call: { icon: ArrowRightLeft, label: "Call" },
  return: { icon: Undo2, label: "Return" },
  sanitizer: { icon: ShieldCheck, label: "Sanitizer" },
  sink: { icon: Circle, label: "Sink" },
};

/**
 * The explanation of a taint finding: every hop from the untrusted source to the vulnerable call.
 * Selecting a step focuses it in the code viewer.
 */
export function TraceView({
  trace,
  selected,
  onSelect,
}: {
  trace: Trace;
  selected?: number;
  onSelect: (index: number, step: TraceStep) => void;
}) {
  return (
    <ol className="trace" aria-label="Data-flow path">
      {trace.steps.map((s, i) => {
        const meta = KIND[s.kind];
        const Icon = meta.icon;
        return (
          <li key={i} className={`trace-step trace-step--${s.kind}`} data-selected={selected === i || undefined}>
            <button type="button" onClick={() => onSelect(i, s)} aria-current={selected === i ? "step" : undefined}>
              <span className="trace-node" aria-hidden>
                <Icon />
              </span>
              <span className="trace-body">
                <span className="trace-head">
                  <span className="trace-index">{i + 1}</span>
                  <span className="trace-kind">{meta.label}</span>
                  <span className="trace-loc mono" title={`${s.location.file}:${s.location.line}`}>
                    {basename(s.location.file)}:{s.location.line}
                  </span>
                </span>
                <span className="trace-msg">{s.message}</span>
                {s.code && <code className="trace-code">{s.code}</code>}
              </span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

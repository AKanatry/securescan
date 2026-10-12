import { ArrowRight, Crosshair, Flag, ShieldCheck, Shuffle, Undo2, type LucideIcon } from "lucide-react";
import { Fragment } from "react";
import type { Trace, TraceStep } from "@/api/types";
import { basename } from "@/lib/format";

interface GraphNode {
  kind: TraceStep["kind"] | "hops";
  /** index of the first trace step this node stands for (used to focus it in the code viewer) */
  index: number;
  label: string;
  code: string;
  where: string;
  hops?: number;
}

const KIND: Record<GraphNode["kind"], { icon: LucideIcon; label: string }> = {
  source: { icon: Crosshair, label: "Source" },
  assign: { icon: Shuffle, label: "Flows into" },
  call: { icon: Shuffle, label: "Call" },
  return: { icon: Undo2, label: "Return" },
  sanitizer: { icon: ShieldCheck, label: "Sanitizer" },
  sink: { icon: Flag, label: "Sink" },
  hops: { icon: Shuffle, label: "Hops" },
};

const MAX_NODES = 6;

/** Collapse a trace into a short chain: source, the cross-function hops, any sanitizer, and the sink. */
export function graphNodes(trace: Trace): GraphNode[] {
  const nodes: GraphNode[] = [];
  let run: { from: number; steps: TraceStep[] } | null = null;
  const flush = () => {
    if (!run) return;
    const n = run.steps.length;
    const last = run.steps[n - 1]!;
    nodes.push(
      n === 1
        ? { kind: run.steps[0]!.kind, index: run.from, label: KIND[run.steps[0]!.kind].label, code: run.steps[0]!.code, where: `${basename(last.location.file)}:${last.location.line}` }
        : { kind: "hops", index: run.from, label: `${n} assignments`, code: last.code, where: `${basename(last.location.file)}:${last.location.line}`, hops: n },
    );
    run = null;
  };
  trace.steps.forEach((s, i) => {
    if (s.kind === "assign") {
      run = run ?? { from: i, steps: [] };
      run.steps.push(s);
      return;
    }
    flush();
    nodes.push({ kind: s.kind, index: i, label: KIND[s.kind].label, code: s.code, where: `${basename(s.location.file)}:${s.location.line}` });
  });
  flush();
  if (nodes.length <= MAX_NODES) return nodes;
  // keep the ends and any sanitizer; fold the rest into one summary node so the chain stays readable
  const head = nodes[0]!;
  const tail = nodes[nodes.length - 1]!;
  const sanitizer = nodes.find((n) => n.kind === "sanitizer");
  const middle = nodes.slice(1, -1).filter((n) => n !== sanitizer);
  const keep = middle.slice(0, MAX_NODES - 3 - (sanitizer ? 1 : 0));
  const folded = middle.length - keep.length;
  const out = [head, ...keep];
  if (folded > 0) out.push({ kind: "hops", index: middle[keep.length]!.index, label: `+${folded} more steps`, code: "", where: "see the timeline below", hops: folded });
  if (sanitizer) out.push(sanitizer);
  out.push(tail);
  return out;
}

/**
 * At-a-glance picture of one data-flow path. The step-by-step timeline below carries the detail; selecting a node here
 * focuses the matching step in the code viewer.
 */
export function FlowGraph({ trace, selected, onSelect }: { trace: Trace; selected?: number; onSelect: (index: number) => void }) {
  const nodes = graphNodes(trace);
  const sanitized = nodes.some((n) => n.kind === "sanitizer");
  return (
    <div className="fg" role="group" aria-label="Data-flow overview">
      <ol className="fg-chain">
        {nodes.map((n, i) => {
          const Icon = KIND[n.kind].icon;
          const last = trace.steps.length ? n.index : 0;
          const active = selected !== undefined && selected >= n.index && (i === nodes.length - 1 ? selected === last : selected < nodes[i + 1]!.index);
          return (
            <Fragment key={i}>
              <li className="fg-item">
                <button type="button" className={`fg-node fg-node--${n.kind}`} data-active={active || undefined} onClick={() => onSelect(n.index)}>
                  <span className="fg-kind">
                    <Icon aria-hidden /> {n.label}
                  </span>
                  {n.code ? <code className="fg-code">{n.code}</code> : null}
                  <span className="fg-where mono">{n.where}</span>
                </button>
              </li>
              {i < nodes.length - 1 && (
                <li className="fg-link" aria-hidden>
                  <span className="fg-line" />
                  <ArrowRight />
                </li>
              )}
            </Fragment>
          );
        })}
      </ol>
      <p className="fg-caption muted">
        {sanitized ? "A sanitizer sits on this path, but the engine could not prove it covers this sink." : "Untrusted data reaches the sink without being sanitised or validated."}
      </p>
    </div>
  );
}

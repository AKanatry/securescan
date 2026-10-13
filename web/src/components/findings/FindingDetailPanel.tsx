import { useQuery } from "@tanstack/react-query";
import { ExternalLink, FileCode2, GitBranch, Lightbulb, Route, ShieldCheck, Sparkles, X } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "@/api/client";
import type { Finding, FindingDetail, TraceStep } from "@/api/types";
import { CodeViewer, type LineMark } from "@/components/code/CodeViewer";
import { ConfidenceDots, EmptyState, Skeleton, SeverityBadge, StatusBadge, Tabs } from "@/components/ui/primitives";
import { basename } from "@/lib/format";
import { AiPanel } from "./AiPanel";
import { TraceView } from "./TraceView";
import { TriagePanel } from "./TriagePanel";

type Tab = "flow" | "code" | "ai" | "triage";

export function FindingDetailPanel({
  summary,
  aiEnabled,
  canEdit,
  onClose,
}: {
  summary: Finding;
  aiEnabled: boolean;
  /** developers and above may triage and use the AI assistant; viewers only read */
  canEdit: boolean;
  onClose?: () => void;
}) {
  const q = useQuery({ queryKey: ["finding", summary.id], queryFn: () => api.finding(summary.id) });
  const f = q.data;
  const [tab, setTab] = useState<Tab>("flow");

  return (
    <div className="detail" aria-live="polite">
      <div className="detail-head">
        <div className="detail-title">
          <div className="detail-badges">
            <SeverityBadge severity={summary.severity} />
            <StatusBadge status={summary.status} />
            {summary.is_new && <span className="badge badge--accent badge--plain">New</span>}
            <span className="muted" title="Priority score (0-100) combines severity, confidence and reachability">
              priority {summary.priority.toFixed(0)}
            </span>
          </div>
          <h2>{summary.title}</h2>
          <p className="detail-loc mono">
            {summary.file}:{summary.line}
          </p>
        </div>
        {onClose && (
          <button className="btn btn--ghost btn--icon btn--sm" onClick={onClose} aria-label="Close details">
            <X />
          </button>
        )}
      </div>

      <p className="detail-message">{summary.message}</p>

      <div className="detail-facts">
        <span>
          <ShieldCheck aria-hidden /> {summary.rule_id} · {summary.rule_name}
        </span>
        {summary.cwe && (
          <a href={`https://cwe.mitre.org/data/definitions/${summary.cwe}.html`} target="_blank" rel="noopener noreferrer">
            CWE-{summary.cwe} <ExternalLink aria-hidden />
          </a>
        )}
        <span>
          Confidence <ConfidenceDots level={summary.confidence} /> {summary.confidence}
        </span>
        {summary.tags
          .filter((t) => !t.startsWith("source:"))
          .map((t) => (
            <span className="tag" key={t}>
              {t}
            </span>
          ))}
      </div>

      <Tabs<Tab>
        label="Finding details"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "flow", label: "Data flow", icon: <Route /> },
          { id: "code", label: "Code", icon: <FileCode2 /> },
          { id: "ai", label: "AI assistant", icon: <Sparkles /> },
          { id: "triage", label: "Triage", icon: <GitBranch /> },
        ]}
      />

      <div className="detail-tab">
        {!f ? (
          <div style={{ display: "grid", gap: 10 }}>
            <Skeleton h={18} w="60%" />
            <Skeleton h={90} />
          </div>
        ) : tab === "flow" ? (
          <FlowTab finding={f} />
        ) : tab === "code" ? (
          <CodeTab finding={f} />
        ) : tab === "ai" ? (
          <AiPanel finding={f} aiEnabled={aiEnabled} canEdit={canEdit} />
        ) : (
          <TriagePanel finding={f} canEdit={canEdit} />
        )}
      </div>
    </div>
  );
}

function useSource(scanId: string, file: string) {
  return useQuery({
    queryKey: ["source", scanId, file],
    queryFn: () => api.source(scanId, file),
    staleTime: 5 * 60_000,
    retry: false,
  });
}

function FlowTab({ finding }: { finding: FindingDetail }) {
  const traces = finding.traces;
  const [ti, setTi] = useState(0);
  const trace = traces[ti];
  const last = trace?.steps[trace.steps.length - 1];
  const [sel, setSel] = useState<number | undefined>(trace ? trace.steps.length - 1 : undefined);
  const step: TraceStep | undefined = sel !== undefined ? trace?.steps[sel] : last;
  const file = step?.location.file ?? finding.file;
  const src = useSource(finding.scan_id, file);

  const marks: LineMark[] = useMemo(
    () =>
      (trace?.steps ?? [])
        .map((s, i) => ({ s, i }))
        .filter(({ s }) => s.location.file === file)
        .map(({ s, i }) => ({ line: s.location.line, step: i + 1, kind: s.kind, label: s.message, severity: s.kind === "sink" ? finding.severity : undefined })),
    [trace, file, finding.severity],
  );

  if (!trace) {
    return (
      <div className="flow-none">
        <p className="secondary">
          <strong>{finding.category === "secret" ? "Secret detection" : "Pattern rule"}</strong> - this finding is a direct match on the
          code and has no data-flow path.
        </p>
        <CodeTab finding={finding} />
      </div>
    );
  }

  return (
    <div className="flow">
      {traces.length > 1 && (
        <div className="flow-paths" role="tablist" aria-label="Alternative paths">
          {traces.map((t, i) => (
            <button
              key={i}
              role="tab"
              className="chip"
              aria-pressed={ti === i}
              onClick={() => {
                setTi(i);
                setSel(t.steps.length - 1);
              }}
            >
              Path {i + 1} <span className="count">{t.steps.length} steps</span>
            </button>
          ))}
        </div>
      )}
      <TraceView trace={trace} selected={sel} onSelect={(i) => setSel(i)} />
      <div className="flow-code">
        <div className="flow-code-head mono">
          <FileCode2 aria-hidden /> {basename(file)} <span className="muted">· line {step?.location.line}</span>
        </div>
        {src.isLoading ? (
          <Skeleton h={160} />
        ) : src.data ? (
          <CodeViewer source={src.data.content} marks={marks} focusLine={step?.location.line} maxHeight={320} ariaLabel={`Source of ${file}`} path={file} />
        ) : (
          <div className="alert alert--warn">
            <Lightbulb aria-hidden />
            <div>The source for this file is no longer stored (sources are purged after the retention window).</div>
          </div>
        )}
      </div>
    </div>
  );
}

function CodeTab({ finding }: { finding: FindingDetail }) {
  const src = useSource(finding.scan_id, finding.file);
  if (src.isLoading) return <Skeleton h={220} />;
  if (!src.data)
    return (
      <EmptyState icon={<FileCode2 />} title="Source not available">
        The scanned files are purged after the retention window. The offending line was:
        <code className="block-code">{finding.snippet}</code>
      </EmptyState>
    );
  const marks: LineMark[] = src.data.annotations.map((a) => ({ line: a.line, severity: a.severity, label: a.title }));
  return <CodeViewer source={src.data.content} marks={marks} focusLine={finding.line} maxHeight={460} ariaLabel={`Source of ${finding.file}`} path={finding.file} />;
}

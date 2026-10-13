import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BadgeCheck, Bot, ExternalLink, FlaskConical, RefreshCw, Sparkles, TriangleAlert } from "lucide-react";
import { api, ApiError } from "@/api/client";
import type { FindingDetail } from "@/api/types";
import { useToast } from "@/context/toast";
import { relativeTime } from "@/lib/format";
import { DiffView } from "./DiffView";
import { Spinner } from "@/components/ui/primitives";

const LIKELIHOOD = {
  low: { text: "Likely a real issue", cls: "badge--danger" },
  medium: { text: "Needs a human look", cls: "badge--neutral" },
  high: { text: "Possible false positive", cls: "badge--good" },
} as const;

export function AiPanel({ finding, aiEnabled, canEdit = true }: { finding: FindingDetail; aiEnabled: boolean; canEdit?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const ai = finding.ai;

  const onDone = (f: FindingDetail) => {
    qc.setQueryData(["finding", f.id], f);
    qc.invalidateQueries({ queryKey: ["findings"] });
  };
  const explain = useMutation({
    mutationFn: (regenerate: boolean) => api.explain(finding.id, regenerate),
    onSuccess: onDone,
    onError: (e: ApiError) => toast.error("AI assistant unavailable", e.message),
  });
  const verify = useMutation({
    mutationFn: () => api.verifyFix(finding.id),
    onSuccess: (f) => {
      onDone(f);
      toast[f.ai?.verification?.verified ? "success" : "info"]("Fix re-scanned", f.ai?.verification?.detail);
    },
    onError: (e: ApiError) => toast.error("Could not verify the fix", e.message),
  });

  const fix = ai?.fixed_code ?? null;
  const source = useQuery({
    queryKey: ["source", finding.scan_id, finding.file],
    queryFn: () => api.source(finding.scan_id, finding.file),
    enabled: !!fix,
    retry: false,
  });
  const lines = source.data?.content.split("\n");
  const before = fix && lines ? lines.slice(fix.start_line - 1, fix.end_line) : null;

  if (!ai) {
    return (
      <div className="ai-empty">
        <div className="ai-orb" aria-hidden>
          <Sparkles />
        </div>
        <h3>Explain this finding</h3>
        <p className="secondary">
          Get a plain-language explanation, a realistic attack scenario, a suggested fix and a triage hint.
          {aiEnabled
            ? " The code excerpt is sent to the AI provider with credentials redacted."
            : " Uses SecureScan's built-in knowledge base; nothing leaves your server."}
        </p>
        <button className="btn btn--primary" onClick={() => explain.mutate(false)} disabled={explain.isPending || !canEdit}
          title={canEdit ? undefined : "Needs the developer role"}>
          {explain.isPending ? <Spinner label="Generating" /> : <Sparkles />} Explain with AI
        </button>
        {!canEdit && <p className="field-hint">Generating explanations needs the developer role on this project.</p>}
      </div>
    );
  }

  const lk = LIKELIHOOD[ai.false_positive_likelihood];
  return (
    <div className="ai">
      <div className="ai-meta">
        <span className="badge badge--accent badge--plain">
          <Bot aria-hidden /> {ai.provider === "offline" ? "Built-in analysis" : (ai.model ?? ai.provider)}
        </span>
        <span className="muted">generated {relativeTime(ai.generated_at)}</span>
        <button className="btn btn--ghost btn--sm" onClick={() => explain.mutate(true)} disabled={explain.isPending || !canEdit} style={{ marginLeft: "auto" }}>
          {explain.isPending ? <Spinner label="Regenerating" /> : <RefreshCw />} Regenerate
        </button>
      </div>

      <p className="ai-summary">{ai.summary}</p>

      <section>
        <h4>Why it matters</h4>
        <p>{ai.why_it_matters}</p>
      </section>
      <section>
        <h4>How it could be exploited</h4>
        <p>{ai.attack_scenario}</p>
      </section>
      {ai.fix_steps.length > 0 && (
        <section>
          <h4>How to fix it</h4>
          <ol className="ai-steps">
            {ai.fix_steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ol>
        </section>
      )}

      {fix && (
        <section>
          <h4>
            Suggested change <span className="muted">({fix.origin === "mechanical" ? "automatic rewrite" : "AI proposal"})</span>
          </h4>
          {before ? (
            <DiffView before={before} after={fix.replacement.replace(/\n$/, "").split("\n")} startLine={fix.start_line} />
          ) : (
            <pre className="diff-raw" tabIndex={0}>{fix.replacement}</pre>
          )}
          {fix.explanation && <p className="muted" style={{ marginTop: 8 }}>{fix.explanation}</p>}
          <div className="ai-verify">
            {ai.verification ? (
              <div className={`alert ${ai.verification.verified ? "" : "alert--warn"}`}>
                {ai.verification.verified ? <BadgeCheck aria-hidden /> : <TriangleAlert aria-hidden />}
                <div>
                  <strong>{ai.verification.verified ? "Verified by re-scan" : "Not verified"}</strong>
                  <div>{ai.verification.detail}</div>
                </div>
              </div>
            ) : (
              <p className="muted">
                SecureScan can apply this change in memory and re-run the analysis to prove the finding disappears without
                introducing new ones.
              </p>
            )}
            <button className="btn btn--sm" onClick={() => verify.mutate()} disabled={verify.isPending || !canEdit} title={canEdit ? undefined : "Needs the developer role"}>
              {verify.isPending ? <Spinner label="Verifying" /> : <FlaskConical />} {ai.verification ? "Re-verify" : "Verify fix"}
            </button>
          </div>
        </section>
      )}

      <section className="ai-triage">
        <h4>Triage hint</h4>
        <span className={`badge badge--plain ${lk.cls}`}>{lk.text}</span>
        <p>{ai.triage_reasoning}</p>
      </section>

      {ai.references.length > 0 && (
        <section>
          <h4>References</h4>
          <ul className="ai-refs">
            {ai.references.map((r) => (
              <li key={r}>
                {/^https:\/\//.test(r) ? (
                  <a href={r} target="_blank" rel="noopener noreferrer">
                    {r.replace(/^https:\/\//, "")} <ExternalLink aria-hidden />
                  </a>
                ) : (
                  r
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

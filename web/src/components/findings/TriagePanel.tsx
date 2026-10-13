import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, Eye, OctagonX, ShieldQuestion, Undo2 } from "lucide-react";
import { useState } from "react";
import { api, ApiError } from "@/api/client";
import type { FindingDetail, TriageStatus } from "@/api/types";
import { useToast } from "@/context/toast";
import { relativeTime } from "@/lib/format";
import { STATUS_LABEL } from "@/lib/severity";

const ACTIONS: { status: TriageStatus; label: string; icon: typeof Check; hint: string }[] = [
  { status: "confirmed", label: "Confirm", icon: Check, hint: "A real issue that needs fixing" },
  { status: "false_positive", label: "False positive", icon: OctagonX, hint: "Not exploitable; hide it from reports" },
  { status: "accepted_risk", label: "Accept risk", icon: ShieldQuestion, hint: "Real, but knowingly not fixed" },
  { status: "open", label: "Reopen", icon: Undo2, hint: "Back to the triage queue" },
];

export function TriagePanel({ finding, canEdit = true }: { finding: FindingDetail; canEdit?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [note, setNote] = useState("");

  const m = useMutation({
    mutationFn: (status: TriageStatus) => api.triage(finding.id, status, note),
    onSuccess: (f) => {
      qc.setQueryData(["finding", f.id], f);
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["scan"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      setNote("");
      toast.success(`Marked as ${STATUS_LABEL[f.status].toLowerCase()}`);
    },
    onError: (e: ApiError) => toast.error("Could not update the finding", e.message),
  });

  return (
    <div className="triage">
      <div className="triage-current">
        <span className="muted">Current status</span>
        <strong>{STATUS_LABEL[finding.status]}</strong>
        {finding.first_seen_at && <span className="muted">· first seen {relativeTime(finding.first_seen_at)}</span>}
      </div>
      {finding.note && <p className="triage-note">“{finding.note}”</p>}

      {!canEdit && <p className="secondary">Your role on this project lets you read triage decisions but not change them. Ask a developer or maintainer.</p>}
      {canEdit && (
      <div className="field">
        <label htmlFor="triage-note">Note (optional)</label>
        <textarea
          id="triage-note"
          className="textarea"
          rows={2}
          maxLength={2000}
          placeholder="Why? e.g. input is validated upstream in middleware.py"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </div>
      )}
      {canEdit && (
        <div className="triage-actions">
          {ACTIONS.filter((a) => a.status !== finding.status).map((a) => (
            <button key={a.status} className="btn btn--sm" onClick={() => m.mutate(a.status)} disabled={m.isPending} title={a.hint}>
              <a.icon /> {a.label}
            </button>
          ))}
        </div>
      )}

      {finding.history.length > 0 && (
        <details className="triage-history">
          <summary>
            <Eye aria-hidden /> History ({finding.history.length})
          </summary>
          <ul>
            {finding.history.map((h) => (
              <li key={h.id}>
                <span>
                  {STATUS_LABEL[h.from_status as TriageStatus] ?? h.from_status} → <strong>{STATUS_LABEL[h.to_status as TriageStatus] ?? h.to_status}</strong>
                </span>
                <span className="muted">{relativeTime(h.created_at)}</span>
                {h.note && <em>{h.note}</em>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

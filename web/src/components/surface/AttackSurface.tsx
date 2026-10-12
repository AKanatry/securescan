import { useQuery } from "@tanstack/react-query";
import { Lock, LockOpen } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { SeverityBadge } from "@/components/ui/primitives";
import { basename, plural } from "@/lib/format";

/** The scanned project's HTTP entry points, each with the active findings reachable from it. */
export function AttackSurface({ scanId }: { scanId: string }) {
  const q = useQuery({ queryKey: ["surface", scanId], queryFn: () => api.surface(scanId), staleTime: 60_000 });
  const entries = q.data ?? [];
  if (entries.length === 0) return null;
  const exposed = entries.filter((e) => e.findings.length > 0).length;

  return (
    <details className="card surface" data-testid="attack-surface">
      <summary>
        <strong>Attack surface</strong>
        <span className="muted">
          {plural(entries.length, "entry point")}
          {exposed > 0 ? ` · ${exposed} exposed` : " · none exposed"}
        </span>
      </summary>
      <ul className="surface-list" aria-label="Entry points">
        {entries.map((e) => (
          <li key={e.id} className="surface-entry" data-severity={e.severity ?? "none"}>
            <div className="surface-head">
              {e.methods.map((m) => (
                <span key={m} className="tag mono">
                  {m}
                </span>
              ))}
              <strong className="mono surface-route">{e.route ?? e.name}</strong>
              {e.auth ? (
                <span className="muted surface-auth">
                  <Lock aria-hidden /> Authenticated
                </span>
              ) : (
                <span className="muted surface-auth">
                  <LockOpen aria-hidden /> Public
                </span>
              )}
              {e.severity && <SeverityBadge severity={e.severity} />}
              <span className="muted mono surface-loc">
                {basename(e.file)}:{e.line}
              </span>
            </div>
            {e.findings.length > 0 && (
              <ul className="surface-findings" aria-label={`Issues reachable from ${e.route ?? e.name}`}>
                {e.findings.map((f) => (
                  <li key={f.id}>
                    <SeverityBadge severity={f.severity} compact />
                    <Link to={`?f=${f.id}`} className="surface-finding">
                      {f.title}
                    </Link>
                    <span className="muted mono">:{f.line}</span>
                  </li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ul>
    </details>
  );
}

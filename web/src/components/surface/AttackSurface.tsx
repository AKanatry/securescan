import { useQuery } from "@tanstack/react-query";
import { Lock, Search, ShieldQuestion } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import type { SurfaceEntry } from "@/api/types";
import { SeverityBadge } from "@/components/ui/primitives";
import { basename, plural } from "@/lib/format";

const INITIAL = 20;

/** The scanned project's HTTP entry points, each with the active findings reachable from it. */
export function AttackSurface({ scanId }: { scanId: string }) {
  const q = useQuery({ queryKey: ["surface", scanId], queryFn: () => api.surface(scanId), staleTime: 60_000 });
  if (!q.data || q.data.length === 0) return null;
  return <Panel entries={q.data} />;
}

function Panel({ entries }: { entries: SurfaceEntry[] }) {
  const exposed = useMemo(() => entries.filter((e) => e.findings.length > 0), [entries]);
  const unauthenticated = exposed.filter((e) => e.auth !== "required").length;
  // worth seeing straight away when something is reachable; otherwise stay out of the way
  const [open, setOpen] = useState(exposed.length > 0);
  const [exposedOnly, setExposedOnly] = useState(false);
  const [text, setText] = useState("");
  const [shown, setShown] = useState(INITIAL);

  const needle = text.trim().toLowerCase();
  const visible = useMemo(
    () =>
      entries.filter(
        (e) =>
          (!exposedOnly || e.findings.length > 0) &&
          (!needle || `${e.route ?? ""} ${e.name} ${e.file} ${e.methods.join(" ")}`.toLowerCase().includes(needle)),
      ),
    [entries, exposedOnly, needle],
  );

  return (
    <details className="card surface" data-testid="attack-surface" open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>
        <strong>Attack surface</strong>
        <span className="muted">
          {plural(entries.length, "entry point")}
          {exposed.length > 0 ? ` · ${exposed.length} exposed` : " · none exposed"}
        </span>
        {unauthenticated > 0 && (
          <span className="badge badge--high badge--plain" title="Exposed entry points with no authentication check detected">
            {unauthenticated} without detected auth
          </span>
        )}
      </summary>

      <div className="surface-tools">
        <div className="input-icon surface-search">
          <Search aria-hidden />
          <input
            className="input"
            placeholder="Filter by route, method or file…"
            aria-label="Filter entry points"
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setShown(INITIAL);
            }}
          />
        </div>
        <label className="switch switch--sm">
          <input type="checkbox" checked={exposedOnly} onChange={(e) => setExposedOnly(e.target.checked)} />
          Exposed only
        </label>
      </div>

      {visible.length === 0 ? (
        <p className="muted surface-empty">No entry points match.</p>
      ) : (
        <ul className="surface-list" aria-label="Entry points">
          {visible.slice(0, shown).map((e) => (
            <Entry key={e.id} e={e} />
          ))}
        </ul>
      )}
      {visible.length > shown && (
        <button className="btn btn--sm surface-more" onClick={() => setShown((n) => n + 40)}>
          Show {Math.min(40, visible.length - shown)} more ({visible.length - shown} hidden)
        </button>
      )}
    </details>
  );
}

function Entry({ e }: { e: SurfaceEntry }) {
  const label = e.route ?? e.name;
  return (
    <li className="surface-entry" data-severity={e.severity ?? "none"}>
      <div className="surface-head">
        {e.methods.map((m) => (
          <span key={m} className="tag mono">
            {m}
          </span>
        ))}
        <strong className="mono surface-route">{label}</strong>
        {e.auth === "required" ? (
          <span className="muted surface-auth" title="Authentication evidence found in the code">
            <Lock aria-hidden /> Auth: {e.auth_via}
          </span>
        ) : (
          <span className="muted surface-auth" title="No decorator, dependency or in-handler check was found. Middleware is not analysed.">
            <ShieldQuestion aria-hidden /> Auth not detected
          </span>
        )}
        {e.severity && <SeverityBadge severity={e.severity} />}
        <span className="muted mono surface-loc">
          {basename(e.file)}:{e.line}
        </span>
      </div>
      {e.findings.length > 0 && (
        <ul className="surface-findings" aria-label={`Issues reachable from ${label}`}>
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
  );
}

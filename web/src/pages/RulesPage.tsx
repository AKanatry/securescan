import { useQuery } from "@tanstack/react-query";
import { ExternalLink, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "@/api/client";
import { PageHeader, SeverityBadge, Skeleton, Segmented } from "@/components/ui/primitives";

const CAT = { taint: "Data-flow", pattern: "Pattern", secret: "Secrets" } as const;

export function RulesPage() {
  const q = useQuery({ queryKey: ["rules"], queryFn: api.rules, staleTime: Infinity });
  const [text, setText] = useState("");
  const [cat, setCat] = useState<"all" | "taint" | "pattern" | "secret">("all");

  const rules = useMemo(() => {
    const t = text.trim().toLowerCase();
    return (q.data ?? []).filter(
      (r) =>
        (cat === "all" || r.category === cat) &&
        (!t || [r.id, r.name, r.title, r.description, `cwe-${r.cwe}`].some((x) => String(x).toLowerCase().includes(t))),
    );
  }, [q.data, text, cat]);

  return (
    <>
      <PageHeader title="Rules" subtitle="What SecureScan looks for, mapped to CWE and the OWASP Top 10." />
      <div className="rules-filters">
        <div className="input-icon" style={{ flex: 1, maxWidth: 380 }}>
          <Search aria-hidden />
          <input className="input" placeholder="Search rules, CWE ids…" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search rules" />
        </div>
        <Segmented
          label="Category"
          value={cat}
          onChange={setCat}
          options={[
            { id: "all", label: "All" },
            { id: "taint", label: "Data-flow" },
            { id: "pattern", label: "Pattern" },
            { id: "secret", label: "Secrets" },
          ]}
        />
      </div>
      {q.isLoading ? (
        <Skeleton h={300} />
      ) : (
        <div className="rules-grid">
          {rules.map((r, i) => (
            <article key={r.id} className="card card--pad rule rise" style={{ "--i": Math.min(i, 8) } as React.CSSProperties}>
              <div className="rule-head">
                <SeverityBadge severity={r.severity} />
                <span className="tag">{CAT[r.category as keyof typeof CAT] ?? r.category}</span>
                <span className="muted mono rule-id">{r.id}</span>
              </div>
              <h2>{r.title}</h2>
              <p className="secondary">{r.description}</p>
              <p className="rule-fix">
                <strong>Fix:</strong> {r.remediation}
              </p>
              <div className="rule-foot">
                {r.cwe && (
                  <a href={`https://cwe.mitre.org/data/definitions/${r.cwe}.html`} target="_blank" rel="noopener noreferrer">
                    CWE-{r.cwe} <ExternalLink aria-hidden />
                  </a>
                )}
                <span className="muted">{r.owasp}</span>
              </div>
            </article>
          ))}
          {rules.length === 0 && <p className="muted">No rules match “{text}”.</p>}
        </div>
      )}
    </>
  );
}

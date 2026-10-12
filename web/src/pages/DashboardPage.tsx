import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Clock3, FolderGit2, Rocket, ScanLine, ShieldAlert, Timer } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "@/api/client";
import { BarList } from "@/components/charts/BarList";
import { SeverityBar } from "@/components/charts/SeverityBar";
import { GradeRing } from "@/components/charts/small";
import { TrendChart } from "@/components/charts/TrendChart";
import { EmptyState, PageHeader, SeverityBadge, Skeleton } from "@/components/ui/primitives";
import { useAuth } from "@/context/auth";
import { plural, relativeTime, basename, dirname } from "@/lib/format";
import { aggregateTrend } from "@/lib/trend";

function Tile({ icon, label, value, sub, tone }: { icon: React.ReactNode; label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: "danger" }) {
  return (
    <div className={`tile ${tone ? `tile--${tone}` : ""}`}>
      <div className="tile-icon" aria-hidden>
        {icon}
      </div>
      <div>
        <div className="tile-label">{label}</div>
        <div className="tile-value">{value}</div>
        {sub && <div className="tile-sub">{sub}</div>}
      </div>
    </div>
  );
}

export function DashboardPage() {
  const { user } = useAuth();
  const nav = useNavigate();
  const q = useQuery({ queryKey: ["dashboard"], queryFn: api.dashboard, placeholderData: (p) => p, refetchInterval: 20_000 });
  const d = q.data;

  if (!d) {
    return (
      <>
        <PageHeader title="Dashboard" />
        <div className="grid-dash">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="card card--pad" style={{ gridColumn: "span 3" }}>
              <Skeleton h={90} />
            </div>
          ))}
        </div>
      </>
    );
  }

  const urgent = d.active_counts.critical + d.active_counts.high;
  const trend = aggregateTrend(d.trend);

  if (d.projects === 0) {
    return (
      <>
        <PageHeader title={`Welcome, ${user?.display_name?.split(" ")[0] ?? ""}`} subtitle="Let’s find your first vulnerability." />
        <div className="card">
          <EmptyState
            icon={<Rocket />}
            title="Create a project and upload your code"
            action={
              <Link className="btn btn--primary" to="/projects?new=1">
                Create a project <ArrowRight />
              </Link>
            }
          >
            Zip a Python repository, upload it, and SecureScan traces untrusted data through your functions in seconds.
            Or try a snippet in the <Link to="/playground">playground</Link> first.
          </EmptyState>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Dashboard"
        subtitle={`${plural(d.projects, "project")} · ${plural(d.scans, "scan")} · figures reflect each project’s latest scan`}
        actions={
          <Link className="btn btn--primary" to="/projects">
            <ScanLine /> New scan
          </Link>
        }
      />

      <div className="grid-dash">
        <section className="card hero rise" style={{ "--i": 0, gridColumn: "span 5" } as React.CSSProperties}>
          <GradeRing score={d.risk_score} grade={d.grade} />
          <div className="hero-body">
            <span className="eyebrow">Security posture</span>
            <div className="hero-number">
              {d.total_active.toLocaleString()} <small>active {d.total_active === 1 ? "finding" : "findings"}</small>
            </div>
            <p className="secondary">
              {urgent > 0 ? (
                <>
                  <strong>{urgent}</strong> critical or high need attention first.
                </>
              ) : d.total_active > 0 ? (
                "No critical or high findings. Nice."
              ) : (
                "Clean - nothing to fix right now."
              )}
            </p>
          </div>
        </section>

        <section className="card rise" style={{ "--i": 1, gridColumn: "span 7" } as React.CSSProperties}>
          <div className="card-head">
            <div>
              <h2>Findings by severity</h2>
              <p className="card-sub">Open and confirmed across all projects</p>
            </div>
          </div>
          <div className="card-body">
            <SeverityBar counts={d.active_counts} height={14} onSelect={() => nav("/projects")} />
          </div>
        </section>

        <div className="tiles rise" style={{ "--i": 2, gridColumn: "1 / -1" } as React.CSSProperties}>
          <Tile icon={<ShieldAlert />} label="Critical + High" value={urgent} tone={urgent ? "danger" : undefined} sub="fix these first" />
          <Tile icon={<FolderGit2 />} label="Projects" value={d.projects} sub={plural(d.scans, "scan")} />
          <Tile
            icon={<Timer />}
            label="Mean time to fix"
            value={d.mean_days_to_fix === null ? "–" : d.mean_days_to_fix < 1 ? "<1 day" : `${d.mean_days_to_fix.toFixed(1)} d`}
            sub={d.mean_days_to_fix === null ? "no fixes recorded yet" : "from first seen to resolved"}
          />
          <Tile icon={<Clock3 />} label="Last scan" value={d.recent_scans[0] ? relativeTime(d.recent_scans[0].created_at) : "–"} sub={d.recent_scans[0]?.project} />
        </div>

        <section className="card rise" style={{ "--i": 3, gridColumn: "span 8" } as React.CSSProperties}>
          <div className="card-head">
            <div>
              <h2>Findings over time</h2>
              <p className="card-sub">Sum of each project’s latest scan</p>
            </div>
          </div>
          <div className="card-body">
            <TrendChart points={trend} />
          </div>
        </section>

        <section className="card rise" style={{ "--i": 4, gridColumn: "span 4" } as React.CSSProperties}>
          <div className="card-head">
            <div>
              <h2>Most common issues</h2>
              <p className="card-sub">Findings per rule</p>
            </div>
          </div>
          <div className="card-body">
            <BarList
              items={d.top_rules.map((r) => ({ key: r.rule_id, label: r.title, sublabel: r.rule_id, value: r.count, color: "var(--series-1)" }))}
              empty="No findings. 🎉"
            />
          </div>
        </section>

        <section className="card rise" style={{ "--i": 5, gridColumn: "span 6" } as React.CSSProperties}>
          <div className="card-head">
            <div>
              <h2>Riskiest files</h2>
              <p className="card-sub">Highest severity first</p>
            </div>
          </div>
          <div className="card-body" style={{ paddingTop: 8 }}>
            {d.top_files.length === 0 ? (
              <p className="muted barlist-empty">No files with findings.</p>
            ) : (
              <ul className="filelist">
                {d.top_files.map((f) => (
                  <li key={f.scan_id + f.file}>
                    <Link to={`/scans/${f.scan_id}?file=${encodeURIComponent(f.file)}`} className="filelist-row">
                      <SeverityBadge severity={f.max_severity} compact />
                      <span className="filelist-name truncate">
                        <span className="muted">{dirname(f.file)}</span>
                        {basename(f.file)}
                      </span>
                      <span className="muted truncate filelist-proj">{f.project}</span>
                      <span className="tabular filelist-count">{f.count}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>

        <section className="card rise" style={{ "--i": 6, gridColumn: "span 6" } as React.CSSProperties}>
          <div className="card-head">
            <div>
              <h2>Recent scans</h2>
              <p className="card-sub">New and fixed relative to the previous scan</p>
            </div>
          </div>
          <div className="card-body" style={{ paddingTop: 8 }}>
            {d.recent_scans.length === 0 ? (
              <p className="muted barlist-empty">No completed scans yet.</p>
            ) : (
              <ul className="scanlist">
                {d.recent_scans.map((s) => (
                  <li key={s.id}>
                    <Link to={`/scans/${s.id}`} className="scanlist-row">
                      <div className="truncate">
                        <strong className="truncate">{s.project}</strong>
                        <span className="muted"> · {s.label}</span>
                      </div>
                      <span className="muted">{relativeTime(s.created_at)}</span>
                      <span className="scanlist-delta" title="New findings / fixed findings">
                        <span className={s.new ? "delta-bad" : "muted"}>+{s.new}</span>
                        <span className={s.fixed ? "delta-good" : "muted"}>−{s.fixed}</span>
                      </span>
                      <span className="tabular scanlist-total">{s.total}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </div>
    </>
  );
}

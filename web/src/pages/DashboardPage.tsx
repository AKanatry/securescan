import { useQuery } from "@tanstack/react-query";
import { ArrowDownRight, ArrowRight, ArrowUpRight, CheckCircle2, Clock3, FolderGit2, Minus, Rocket, ScanLine, ShieldAlert, Timer } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import type { Dashboard, ProjectHealth, QueueItem } from "@/api/types";
import { BarList } from "@/components/charts/BarList";
import { SeverityBar } from "@/components/charts/SeverityBar";
import { GradeRing, Sparkline } from "@/components/charts/small";
import { TrendChart } from "@/components/charts/TrendChart";
import { EmptyState, Grade, PageHeader, SeverityBadge, Skeleton } from "@/components/ui/primitives";
import { useAuth } from "@/context/auth";
import { basename, dirname, plural, relativeTime } from "@/lib/format";
import { aggregateTrend } from "@/lib/trend";

function greeting(name: string): string {
  const h = new Date().getHours();
  const part = h < 5 ? "Working late" : h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
  return name ? `${part}, ${name}` : part;
}

function headline(d: Dashboard, urgent: number): { title: string; sub: string; tone: "good" | "warn" | "danger" } {
  if (d.total_active === 0) return { title: "All clear", sub: "No open findings in the latest scans. Keep it that way by scanning on every change.", tone: "good" };
  if (urgent > 0) {
    const riskiest = d.projects_health.filter((p) => p.counts.critical + p.counts.high > 0);
    const where = riskiest.length === 1 ? ` in ${riskiest[0]!.name}` : riskiest.length > 1 ? ` across ${riskiest.length} projects` : "";
    return {
      title: `${plural(urgent, "critical or high issue")} to fix first`,
      sub: `Reachable from user input${where}. Start with the attention queue below, ordered by exploitability and impact.`,
      tone: "danger",
    };
  }
  return { title: "No critical issues", sub: `${plural(d.total_active, "finding")} remain, none of them critical or high. Work through the queue when you have time.`, tone: "warn" };
}

function Kpi({
  icon,
  label,
  value,
  foot,
  tone,
}: {
  icon: React.ReactNode;
  label: string;
  value: React.ReactNode;
  foot?: React.ReactNode;
  tone?: "danger" | "good";
}) {
  return (
    <div className={`kpi ${tone ? `kpi--${tone}` : ""}`}>
      <div className="kpi-top">
        <span className="kpi-icon" aria-hidden>
          {icon}
        </span>
        <span className="kpi-label">{label}</span>
      </div>
      <div className="kpi-value">{value}</div>
      {foot && <div className="kpi-foot">{foot}</div>}
    </div>
  );
}

function Delta({ n, fixed }: { n: number; fixed: number }) {
  return (
    <span className="kpi-delta">
      <span className={n ? "delta-bad" : "muted"} title="New findings in the latest scans">
        <ArrowUpRight aria-hidden /> {n} new
      </span>
      <span className={fixed ? "delta-good" : "muted"} title="Findings fixed since the previous scans">
        <ArrowDownRight aria-hidden /> {fixed} fixed
      </span>
    </span>
  );
}

function QueueRow({ item }: { item: QueueItem }) {
  return (
    <li>
      <Link to={`/scans/${item.scan_id}?f=${item.id}`} className="queue-row" data-sev={item.severity}>
        <SeverityBadge severity={item.severity} />
        <div className="queue-main">
          <strong className="truncate">{item.title}</strong>
          <span className="muted truncate mono">
            {item.project} · {dirname(item.file)}
            {basename(item.file)}:{item.line}
          </span>
        </div>
        {item.is_new && <span className="badge badge--accent badge--plain">New</span>}
        <ArrowRight className="queue-go" aria-hidden />
      </Link>
    </li>
  );
}

function HealthRow({ p }: { p: ProjectHealth }) {
  const trendDown = p.delta !== null && p.delta < 0;
  const trendUp = p.delta !== null && p.delta > 0;
  return (
    <li>
      <Link to={`/projects/${p.id}`} className="health-row">
        <Grade grade={p.grade} size={34} />
        <div className="health-main">
          <strong className="truncate">{p.name}</strong>
          <span className="muted">
            {p.scanning ? "Scanning…" : p.last_scan_at ? `${plural(p.total, "finding")} · ${relativeTime(p.last_scan_at)}` : "Not scanned yet"}
          </span>
        </div>
        <Sparkline values={p.trend.slice(-8)} width={72} height={26} label={`${p.name} findings over its last scans`} />
        <span className={`health-delta ${trendDown ? "delta-good" : trendUp ? "delta-bad" : "muted"}`} title="Change in findings since the previous scan">
          {trendDown ? <ArrowDownRight aria-hidden /> : trendUp ? <ArrowUpRight aria-hidden /> : <Minus aria-hidden />}
          <span className="sr-only">{trendDown ? "down" : trendUp ? "up" : "no change"}</span>
          {p.delta === null ? "" : Math.abs(p.delta)}
        </span>
      </Link>
    </li>
  );
}

function CardHead({ title, sub, action }: { title: string; sub?: string; action?: React.ReactNode }) {
  return (
    <div className="card-head">
      <div>
        <h2>{title}</h2>
        {sub && <p className="card-sub">{sub}</p>}
      </div>
      {action}
    </div>
  );
}

export function DashboardPage() {
  const { user } = useAuth();
  const q = useQuery({ queryKey: ["dashboard"], queryFn: api.dashboard, placeholderData: (p) => p, refetchInterval: 20_000 });
  const d = q.data;
  const first = user?.display_name?.split(" ")[0] ?? "";

  if (!d) {
    return (
      <>
        <PageHeader title="Dashboard" />
        <div className="grid-dash">
          <div className="card card--pad" style={{ gridColumn: "1 / -1" }}>
            <Skeleton h={170} />
          </div>
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="card card--pad" style={{ gridColumn: "span 3" }}>
              <Skeleton h={70} />
            </div>
          ))}
        </div>
      </>
    );
  }

  if (d.projects === 0) {
    return (
      <>
        <PageHeader title={`Welcome, ${first}`} subtitle="Let’s find your first vulnerability." />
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
            Zip a Python repository, upload it, and SecureScan traces untrusted data through your functions in seconds. Or try a snippet in
            the <Link to="/playground">playground</Link> first.
          </EmptyState>
        </div>
      </>
    );
  }

  const urgent = d.active_counts.critical + d.active_counts.high;
  const trend = aggregateTrend(d.trend);
  const h = headline(d, urgent);
  const top = d.priority_queue[0];
  const atRisk = d.projects_health.filter((p) => p.counts.critical + p.counts.high > 0).length;

  return (
    <>
      <PageHeader title="Dashboard" subtitle={greeting(first)} />

      <div className="grid-dash">
        <section className={`card command command--${h.tone} rise`} style={{ "--i": 0, gridColumn: "1 / -1" } as React.CSSProperties} aria-label="Security posture">
          <GradeRing score={d.risk_score} grade={d.grade} size={152} />
          <div className="command-body">
            <span className="eyebrow">Security posture</span>
            <h2 className="command-title">{h.title}</h2>
            <p className="secondary command-sub">{h.sub}</p>
            <div className="command-actions">
              {top ? (
                <Link className="btn btn--primary" to={`/scans/${top.scan_id}?f=${top.id}`}>
                  <ShieldAlert /> Review the top issue
                </Link>
              ) : (
                <Link className="btn btn--primary" to="/projects">
                  <ScanLine /> Scan a project
                </Link>
              )}
              <Link className="btn" to="/projects">
                All projects
              </Link>
            </div>
          </div>
          <div className="command-sev">
            <SeverityBar counts={d.active_counts} height={12} />
          </div>
        </section>

        <div className="kpis rise" style={{ "--i": 1, gridColumn: "1 / -1" } as React.CSSProperties}>
          <Kpi icon={<ScanLine />} label="Active findings" value={d.total_active.toLocaleString()} foot={<Delta n={d.new_since_last} fixed={d.fixed_since_last} />} />
          <Kpi
            icon={<ShieldAlert />}
            label="Critical + high"
            value={urgent}
            tone={urgent ? "danger" : "good"}
            foot={urgent ? `in ${plural(atRisk, "project")}` : "nothing urgent"}
          />
          <Kpi icon={<FolderGit2 />} label="Projects" value={d.projects} foot={`${plural(d.scans, "scan")} in total`} />
          <Kpi
            icon={<Timer />}
            label="Mean time to fix"
            value={d.mean_days_to_fix === null ? "–" : d.mean_days_to_fix < 1 ? "<1 day" : `${d.mean_days_to_fix.toFixed(1)} d`}
            foot={d.mean_days_to_fix === null ? "no fixes recorded yet" : "first seen → resolved"}
          />
        </div>

        <section className="card rise" style={{ "--i": 2, gridColumn: "span 7" } as React.CSSProperties}>
          <CardHead title="Attention queue" sub="What to fix first - ranked by severity, confidence and reachability" />
          <div className="card-body" style={{ paddingTop: 10 }}>
            {d.priority_queue.length === 0 ? (
              <div className="queue-empty">
                <CheckCircle2 aria-hidden />
                <div>
                  <strong>Nothing needs your attention</strong>
                  <p className="muted">There are no open findings in the latest scans.</p>
                </div>
              </div>
            ) : (
              <ol className="queue" aria-label="Findings to fix first">
                {d.priority_queue.slice(0, 6).map((item) => (
                  <QueueRow key={item.id} item={item} />
                ))}
              </ol>
            )}
          </div>
        </section>

        <section className="card rise" style={{ "--i": 3, gridColumn: "span 5" } as React.CSSProperties}>
          <CardHead title="Project health" sub="Highest risk first" action={<Link to="/projects" className="card-link">View all</Link>} />
          <div className="card-body" style={{ paddingTop: 10 }}>
            <ul className="health" aria-label="Project health">
              {d.projects_health.slice(0, 6).map((p) => (
                <HealthRow key={p.id} p={p} />
              ))}
            </ul>
          </div>
        </section>

        <section className="card rise" style={{ "--i": 4, gridColumn: "span 8" } as React.CSSProperties}>
          <CardHead title="Findings over time" sub="Sum of each project’s latest scan" />
          <div className="card-body">
            <TrendChart points={trend} height={310} />
          </div>
        </section>

        <section className="card rise" style={{ "--i": 5, gridColumn: "span 4" } as React.CSSProperties}>
          <CardHead title="OWASP Top 10" sub="Where the risk concentrates" />
          <div className="card-body">
            <BarList
              items={d.owasp.slice(0, 6).map((o) => ({
                key: o.category,
                label: o.category.replace(/^A\d+:\d+-/, ""),
                sublabel: o.category.split("-")[0],
                value: o.count,
                color: `var(--sev-${o.max_severity})`,
              }))}
              empty="No findings."
            />
          </div>
        </section>

        <section className="card rise" style={{ "--i": 6, gridColumn: "span 6" } as React.CSSProperties}>
          <CardHead title="Riskiest files" sub="Highest severity first" />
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

        <section className="card rise" style={{ "--i": 7, gridColumn: "span 6" } as React.CSSProperties}>
          <CardHead title="Recent scans" sub="New and fixed relative to the previous scan" />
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
                      <span className="muted">
                        <Clock3 className="inline-icon" aria-hidden /> {relativeTime(s.created_at)}
                      </span>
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

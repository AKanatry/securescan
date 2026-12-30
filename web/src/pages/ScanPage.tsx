import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertOctagon, ArrowLeft, CheckCheck, Download, FileSearch, Hourglass, Search, Square, X } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import { SEVERITIES, type Finding, type ScanDetail, type Severity, type TriageStatus } from "@/api/types";
import { SeverityBar } from "@/components/charts/SeverityBar";
import { FindingDetailPanel } from "@/components/findings/FindingDetailPanel";
import { AttackSurface } from "@/components/surface/AttackSurface";
import { ConfidenceDots, EmptyState, Grade, PageHeader, SeverityBadge, Skeleton, Spinner, StatusBadge } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";
import { basename, dirname, duration, plural, relativeTime } from "@/lib/format";
import { atLeast } from "@/lib/roles";
import { STATUS_LABEL } from "@/lib/severity";

const PAGE = 40;

function ProgressBanner({ scan, canCancel }: { scan: ScanDetail; canCancel: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const cancel = useMutation({
    mutationFn: () => api.cancelScan(scan.id),
    onSuccess: () => {
      toast.info("Cancelling scan…");
      qc.invalidateQueries({ queryKey: ["scan", scan.id] });
    },
    onError: (e: ApiError) => toast.error("Could not cancel", e.message),
  });
  const stage = scan.status === "queued" ? 0 : 1;
  return (
    <div className="card card--pad progress-banner" role="status" aria-live="polite">
      <div className="progress-top">
        <Spinner label="Scanning" />
        <div>
          <strong>{stage === 0 ? "Waiting for a worker…" : "Analysing your code…"}</strong>
          <p className="muted">Parsing modules, building control-flow graphs and propagating taint through function summaries.</p>
        </div>
        <button className="btn btn--sm" onClick={() => cancel.mutate()} disabled={cancel.isPending || !canCancel} title={canCancel ? undefined : "Needs the developer role"}>
          <Square /> Cancel
        </button>
      </div>
      <ol className="stages">
        {["Queued", "Analysing", "Done"].map((s, i) => (
          <li key={s} data-state={i < stage ? "done" : i === stage ? "active" : "todo"}>
            <span />
            {s}
          </li>
        ))}
      </ol>
      <div className="progress progress--indeterminate" aria-hidden>
        <span />
      </div>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
    </div>
  );
}

export function ScanPage() {
  const { id = "" } = useParams();
  const scanQ = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api.scan(id),
    refetchInterval: (q) => (q.state.data && (q.state.data.status === "queued" || q.state.data.status === "running") ? 1000 : false),
  });
  const scan = scanQ.data;
  const projectQ = useQuery({ queryKey: ["project", scan?.project_id], queryFn: () => api.project(scan!.project_id), enabled: !!scan });
  const [exporting, setExporting] = useState(false);
  const toast = useToast();

  if (scanQ.isError) {
    return (
      <EmptyState icon={<FileSearch />} title="Scan not found" action={<Link className="btn" to="/projects">Back to projects</Link>}>
        It may have been deleted, or you may not have access to it.
      </EmptyState>
    );
  }
  if (!scan) return <Skeleton h={220} />;

  const done = scan.status === "completed";
  const download = async (fmt: "sarif" | "json" | "csv") => {
    setExporting(true);
    try {
      await api.download(scan.id, fmt);
    } catch (e) {
      toast.error("Export failed", (e as Error).message);
    } finally {
      setExporting(false);
    }
  };

  return (
    <>
      <PageHeader
        back={
          <Link to={`/projects/${scan.project_id}`} className="back-link">
            <ArrowLeft /> {projectQ.data?.name ?? "Project"}
          </Link>
        }
        title={
          <span className="title-with-grade">
            {done && <Grade grade={scan.grade} size={40} />} {scan.label || `Scan ${scan.id.slice(0, 8)}`}
          </span>
        }
        subtitle={`${relativeTime(scan.created_at)}${scan.stats.duration_ms ? ` · analysed in ${duration(scan.stats.duration_ms)}` : ""}`}
        actions={
          done && (
            <div className="export">
              <span className="muted export-label">
                <Download aria-hidden /> Export
              </span>
              {(["sarif", "json", "csv"] as const).map((f) => (
                <button key={f} className="btn btn--sm" onClick={() => download(f)} disabled={exporting}>
                  {f.toUpperCase()}
                </button>
              ))}
            </div>
          )
        }
      />

      {(scan.status === "queued" || scan.status === "running") && <ProgressBanner scan={scan} canCancel={atLeast(projectQ.data?.role, "developer")} />}

      {scan.status === "failed" && (
        <div className="alert alert--danger" role="alert">
          <AlertOctagon aria-hidden />
          <div>
            <strong>The scan failed.</strong> {scan.error}
          </div>
        </div>
      )}
      {scan.status === "cancelled" && (
        <div className="alert alert--warn">
          <Hourglass aria-hidden />
          <div>This scan was cancelled before it finished.</div>
        </div>
      )}

      {done && (
        <>
          <div className="card card--pad scan-summary">
            <SeverityBar counts={scan.active_counts} height={12} />
            <div className="stats">
              <Stat label="New" value={<span className={scan.new_count ? "delta-bad" : undefined}>+{scan.new_count}</span>} />
              <Stat label="Fixed" value={<span className={scan.fixed_count ? "delta-good" : undefined}>−{scan.fixed_count}</span>} />
              <Stat label="Files" value={(scan.stats.files_scanned ?? 0).toLocaleString()} />
              <Stat label="Lines" value={(scan.stats.lines_of_code ?? 0).toLocaleString()} />
              <Stat label="Functions" value={(scan.stats.functions_analyzed ?? 0).toLocaleString()} />
              <Stat label="Suppressed" value={scan.suppressed} />
            </div>
          </div>
          {(scan.incomplete || scan.diagnostics.length > 0) && (
            <details className="diagnostics" open={Boolean(scan.incomplete)}>
              <summary>
                {scan.incomplete
                  ? `Incomplete analysis: ${plural(scan.stats.files_skipped || scan.diagnostics.length, "file")} could not be analysed — unresolved findings in skipped files remain open`
                  : `${plural(scan.diagnostics.length, "warning")} recorded during this scan`}
              </summary>
              {scan.diagnostics.length > 0 && (
                <ul>
                  {scan.diagnostics.slice(0, 50).map((d, i) => (
                    <li key={i}>
                      <span className="mono">{d.file || "-"}</span> {d.message}
                    </li>
                  ))}
                </ul>
              )}
            </details>
          )}
          <AttackSurface scanId={scan.id} />
          <Explorer scan={scan} aiEnabled={projectQ.data?.ai_enabled ?? false} canEdit={atLeast(projectQ.data?.role, "developer")} />
        </>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------------------------
function useDebounced<T>(value: T, ms = 250): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function Explorer({ scan, aiEnabled, canEdit }: { scan: ScanDetail; aiEnabled: boolean; canEdit: boolean }) {
  const [params, setParams] = useSearchParams();
  const sev = params.getAll("sev") as Severity[];
  const status = params.get("status") ?? "active";
  const file = params.get("file") ?? "";
  const newOnly = params.get("new") === "1";
  const sort = params.get("sort") ?? "priority";
  const selectedId = params.get("f");
  const [qInput, setQInput] = useState(params.get("q") ?? "");
  const q = useDebounced(qInput);
  const listRef = useRef<HTMLDivElement>(null);

  const patch = useCallback(
    (fn: (p: URLSearchParams) => void) => {
      const next = new URLSearchParams(params);
      fn(next);
      setParams(next, { replace: true });
    },
    [params, setParams],
  );
  useEffect(() => {
    patch((p) => (q ? p.set("q", q) : p.delete("q")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  const query = useInfiniteQuery({
    queryKey: ["findings", scan.id, sev, status, file, newOnly, sort, q],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      api.findings(scan.id, {
        severity: sev,
        status: status === "active" ? undefined : status === "all" ? ["open", "confirmed", "false_positive", "accepted_risk"] : [status],
        file: file || undefined,
        q: q || undefined,
        new_only: newOnly || undefined,
        sort,
        limit: PAGE,
        offset: pageParam,
      }),
    getNextPageParam: (last) => (last.offset + last.items.length < last.total ? last.offset + last.items.length : undefined),
    placeholderData: keepPreviousData,
  });
  const items = useMemo(() => query.data?.pages.flatMap((p) => p.items) ?? [], [query.data]);
  const total = query.data?.pages[0]?.total ?? 0;
  const selected = items.find((f) => f.id === selectedId) ?? null;
  const fileFilter = useQuery({ queryKey: ["files", scan.id], queryFn: () => api.files(scan.id), staleTime: 60_000 });

  const select = useCallback((f: Finding | null) => patch((p) => (f ? p.set("f", f.id) : p.delete("f"))), [patch]);

  // keyboard: j/k to move, Escape to close the detail. A layout effect, because this is a native listener: a passive
  // effect can run well after the commit under load, and a key pressed in that gap would reach the previous handler
  // (which still sees the previous, possibly empty, list).
  useLayoutEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (t.closest("input, textarea, select, [role=dialog], [contenteditable]") || e.metaKey || e.ctrlKey || e.altKey) return;
      if (!items.length) return;
      const i = items.findIndex((f) => f.id === selectedId);
      if (e.key === "j" || e.key === "ArrowDown") {
        if (e.key === "ArrowDown" && t.closest("[role=tablist]")) return;
        e.preventDefault();
        select(items[Math.min(i + 1, items.length - 1)] ?? null);
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        select(items[Math.max(i - 1, 0)] ?? null);
      } else if (e.key === "Escape" && selectedId) select(null);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [items, selectedId, select]);

  useEffect(() => {
    if (selectedId) listRef.current?.querySelector(`[data-id="${selectedId}"]`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId]);

  const toggleSev = (s: Severity) =>
    patch((p) => {
      const cur = p.getAll("sev");
      p.delete("sev");
      (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]).forEach((x) => p.append("sev", x));
    });
  const anyFilter = sev.length > 0 || status !== "active" || !!file || newOnly || !!q;

  return (
    <div className={`explorer ${selected ? "explorer--detail" : ""}`}>
      <div className="explorer-list">
        <div className="filters" role="search">
          <div className="input-icon filters-search">
            <Search aria-hidden />
            <input className="input" placeholder="Search file, message or code…" value={qInput} onChange={(e) => setQInput(e.target.value)} aria-label="Search findings" />
          </div>
          <div className="filters-chips" role="group" aria-label="Severity filter">
            {SEVERITIES.map((s) => (
              <button key={s} className="chip" aria-pressed={sev.includes(s)} onClick={() => toggleSev(s)} style={{ ["--dot" as string]: `var(--sev-${s})` }}>
                <span className="dot" aria-hidden />
                {s[0]!.toUpperCase() + s.slice(1)}
                <span className="count">{scan.active_counts[s]}</span>
              </button>
            ))}
          </div>
          <div className="filters-row">
            <select className="select select--sm" aria-label="Status" value={status} onChange={(e) => patch((p) => (e.target.value === "active" ? p.delete("status") : p.set("status", e.target.value)))}>
              <option value="active">Open &amp; confirmed</option>
              <option value="all">Everything</option>
              {(["false_positive", "accepted_risk", "fixed"] as TriageStatus[]).map((s) => (
                <option key={s} value={s}>
                  {STATUS_LABEL[s]}
                </option>
              ))}
            </select>
            <select className="select select--sm" aria-label="File" value={file} onChange={(e) => patch((p) => (e.target.value ? p.set("file", e.target.value) : p.delete("file")))}>
              <option value="">All files</option>
              {(fileFilter.data ?? []).map((f) => (
                <option key={f.file} value={f.file}>
                  {f.file} ({f.count})
                </option>
              ))}
            </select>
            <select className="select select--sm" aria-label="Sort" value={sort} onChange={(e) => patch((p) => p.set("sort", e.target.value))}>
              <option value="priority">Sort: priority</option>
              <option value="severity">Sort: severity</option>
              <option value="file">Sort: file</option>
              <option value="rule">Sort: rule</option>
            </select>
            <label className="switch switch--sm">
              <input type="checkbox" checked={newOnly} onChange={(e) => patch((p) => (e.target.checked ? p.set("new", "1") : p.delete("new")))} />
              New only
            </label>
            {anyFilter && (
              <button
                className="btn btn--ghost btn--sm"
                onClick={() => {
                  setQInput("");
                  setParams(selectedId ? { f: selectedId } : {}, { replace: true });
                }}
              >
                <X /> Clear
              </button>
            )}
          </div>
        </div>

        <div className="list-meta" aria-live="polite">
          <span>
            <strong>{total.toLocaleString()}</strong> {total === 1 ? "finding" : "findings"}
          </span>
          <span className="muted hint">
            <kbd>j</kbd> <kbd>k</kbd> to navigate
          </span>
        </div>

        <div className="finding-list" ref={listRef} role="listbox" aria-label="Findings" style={{ opacity: query.isPlaceholderData ? 0.6 : 1 }}>
          {query.isLoading ? (
            [0, 1, 2, 3].map((i) => (
              <div key={i} className="finding-skeleton" aria-hidden="true">
                <Skeleton h={44} />
              </div>
            ))
          ) : items.length === 0 ? (
            <EmptyState icon={<CheckCheck />} title={anyFilter ? "No findings match these filters" : "No findings 🎉"}>
              {anyFilter ? "Try clearing a filter." : "SecureScan found nothing to report in this scan."}
            </EmptyState>
          ) : (
            items.map((f) => (
              <button
                key={f.id}
                data-id={f.id}
                role="option"
                aria-selected={f.id === selectedId}
                className="finding-row"
                data-selected={f.id === selectedId || undefined}
                data-sev={f.severity}
                onClick={() => select(f)}
              >
                <div className="finding-row-top">
                  <SeverityBadge severity={f.severity} />
                  <strong className="finding-title truncate">{f.title}</strong>
                  {f.is_new && <span className="badge badge--accent badge--plain">New</span>}
                  {f.status !== "open" && <StatusBadge status={f.status} />}
                </div>
                <div className="finding-row-loc mono truncate">
                  <span className="muted">{dirname(f.file)}</span>
                  {basename(f.file)}:{f.line}
                </div>
                <code className="finding-row-code truncate">{f.snippet}</code>
                <div className="finding-row-foot">
                  <span className="muted">{f.rule_id}</span>
                  {f.cwe && <span className="muted">CWE-{f.cwe}</span>}
                  <ConfidenceDots level={f.confidence} />
                  {f.tags.includes("interprocedural") && <span className="tag">cross-function</span>}
                  {f.has_ai && <span className="tag">AI</span>}
                  <span className="priority tabular" title="Priority score">
                    {f.priority.toFixed(0)}
                  </span>
                </div>
              </button>
            ))
          )}
          {query.hasNextPage && (
            <button className="btn btn--block" onClick={() => query.fetchNextPage()} disabled={query.isFetchingNextPage} style={{ margin: "8px 0" }}>
              {query.isFetchingNextPage ? <Spinner label="Loading" /> : null} Load more ({total - items.length} remaining)
            </button>
          )}
        </div>
      </div>

      <div className="explorer-detail">
        {selected ? (
          <FindingDetailPanel key={selected.id} summary={selected} aiEnabled={aiEnabled} canEdit={canEdit} onClose={() => select(null)} />
        ) : (
          <div className="detail-placeholder">
            <EmptyState icon={<FileSearch />} title="Select a finding">
              See the exact data-flow path from the untrusted source to the vulnerable call, get an AI explanation and triage it.
            </EmptyState>
          </div>
        )}
      </div>
    </div>
  );
}

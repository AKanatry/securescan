import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, FileArchive, History, Settings2, Trash2, UploadCloud } from "lucide-react";
import { useCallback, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import type { Project, ProjectSettings, Severity } from "@/api/types";
import { SeverityBar } from "@/components/charts/SeverityBar";
import { Sparkline } from "@/components/charts/small";
import { EmptyState, Field, Grade, Modal, PageHeader, Skeleton, Spinner, Tabs } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";
import { duration, fullDate, plural, relativeTime } from "@/lib/format";
import { SEVERITY_META, totalOf } from "@/lib/severity";

const MAX_MB = 25;

function UploadCard({ project }: { project: Project }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [over, setOver] = useState(false);
  const [label, setLabel] = useState("");
  const [audit, setAudit] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const choose = useCallback((f: File | undefined) => {
    setProblem(null);
    if (!f) return;
    if (!f.name.toLowerCase().endsWith(".zip")) return setProblem("Please choose a .zip archive of your project.");
    if (f.size > MAX_MB * 1024 * 1024) return setProblem(`That archive is larger than ${MAX_MB} MB.`);
    setFile(f);
    setLabel((l) => l || f.name.replace(/\.zip$/i, ""));
  }, []);

  const m = useMutation({
    mutationFn: () => api.uploadScan(project.id, file!, label, audit),
    onSuccess: (scan) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["project-scans", project.id] });
      toast.success("Scan started");
      nav(`/scans/${scan.id}`);
    },
    onError: (e: ApiError) => setProblem(e.message),
  });

  return (
    <section className="card upload">
      <div
        className={`dropzone ${over ? "dropzone--over" : ""} ${file ? "dropzone--ready" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          choose(e.dataTransfer.files[0]);
        }}
      >
        <input ref={input} type="file" accept=".zip,application/zip" hidden onChange={(e) => choose(e.target.files?.[0])} aria-label="Choose a ZIP archive" />
        {file ? (
          <>
            <FileArchive className="dropzone-icon" aria-hidden />
            <div>
              <strong>{file.name}</strong>
              <div className="muted">{(file.size / 1024 / 1024).toFixed(2)} MB</div>
            </div>
            <button className="btn btn--ghost btn--sm" onClick={() => setFile(null)} disabled={m.isPending}>
              Change
            </button>
          </>
        ) : (
          <>
            <UploadCloud className="dropzone-icon" aria-hidden />
            <div>
              <strong>Drop a .zip of your project here</strong>
              <div className="muted">Only Python files and OpenAPI specs are read. Up to {MAX_MB} MB.</div>
            </div>
            <button className="btn" onClick={() => input.current?.click()}>
              Browse files
            </button>
          </>
        )}
      </div>
      {problem && (
        <div className="alert alert--danger" role="alert" style={{ marginTop: 12 }}>
          <div>{problem}</div>
        </div>
      )}
      {file && (
        <div className="upload-opts">
          <Field label="Label" htmlFor="scan-label">
            <input id="scan-label" className="input" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={200} placeholder="e.g. main @ 3f9a1c2" />
          </Field>
          <label className="switch">
            <input type="checkbox" checked={audit} onChange={(e) => setAudit(e.target.checked)} />
            <span>
              Audit mode
              <span className="field-hint" style={{ display: "block" }}>Also report speculative, low-confidence findings.</span>
            </span>
          </label>
          <button className="btn btn--primary" onClick={() => m.mutate()} disabled={m.isPending}>
            {m.isPending ? <Spinner label="Uploading" /> : <UploadCloud />} Start scan
          </button>
        </div>
      )}
    </section>
  );
}

function ScansTab({ project }: { project: Project }) {
  const nav = useNavigate();
  const q = useQuery({ queryKey: ["project-scans", project.id], queryFn: () => api.projectScans(project.id, 50), refetchInterval: (query) => (query.state.data?.items.some((s) => s.status === "queued" || s.status === "running") ? 1500 : false) });
  if (q.isLoading) return <Skeleton h={160} />;
  const items = q.data?.items ?? [];
  if (!items.length)
    return (
      <EmptyState icon={<History />} title="No scans yet">
        Upload a ZIP above to run the first scan.
      </EmptyState>
    );
  const history = [...items].reverse().map((s) => s.total_findings);
  return (
    <div className="card">
      <div className="table-scroll">
        <table className="table">
          <thead>
            <tr>
              <th>Scan</th>
              <th>Status</th>
              <th>Findings</th>
              <th className="num">New</th>
              <th className="num">Fixed</th>
              <th>Trend</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>
            {items.map((s, i) => (
              <tr key={s.id} className="clickable" onClick={() => nav(`/scans/${s.id}`)}>
                <td>
                  <Link to={`/scans/${s.id}`} onClick={(e) => e.stopPropagation()}>
                    <strong>{s.label || s.id.slice(0, 8)}</strong>
                  </Link>
                </td>
                <td>
                  <span className={`status status--${s.status}`}>
                    {(s.status === "queued" || s.status === "running") && <Spinner label={s.status} />}
                    {s.status}
                  </span>
                </td>
                <td style={{ minWidth: 190 }}>
                  {s.status === "completed" ? <SeverityBar counts={s.counts} legend={false} height={8} /> : <span className="muted">–</span>}
                </td>
                <td className="num">{s.status === "completed" ? s.new_count : "–"}</td>
                <td className="num">{s.status === "completed" ? s.fixed_count : "–"}</td>
                <td>{i === 0 ? <Sparkline values={history} label="Findings across scans" /> : null}</td>
                <td className="muted" title={fullDate(s.created_at)}>
                  {relativeTime(s.created_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function FixedTab({ project }: { project: Project }) {
  const q = useQuery({ queryKey: ["fixed", project.id], queryFn: () => api.fixed(project.id) });
  if (q.isLoading) return <Skeleton h={120} />;
  if (!q.data?.length)
    return (
      <EmptyState icon={<CheckCircle2 />} title="Nothing fixed yet">
        When a finding disappears in a later scan it shows up here with its time to fix.
      </EmptyState>
    );
  const sevName = (n: number) => (["info", "low", "medium", "high", "critical"] as Severity[])[n] ?? "info";
  return (
    <div className="card">
      <table className="table">
        <thead>
          <tr>
            <th>Issue</th>
            <th>File</th>
            <th>Severity</th>
            <th className="num">Time to fix</th>
          </tr>
        </thead>
        <tbody>
          {q.data.map((f) => {
            const days = (new Date(f.fixed_at).getTime() - new Date(f.first_seen_at).getTime()) / 86_400_000;
            const s = sevName(f.severity);
            return (
              <tr key={f.fingerprint}>
                <td>{f.title}</td>
                <td className="mono muted truncate" style={{ maxWidth: 280 }}>{f.file}</td>
                <td>
                  <span className={`badge badge--${s} badge--plain`}>{SEVERITY_META[s].label}</span>
                </td>
                <td className="num">{days < 1 ? "<1 day" : `${days.toFixed(1)} days`}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function SettingsTab({ project }: { project: Project }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  const [name, setName] = useState(project.name);
  const [description, setDescription] = useState(project.description);
  const [ai, setAi] = useState(project.ai_enabled);
  const [s, setS] = useState<ProjectSettings>(project.settings ?? {});
  const [exclude, setExclude] = useState((project.settings?.exclude ?? []).join("\n"));
  const [disable, setDisable] = useState((project.settings?.disable_rules ?? []).join(", "));
  const [confirm, setConfirm] = useState(false);

  const save = useMutation({
    mutationFn: () =>
      api.updateProject(project.id, {
        name,
        description,
        ai_enabled: ai,
        settings: {
          ...s,
          exclude: exclude.split("\n").map((x) => x.trim()).filter(Boolean),
          disable_rules: disable.split(",").map((x) => x.trim()).filter(Boolean),
        },
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["project", project.id] });
      toast.success("Settings saved", "They apply to the next scan.");
    },
    onError: (e: ApiError) => toast.error("Could not save", e.message),
  });
  const del = useMutation({
    mutationFn: () => api.deleteProject(project.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast.success("Project deleted");
      nav("/projects");
    },
  });

  return (
    <div className="settings">
      <section className="card card--pad settings-form">
        <h2>General</h2>
        <Field label="Name" htmlFor="s-name">
          <input id="s-name" className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
        </Field>
        <Field label="Description" htmlFor="s-desc">
          <input id="s-desc" className="input" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />
        </Field>
        <label className="switch">
          <input type="checkbox" checked={ai} onChange={(e) => setAi(e.target.checked)} />
          <span>
            Allow remote AI assistance
            <span className="field-hint" style={{ display: "block" }}>Required for external AI providers; the built-in analysis always works.</span>
          </span>
        </label>

        <div className="divider" />
        <h2>Scan options</h2>
        <div className="settings-row">
          <Field label="Minimum severity" htmlFor="s-sev">
            <select id="s-sev" className="select" value={s.min_severity ?? "info"} onChange={(e) => setS({ ...s, min_severity: e.target.value as Severity })}>
              {(["info", "low", "medium", "high", "critical"] as Severity[]).map((v) => (
                <option key={v} value={v}>{SEVERITY_META[v].label} and above</option>
              ))}
            </select>
          </Field>
          <Field label="Minimum confidence" htmlFor="s-conf">
            <select id="s-conf" className="select" value={s.min_confidence ?? "low"} onChange={(e) => setS({ ...s, min_confidence: e.target.value as ProjectSettings["min_confidence"] })}>
              <option value="low">Low and above</option>
              <option value="medium">Medium and above</option>
              <option value="high">High only</option>
            </select>
          </Field>
        </div>
        <Field label="Exclude paths" htmlFor="s-ex" hint="One glob per line, e.g. tests/** or **/migrations/**">
          <textarea id="s-ex" className="textarea mono" rows={3} value={exclude} onChange={(e) => setExclude(e.target.value)} />
        </Field>
        <Field label="Disabled rules" htmlFor="s-dis" hint="Comma separated rule IDs or names, e.g. SS033, weak-hash">
          <input id="s-dis" className="input mono" value={disable} onChange={(e) => setDisable(e.target.value)} />
        </Field>
        <div className="settings-row">
          <label className="switch">
            <input type="checkbox" checked={!!s.exclude_tests} onChange={(e) => setS({ ...s, exclude_tests: e.target.checked })} />
            <span>Skip test files</span>
          </label>
          <label className="switch">
            <input type="checkbox" checked={!!s.audit} onChange={(e) => setS({ ...s, audit: e.target.checked })} />
            <span>Audit mode by default</span>
          </label>
        </div>
        <div>
          <button className="btn btn--primary" onClick={() => save.mutate()} disabled={save.isPending || !name.trim()}>
            {save.isPending && <Spinner label="Saving" />} Save changes
          </button>
        </div>
      </section>

      <section className="card card--pad danger-zone">
        <h2>Danger zone</h2>
        <p className="secondary">Deleting a project removes all its scans, findings, triage history and stored sources.</p>
        <button className="btn btn--danger" onClick={() => setConfirm(true)}>
          <Trash2 /> Delete project
        </button>
      </section>

      {confirm && (
        <Modal
          title={`Delete “${project.name}”?`}
          description="This cannot be undone."
          onClose={() => setConfirm(false)}
          footer={
            <>
              <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
              <button className="btn btn--danger" onClick={() => del.mutate()} disabled={del.isPending}>Delete permanently</button>
            </>
          }
        >
          <p className="secondary">{plural(project.scan_count, "scan")} and all of their findings will be removed.</p>
        </Modal>
      )}
    </div>
  );
}

export function ProjectPage() {
  const { id = "" } = useParams();
  const [tab, setTab] = useState<"scans" | "fixed" | "settings">("scans");
  const q = useQuery({ queryKey: ["project", id], queryFn: () => api.project(id) });
  const p = q.data;

  if (q.isError) {
    return (
      <EmptyState icon={<Trash2 />} title="Project not found" action={<Link className="btn" to="/projects">Back to projects</Link>}>
        It may have been deleted, or you may not have access to it.
      </EmptyState>
    );
  }
  if (!p) return <Skeleton h={200} />;

  const latest = p.latest_scan;
  return (
    <>
      <PageHeader
        back={
          <Link to="/projects" className="back-link">
            <ArrowLeft /> Projects
          </Link>
        }
        title={
          <span className="title-with-grade">
            <Grade grade={p.grade} size={40} /> {p.name}
          </span>
        }
        subtitle={p.description || undefined}
        actions={
          latest && (
            <Link className="btn" to={`/scans/${latest.id}`}>
              Latest findings ({totalOf(p.active_counts)})
            </Link>
          )
        }
      />
      {latest && (
        <div className="card card--pad summary-strip">
          <SeverityBar counts={p.active_counts} height={10} />
          <div className="summary-meta">
            <span>{plural(p.scan_count, "scan")}</span>
            <span className="muted">last scan {relativeTime(latest.created_at)}</span>
            {latest.finished_at && latest.started_at && (
              <span className="muted">took {duration(new Date(latest.finished_at).getTime() - new Date(latest.started_at).getTime())}</span>
            )}
          </div>
        </div>
      )}
      <UploadCard project={p} />
      <Tabs
        label="Project sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "scans", label: "Scans", icon: <History />, count: p.scan_count },
          { id: "fixed", label: "Fixed", icon: <CheckCircle2 /> },
          { id: "settings", label: "Settings", icon: <Settings2 /> },
        ]}
      />
      <div style={{ marginTop: 18 }}>
        {tab === "scans" ? <ScansTab project={p} /> : tab === "fixed" ? <FixedTab project={p} /> : <SettingsTab project={p} />}
      </div>
    </>
  );
}

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, FolderPlus, Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import { SeverityBar } from "@/components/charts/SeverityBar";
import { EmptyState, Field, Grade, Modal, PageHeader, Skeleton } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";
import { plural, relativeTime } from "@/lib/format";
import { ROLE_LABEL } from "@/lib/roles";
import { totalOf } from "@/lib/severity";

export function CreateProjectModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [ai, setAi] = useState(false);
  const m = useMutation({
    mutationFn: () => api.createProject({ name, description, ai_enabled: ai }),
    onSuccess: (p) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      toast.success("Project created");
      onClose();
      nav(`/projects/${p.id}`);
    },
  });
  const err = m.error as ApiError | null;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (name.trim()) m.mutate();
  };
  return (
    <Modal
      title="New project"
      description="A project groups the scans of one code base so findings can be tracked over time."
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose} type="button">
            Cancel
          </button>
          <button className="btn btn--primary" onClick={submit} disabled={!name.trim() || m.isPending}>
            Create project
          </button>
        </>
      }
    >
      <form onSubmit={submit} style={{ display: "grid", gap: 16 }}>
        {err && (
          <div className="alert alert--danger" role="alert">
            <div>{err.message}</div>
          </div>
        )}
        <Field label="Name" htmlFor="proj-name" error={err?.fields.find((f) => f.field === "name")?.message}>
          <input id="proj-name" data-autofocus className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="payments-service" />
        </Field>
        <Field label="Description" htmlFor="proj-desc">
          <input id="proj-desc" className="input" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} placeholder="Optional" />
        </Field>
        <label className="switch">
          <input type="checkbox" checked={ai} onChange={(e) => setAi(e.target.checked)} />
          <span>
            Allow remote AI assistance
            <span className="field-hint" style={{ display: "block" }}>
              Only matters if the server uses an external AI provider; short code excerpts are sent with secrets redacted.
            </span>
          </span>
        </label>
      </form>
    </Modal>
  );
}

export function ProjectsPage() {
  const [params, setParams] = useSearchParams();
  const q = useQuery({ queryKey: ["projects"], queryFn: api.projects });
  const creating = params.get("new") === "1";
  const close = () => {
    params.delete("new");
    setParams(params, { replace: true });
  };

  return (
    <>
      <PageHeader
        title="Projects"
        subtitle="Each project tracks one code base across scans."
        actions={
          <button className="btn btn--primary" onClick={() => setParams({ new: "1" })}>
            <Plus /> New project
          </button>
        }
      />
      {q.isLoading ? (
        <div className="grid-cards">
          {[0, 1, 2].map((i) => (
            <div key={i} className="card card--pad">
              <Skeleton h={120} />
            </div>
          ))}
        </div>
      ) : q.data && q.data.length > 0 ? (
        <div className="grid-cards">
          {q.data.map((p, i) => (
            <Link key={p.id} to={`/projects/${p.id}`} className="card card--interactive project-card rise" style={{ "--i": i } as React.CSSProperties}>
              <div className="project-card-head">
                <Grade grade={p.grade} size={44} />
                <div className="project-card-title">
                  <h2 className="truncate">{p.name}</h2>
                  <p className="muted truncate">{p.description || "No description"}</p>
                  {p.role && p.role !== "owner" && (
                    <p className="muted truncate project-shared">
                      <span className="badge badge--neutral badge--plain">{ROLE_LABEL[p.role]}</span> shared by {p.owner_email}
                    </p>
                  )}
                </div>
              </div>
              {p.latest_scan ? (
                <>
                  <SeverityBar counts={p.active_counts} legend={false} height={8} />
                  <div className="project-card-meta">
                    <span>{plural(totalOf(p.active_counts), "active finding")}</span>
                    <span className="muted">scanned {relativeTime(p.latest_scan.created_at)}</span>
                  </div>
                </>
              ) : (
                <p className="muted project-card-empty">No scans yet. Upload a ZIP to get started.</p>
              )}
              <div className="project-card-foot">
                <span className="muted">{plural(p.scan_count, "scan")}</span>
                {p.ai_enabled && (
                  <span className="badge badge--accent badge--plain">
                    <Bot aria-hidden /> AI
                  </span>
                )}
              </div>
            </Link>
          ))}
        </div>
      ) : (
        <div className="card">
          <EmptyState
            icon={<FolderPlus />}
            title="No projects yet"
            action={
              <button className="btn btn--primary" onClick={() => setParams({ new: "1" })}>
                <Plus /> Create your first project
              </button>
            }
          >
            Projects keep a history of scans so SecureScan can show what’s new, what’s fixed, and how long fixes take.
          </EmptyState>
        </div>
      )}
      {creating && <CreateProjectModal onClose={close} />}
    </>
  );
}

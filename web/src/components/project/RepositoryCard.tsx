import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, GitBranch, KeyRound, Link2Off, Webhook } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import type { Repository } from "@/api/types";
import { Field, Modal, Skeleton, Spinner } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";

/** Starts a scan of the connected repository and opens it. */
export function useScanRepository(projectId: string) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  return useMutation({
    mutationFn: () => api.scanRepository(projectId),
    onSuccess: (scan) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["project", projectId] });
      qc.invalidateQueries({ queryKey: ["project-scans", projectId] });
      toast.success("Scan started", "The repository is being cloned.");
      nav(`/scans/${scan.id}`);
    },
    onError: (e: ApiError) => toast.error("Could not start the scan", e.message),
  });
}

export function ScanRepositoryButton({ projectId }: { projectId: string }) {
  const scan = useScanRepository(projectId);
  return (
    <button className="btn" onClick={() => scan.mutate()} disabled={scan.isPending}>
      {scan.isPending ? <Spinner label="Starting" /> : <GitBranch />} Scan repository
    </button>
  );
}

function SecretPanel({ repo, origin }: { repo: Repository; origin: string }) {
  const toast = useToast();
  const url = repo.webhook_url ?? `${origin}${repo.webhook_path ?? ""}`;
  const copy = (text: string, what: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => toast.success(`${what} copied`),
      () => toast.error("Could not copy", "Select the text and copy it manually."),
    );
  };
  return (
    <div className="secret-panel" role="group" aria-label="Webhook settings">
      <Field label="Payload URL" htmlFor="wh-url">
        <div className="input-row">
          <input id="wh-url" className="input mono" readOnly value={url} onFocus={(e) => e.currentTarget.select()} />
          <button className="btn btn--sm" onClick={() => copy(url, "URL")} aria-label="Copy the payload URL">
            <Copy /> Copy
          </button>
        </div>
      </Field>
      {repo.webhook_secret ? (
        <Field label="Secret" htmlFor="wh-secret" hint="Shown only now. Paste it into the webhook settings of your Git host; if you lose it, rotate it.">
          <div className="input-row">
            <input id="wh-secret" className="input mono" readOnly value={repo.webhook_secret} onFocus={(e) => e.currentTarget.select()} />
            <button className="btn btn--sm" onClick={() => copy(repo.webhook_secret!, "Secret")} aria-label="Copy the secret">
              <Copy /> Copy
            </button>
          </div>
        </Field>
      ) : null}
      <p className="field-hint">
        GitHub: content type <code>application/json</code>, event <em>push</em>. GitLab: put the secret in <em>Secret token</em> and enable <em>Push events</em>.
      </p>
    </div>
  );
}

export function RepositoryCard({ projectId }: { projectId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: ["repository", projectId], queryFn: () => api.repository(projectId) });
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("");
  const [fresh, setFresh] = useState<Repository | null>(null); // the response that carries the one-time secret
  const [confirm, setConfirm] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["repository", projectId] });
    qc.invalidateQueries({ queryKey: ["project", projectId] });
  };
  const connect = useMutation({
    mutationFn: () => api.connectRepository(projectId, url.trim(), branch),
    onSuccess: (r) => {
      setProblem(null);
      setFresh(r.webhook_secret ? r : null);
      refresh();
      toast.success("Repository connected");
    },
    onError: (e: ApiError) => setProblem(e.message),
  });
  const rotate = useMutation({
    mutationFn: () => api.rotateWebhookSecret(projectId),
    onSuccess: (r) => {
      setFresh(r);
      refresh();
      toast.success("New secret created", "The old one no longer works.");
    },
    onError: (e: ApiError) => toast.error("Could not rotate the secret", e.message),
  });
  const disconnect = useMutation({
    mutationFn: () => api.disconnectRepository(projectId),
    onSuccess: () => {
      setConfirm(false);
      setFresh(null);
      refresh();
      toast.success("Repository disconnected");
    },
  });

  if (q.isLoading) return <Skeleton h={120} />;
  const repo = q.data;
  const origin = typeof window === "undefined" ? "" : window.location.origin;

  return (
    <section className="card card--pad settings-form" aria-labelledby="repo-title">
      <h2 id="repo-title">Git repository</h2>
      {repo?.configured ? (
        <>
          <p className="secondary">
            <GitBranch aria-hidden style={{ verticalAlign: "-3px", width: 16, height: 16 }} /> <strong className="mono">{repo.url}</strong>
            {" · "}
            {repo.branch ? <span className="mono">{repo.branch}</span> : <span className="muted">default branch</span>}
          </p>
          <SecretPanel repo={fresh ?? repo} origin={origin} />
          <div className="btn-row">
            <button className="btn" onClick={() => rotate.mutate()} disabled={rotate.isPending}>
              {rotate.isPending ? <Spinner label="Rotating" /> : <KeyRound />} Rotate secret
            </button>
            <button className="btn btn--danger" onClick={() => setConfirm(true)}>
              <Link2Off /> Disconnect
            </button>
          </div>
        </>
      ) : (
        <>
          <p className="secondary">
            Connect a public repository to scan it without uploading a ZIP, and scan automatically on every push. Only <code>https://</code> URLs are supported.
          </p>
          <div className="settings-row">
            <Field label="Repository URL" htmlFor="repo-url">
              <input id="repo-url" className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://github.com/org/repo" maxLength={500} />
            </Field>
            <Field label="Branch" htmlFor="repo-branch" hint="Leave empty for the default branch">
              <input id="repo-branch" className="input mono" value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" maxLength={100} />
            </Field>
          </div>
          {problem && (
            <div className="alert alert--danger" role="alert">
              <div>{problem}</div>
            </div>
          )}
          <div>
            <button className="btn btn--primary" onClick={() => connect.mutate()} disabled={connect.isPending || !url.trim()}>
              {connect.isPending ? <Spinner label="Connecting" /> : <Webhook />} Connect repository
            </button>
          </div>
        </>
      )}
      {confirm && (
        <Modal
          title="Disconnect the repository?"
          description="Push webhooks stop working immediately. Existing scans are kept."
          onClose={() => setConfirm(false)}
          footer={
            <>
              <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
              <button className="btn btn--danger" onClick={() => disconnect.mutate()} disabled={disconnect.isPending}>Disconnect</button>
            </>
          }
        >
          <p className="secondary">You can connect it again later; a new webhook secret will be created.</p>
        </Modal>
      )}
    </section>
  );
}

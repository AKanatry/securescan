import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, GitBranch, KeyRound, Link2Off, Webhook } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import type { Repository, RepositoryAccess } from "@/api/types";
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

/** The access token (write-only) and the commit status SecureScan reports back to the Git host. */
function AccessPanel({ repo, projectId, onSaved }: { repo: Repository; projectId: string; onSaved: () => void }) {
  const toast = useToast();
  const [token, setToken] = useState("");
  const [report, setReport] = useState(!!repo.report_status);
  const [failOn, setFailOn] = useState<NonNullable<Repository["status_fail_on"]>>(repo.status_fail_on ?? "high");
  const [problem, setProblem] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (access: RepositoryAccess) => api.connectRepository(projectId, repo.url ?? "", repo.branch ?? "", access),
    onSuccess: () => {
      setToken("");
      setProblem(null);
      onSaved();
      toast.success("Access settings saved");
    },
    onError: (e: ApiError) => setProblem(e.message),
  });
  return (
    <div className="secret-panel" role="group" aria-label="Access and commit status">
      <Field
        label="Access token"
        htmlFor="repo-token"
        hint={
          repo.has_token
            ? "A token is stored (encrypted, never shown again). Type a new one to replace it."
            : "Needed for private repositories and for reporting commit statuses. Read access to the code; write access to commit statuses."
        }
      >
        <div className="input-row">
          <input
            id="repo-token"
            className="input mono"
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder={repo.has_token ? "unchanged" : "github_pat_…"}
            maxLength={300}
          />
          {repo.has_token && (
            <button className="btn btn--sm" onClick={() => save.mutate({ token: "", report_status: false })} disabled={save.isPending}>
              Remove
            </button>
          )}
        </div>
      </Field>
      <label className="switch">
        <input type="checkbox" checked={report} onChange={(e) => setReport(e.target.checked)} />
        <span>Report the result to the Git host as a commit status, so a pull request shows it</span>
      </label>
      <Field label="Fail the status on new findings of" htmlFor="repo-failon" hint="The first scan is a baseline and never fails.">
        <select id="repo-failon" className="select" value={failOn} onChange={(e) => setFailOn(e.target.value as typeof failOn)}>
          <option value="low">low severity or above</option>
          <option value="medium">medium severity or above</option>
          <option value="high">high severity or above</option>
          <option value="critical">critical severity</option>
        </select>
      </Field>
      {problem && (
        <div className="alert alert--danger" role="alert">
          <div>{problem}</div>
        </div>
      )}
      <div>
        <button
          className="btn"
          onClick={() => save.mutate({ ...(token.trim() ? { token: token.trim() } : {}), report_status: report, status_fail_on: failOn })}
          disabled={save.isPending}
        >
          {save.isPending ? <Spinner label="Saving" /> : <KeyRound />} Save access settings
        </button>
      </div>
    </div>
  );
}

export function RepositoryCard({ projectId }: { projectId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({ queryKey: ["repository", projectId], queryFn: () => api.repository(projectId) });
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("");
  const [connectToken, setConnectToken] = useState("");
  const [fresh, setFresh] = useState<Repository | null>(null); // the response that carries the one-time secret
  const [confirm, setConfirm] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["repository", projectId] });
    qc.invalidateQueries({ queryKey: ["project", projectId] });
  };
  const connect = useMutation({
    mutationFn: () => api.connectRepository(projectId, url.trim(), branch, ...(connectToken.trim() ? [{ token: connectToken.trim() }] : [])),
    onSuccess: (r) => {
      setProblem(null);
      setConnectToken("");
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
          <AccessPanel key={`${repo.has_token}-${repo.report_status}-${repo.status_fail_on}`} repo={repo} projectId={projectId} onSaved={refresh} />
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
            Connect a repository to scan it without uploading a ZIP, and scan automatically on every push. Only <code>https://</code> URLs are supported; a private repository needs an access token.
          </p>
          <div className="settings-row">
            <Field label="Repository URL" htmlFor="repo-url">
              <input id="repo-url" className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://github.com/org/repo" maxLength={500} />
            </Field>
            <Field label="Branch" htmlFor="repo-branch" hint="Leave empty for the default branch">
              <input id="repo-branch" className="input mono" value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" maxLength={100} />
            </Field>
          </div>
          <Field label="Access token (optional)" htmlFor="repo-token-new" hint="For a private repository. It is stored encrypted and never shown again.">
            <input id="repo-token-new" className="input mono" type="password" autoComplete="off" value={connectToken} onChange={(e) => setConnectToken(e.target.value)} maxLength={300} />
          </Field>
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

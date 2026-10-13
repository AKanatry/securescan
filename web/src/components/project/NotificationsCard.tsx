import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, Copy, Mail, Send, Trash2, Webhook } from "lucide-react";
import { useState } from "react";
import { api, ApiError } from "@/api/client";
import type { ChannelKind, ChannelTrigger, NotificationChannel, Severity } from "@/api/types";
import { Field, Modal, Skeleton, Spinner } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";
import { relativeTime } from "@/lib/format";
import { SEVERITY_META } from "@/lib/severity";

const TRIGGERS: { id: ChannelTrigger; label: string; hint: string }[] = [
  { id: "new_findings", label: "New findings", hint: "Issues the previous scan did not have (the first scan is a baseline)" },
  { id: "grade_drop", label: "Grade drops", hint: "The project's grade got worse" },
  { id: "scan_failed", label: "Scan fails", hint: "The scan could not be completed" },
];
const KIND_LABEL: Record<ChannelKind, string> = { slack: "Slack", webhook: "Webhook", email: "E-mail" };
const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

function KindIcon({ kind }: { kind: ChannelKind }) {
  return kind === "email" ? <Mail aria-hidden /> : kind === "webhook" ? <Webhook aria-hidden /> : <BellRing aria-hidden />;
}

function summary(c: NotificationChannel): string {
  const parts = TRIGGERS.filter((t) => c.triggers.includes(t.id)).map((t) => t.label.toLowerCase());
  const sev = c.triggers.includes("new_findings") ? ` (${SEVERITY_META[c.min_severity].label.toLowerCase()} and above)` : "";
  return parts.length ? `${parts.join(", ")}${sev}` : "no triggers selected";
}

function ChannelRow({ channel, projectId }: { channel: NotificationChannel; projectId: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [confirm, setConfirm] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["channels", projectId] });

  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api.updateChannel(channel.id, { enabled }),
    onSuccess: refresh,
    onError: (e: ApiError) => toast.error("Could not update the channel", e.message),
  });
  const test = useMutation({
    mutationFn: () => api.testChannel(channel.id),
    onSuccess: (d) => {
      refresh();
      if (d.status === "ok") toast.success("Test message sent", `${channel.name} answered${d.http_status ? ` (HTTP ${d.http_status})` : ""}.`);
      else toast.error("The test message was not delivered", d.error || "unknown error");
    },
    onError: (e: ApiError) => toast.error("Could not send the test", e.message),
  });
  const del = useMutation({
    mutationFn: () => api.deleteChannel(channel.id),
    onSuccess: () => {
      setConfirm(false);
      refresh();
      toast.success("Channel removed");
    },
  });

  return (
    <li className={`channel ${channel.enabled ? "" : "channel--off"}`}>
      <span className="channel-icon">
        <KindIcon kind={channel.kind} />
      </span>
      <div className="channel-main">
        <strong>{channel.name}</strong>
        <span className="muted"> · {KIND_LABEL[channel.kind]}{channel.target_host ? ` · ${channel.target_host}` : ""}</span>
        <div className="muted channel-sub">{summary(channel)}</div>
        {channel.last_status && (
          <div className={`channel-status channel-status--${channel.last_status}`}>
            {channel.last_status === "ok" ? "Last delivery succeeded" : channel.last_status === "failed" ? "Last delivery failed" : "Last delivery skipped"}
            {channel.last_sent_at ? ` ${relativeTime(channel.last_sent_at)}` : ""}
            {channel.last_status !== "ok" && channel.last_error ? ` — ${channel.last_error}` : ""}
          </div>
        )}
      </div>
      <div className="channel-actions">
        <label className="switch">
          <input type="checkbox" checked={channel.enabled} onChange={(e) => toggle.mutate(e.target.checked)} aria-label={`${channel.name} enabled`} />
          <span>On</span>
        </label>
        <button className="btn btn--sm" onClick={() => test.mutate()} disabled={test.isPending} aria-label={`Send a test message to ${channel.name}`}>
          {test.isPending ? <Spinner label="Sending" /> : <Send />} Test
        </button>
        <button className="btn btn--sm btn--ghost" onClick={() => setConfirm(true)} aria-label={`Remove ${channel.name}`}>
          <Trash2 />
        </button>
      </div>
      {confirm && (
        <Modal
          title={`Remove “${channel.name}”?`}
          description="Alerts will no longer be sent to it."
          onClose={() => setConfirm(false)}
          footer={
            <>
              <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
              <button className="btn btn--danger" onClick={() => del.mutate()} disabled={del.isPending}>Remove</button>
            </>
          }
        >
          <p className="secondary">Its delivery log is removed with it.</p>
        </Modal>
      )}
    </li>
  );
}

function AddChannel({ projectId, emailAvailable, emailAddress }: { projectId: string; emailAvailable: boolean; emailAddress: string | null }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [kind, setKind] = useState<ChannelKind>("slack");
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [triggers, setTriggers] = useState<ChannelTrigger[]>(["new_findings", "grade_drop", "scan_failed"]);
  const [minSeverity, setMinSeverity] = useState<Severity>("high");
  const [problem, setProblem] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: () => api.createChannel(projectId, { kind, name: name.trim(), target: target.trim(), triggers, min_severity: minSeverity }),
    onSuccess: (c) => {
      setProblem(null);
      setSecret(c.secret);
      setName("");
      setTarget("");
      qc.invalidateQueries({ queryKey: ["channels", projectId] });
      toast.success("Channel added", "Use “Test” to check that messages arrive.");
    },
    onError: (e: ApiError) => setProblem(e.message),
  });
  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => toast.success("Secret copied"),
      () => toast.error("Could not copy", "Select the text and copy it manually."),
    );
  };
  const needsUrl = kind !== "email";
  const canAdd = triggers.length > 0 && (!needsUrl || target.trim().length > 0);

  return (
    <div className="channel-add">
      <h3>Add a channel</h3>
      <div className="settings-row">
        <Field label="Type" htmlFor="ch-kind">
          <select id="ch-kind" className="select" value={kind} onChange={(e) => { setKind(e.target.value as ChannelKind); setProblem(null); }}>
            <option value="slack">Slack (incoming webhook)</option>
            <option value="webhook">Webhook (signed JSON)</option>
            <option value="email" disabled={!emailAvailable}>E-mail{emailAvailable ? "" : " (not configured on this server)"}</option>
          </select>
        </Field>
        <Field label="Name" htmlFor="ch-name" hint="Optional">
          <input id="ch-name" className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder="#security-alerts" />
        </Field>
      </div>
      {needsUrl ? (
        <Field label="URL" htmlFor="ch-url" hint={kind === "slack" ? "The incoming-webhook URL from Slack. It is stored securely and never shown again." : "Receives a JSON POST signed with an HMAC (X-SecureScan-Signature)."}>
          <input id="ch-url" className="input mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://hooks.slack.com/services/…" maxLength={500} autoComplete="off" />
        </Field>
      ) : (
        <p className="secondary">Alerts are sent to the project owner’s address{emailAddress ? <> (<strong>{emailAddress}</strong>)</> : ""}.</p>
      )}
      <fieldset className="trigger-set">
        <legend>Send an alert when</legend>
        {TRIGGERS.map((t) => (
          <label key={t.id} className="switch">
            <input
              type="checkbox"
              checked={triggers.includes(t.id)}
              onChange={(e) => setTriggers(e.target.checked ? [...triggers, t.id] : triggers.filter((x) => x !== t.id))}
            />
            <span>
              {t.label}
              <span className="field-hint" style={{ display: "block" }}>{t.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>
      {triggers.includes("new_findings") && (
        <Field label="Minimum severity of new findings" htmlFor="ch-sev">
          <select id="ch-sev" className="select" value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as Severity)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{SEVERITY_META[s].label} and above</option>
            ))}
          </select>
        </Field>
      )}
      {problem && (
        <div className="alert alert--danger" role="alert">
          <div>{problem}</div>
        </div>
      )}
      {secret && (
        <div className="secret-panel" role="group" aria-label="Signing secret">
          <Field label="Signing secret" htmlFor="ch-secret" hint="Shown only now. Use it to verify the X-SecureScan-Signature header (HMAC-SHA256 of the request body).">
            <div className="input-row">
              <input id="ch-secret" className="input mono" readOnly value={secret} onFocus={(e) => e.currentTarget.select()} />
              <button className="btn btn--sm" onClick={() => copy(secret)} aria-label="Copy the signing secret">
                <Copy /> Copy
              </button>
            </div>
          </Field>
        </div>
      )}
      <div>
        <button className="btn btn--primary" onClick={() => create.mutate()} disabled={create.isPending || !canAdd}>
          {create.isPending && <Spinner label="Adding" />} Add channel
        </button>
      </div>
    </div>
  );
}

export function NotificationsCard({ projectId }: { projectId: string }) {
  const q = useQuery({ queryKey: ["channels", projectId], queryFn: () => api.channels(projectId) });
  if (q.isLoading) return <Skeleton h={140} />;
  const data = q.data;
  return (
    <section className="card card--pad settings-form" aria-labelledby="alerts-title">
      <h2 id="alerts-title">Alerts</h2>
      <p className="secondary">Get told when a scan brings new problems, when the grade drops or when a scan fails — in Slack, by e-mail or at your own endpoint.</p>
      {data?.channels.length ? (
        <ul className="channels" aria-label="Alert channels">
          {data.channels.map((c) => (
            <ChannelRow key={c.id} channel={c} projectId={projectId} />
          ))}
        </ul>
      ) : (
        <p className="muted">No channels yet.</p>
      )}
      <div className="divider" />
      <AddChannel projectId={projectId} emailAvailable={!!data?.email_available} emailAddress={data?.email_address ?? null} />
    </section>
  );
}

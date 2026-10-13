import type {
  Dashboard,
  FileEntry,
  Finding,
  FindingDetail,
  Page,
  PlaygroundResult,
  Project,
  ProjectSettings,
  Repository,
  RepositoryAccess,
  AuthConfig,
  ChannelKind,
  Member,
  MemberList,
  Quota,
  Role,
  ChannelList,
  ChannelTrigger,
  Delivery,
  NotificationChannel,
  Severity,
  Rule,
  ScanDetail,
  ScanSummary,
  SourceFile,
  SurfaceEntry,
  TokenResponse,
  TriageStatus,
  User,
} from "./types";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code = "error",
    public fields: { field: string; message: string }[] = [],
    public retryAfter?: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

let accessToken: string | null = null;
let onSessionExpired: (() => void) | null = null;
let refreshing: Promise<TokenResponse | null> | null = null;

export function setAccessToken(t: string | null) {
  accessToken = t;
}
export function getAccessToken() {
  return accessToken;
}
export function setSessionExpiredHandler(fn: (() => void) | null) {
  onSessionExpired = fn;
}

type Query = Record<string, string | number | boolean | string[] | undefined | null>;

function buildUrl(path: string, params?: Query): string {
  if (!params) return path;
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => qs.append(k, x));
    else qs.set(k, String(v));
  }
  const s = qs.toString();
  return s ? `${path}?${s}` : path;
}

async function parseError(res: Response): Promise<ApiError> {
  let message = res.statusText || "Request failed";
  let code = "error";
  let fields: { field: string; message: string }[] = [];
  try {
    const data = await res.json();
    if (data?.error) {
      message = data.error.message ?? message;
      code = data.error.code ?? code;
      fields = data.error.fields ?? [];
    } else if (typeof data?.detail === "string") {
      message = data.detail;
    }
  } catch {
    /* non-JSON error body */
  }
  const retry = res.headers.get("Retry-After");
  return new ApiError(res.status, message, code, fields, retry ? Number(retry) : undefined);
}

/** Exchange the httpOnly refresh cookie for a new access token. Concurrent callers share one request. */
export function refreshSession(): Promise<TokenResponse | null> {
  if (!refreshing) {
    refreshing = (async () => {
      try {
        const res = await fetch("/api/auth/refresh", {
          method: "POST",
          headers: { "X-Requested-With": "securescan" },
          credentials: "same-origin",
        });
        if (!res.ok) return null;
        const tok = (await res.json()) as TokenResponse;
        accessToken = tok.access_token;
        return tok;
      } catch {
        return null;
      } finally {
        refreshing = null;
      }
    })();
  }
  return refreshing;
}

interface Options {
  params?: Query;
  json?: unknown;
  form?: FormData;
  signal?: AbortSignal;
  auth?: boolean;
}

async function request<T>(method: string, path: string, opts: Options = {}, retried = false): Promise<T> {
  const headers: Record<string, string> = {};
  if (opts.json !== undefined) headers["Content-Type"] = "application/json";
  if (opts.auth !== false && accessToken) headers["Authorization"] = `Bearer ${accessToken}`;
  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.params), {
      method,
      headers,
      body: opts.form ?? (opts.json !== undefined ? JSON.stringify(opts.json) : undefined),
      signal: opts.signal,
      credentials: "same-origin",
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError(0, "Cannot reach the server. Check your connection.", "network");
  }
  if (res.status === 401 && opts.auth !== false && !retried) {
    const tok = await refreshSession();
    if (tok) return request<T>(method, path, opts, true);
    accessToken = null;
    onSessionExpired?.();
  }
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  // auth
  register: (email: string, password: string, display_name: string) =>
    request<TokenResponse>("POST", "/api/auth/register", { json: { email, password, display_name }, auth: false }),
  login: (email: string, password: string) =>
    request<TokenResponse>("POST", "/api/auth/login", { json: { email, password }, auth: false }),
  logout: () =>
    fetch("/api/auth/logout", { method: "POST", headers: { "X-Requested-With": "securescan" } }).then(() => undefined),
  me: () => request<User>("GET", "/api/auth/me"),
  authConfig: () => request<AuthConfig>("GET", "/api/auth/config", { auth: false }),

  // projects
  projects: () => request<Project[]>("GET", "/api/projects"),
  project: (id: string) => request<Project>("GET", `/api/projects/${id}`),
  createProject: (body: { name: string; description?: string; ai_enabled?: boolean; settings?: ProjectSettings }) =>
    request<Project>("POST", "/api/projects", { json: body }),
  updateProject: (
    id: string,
    body: Partial<{ name: string; description: string; ai_enabled: boolean; settings: ProjectSettings }>,
  ) => request<Project>("PATCH", `/api/projects/${id}`, { json: body }),
  deleteProject: (id: string) => request<void>("DELETE", `/api/projects/${id}`),
  projectScans: (id: string, limit = 20, offset = 0) =>
    request<Page<ScanSummary>>("GET", `/api/projects/${id}/scans`, { params: { limit, offset } }),
  uploadScan: (id: string, file: File, label: string, audit: boolean) => {
    const form = new FormData();
    form.set("file", file);
    form.set("label", label);
    form.set("audit", String(audit));
    return request<ScanDetail>("POST", `/api/projects/${id}/scans`, { form });
  },
  repository: (id: string) => request<Repository>("GET", `/api/projects/${id}/repository`),
  connectRepository: (id: string, url: string, branch: string, access?: RepositoryAccess) =>
    request<Repository>("PUT", `/api/projects/${id}/repository`, { json: { url, branch: branch.trim() || null, ...access } }),
  disconnectRepository: (id: string) => request<void>("DELETE", `/api/projects/${id}/repository`),
  rotateWebhookSecret: (id: string) => request<Repository>("POST", `/api/projects/${id}/repository/webhook-secret`),
  scanRepository: (id: string, audit = false) =>
    request<ScanDetail>("POST", `/api/projects/${id}/scans/repository`, { json: { audit } }),
  members: (id: string) => request<MemberList>("GET", `/api/projects/${id}/members`),
  addMember: (id: string, email: string, role: Exclude<Role, "owner">) =>
    request<Member>("POST", `/api/projects/${id}/members`, { json: { email, role } }),
  setMemberRole: (id: string, userId: string, role: Exclude<Role, "owner">) =>
    request<Member>("PATCH", `/api/projects/${id}/members/${userId}`, { json: { role } }),
  removeMember: (id: string, userId: string) => request<void>("DELETE", `/api/projects/${id}/members/${userId}`),
  quota: () => request<Quota>("GET", "/api/quota"),
  channels: (id: string) => request<ChannelList>("GET", `/api/projects/${id}/notifications`),
  createChannel: (
    id: string,
    body: { kind: ChannelKind; name: string; target: string; triggers: ChannelTrigger[]; min_severity: Severity },
  ) => request<NotificationChannel>("POST", `/api/projects/${id}/notifications`, { json: body }),
  updateChannel: (channelId: string, body: Partial<{ name: string; enabled: boolean; triggers: ChannelTrigger[]; min_severity: Severity }>) =>
    request<NotificationChannel>("PATCH", `/api/notifications/${channelId}`, { json: body }),
  deleteChannel: (channelId: string) => request<void>("DELETE", `/api/notifications/${channelId}`),
  rotateChannelSecret: (channelId: string) => request<NotificationChannel>("POST", `/api/notifications/${channelId}/secret`),
  testChannel: (channelId: string) => request<Delivery>("POST", `/api/notifications/${channelId}/test`),
  fixed: (id: string) =>
    request<{ fingerprint: string; rule_id: string; title: string; file: string; severity: number; first_seen_at: string; fixed_at: string }[]>(
      "GET",
      `/api/projects/${id}/fixed`,
    ),

  // scans
  scan: (id: string) => request<ScanDetail>("GET", `/api/scans/${id}`),
  cancelScan: (id: string) => request<{ status: string }>("POST", `/api/scans/${id}/cancel`),
  deleteScan: (id: string) => request<void>("DELETE", `/api/scans/${id}`),
  findings: (scanId: string, params: Query) => request<Page<Finding>>("GET", `/api/scans/${scanId}/findings`, { params }),
  surface: (scanId: string) => request<SurfaceEntry[]>("GET", `/api/scans/${scanId}/surface`),
  files: (scanId: string) => request<FileEntry[]>("GET", `/api/scans/${scanId}/files`),
  source: (scanId: string, path: string) => request<SourceFile>("GET", `/api/scans/${scanId}/source`, { params: { path } }),
  exportUrl: (scanId: string, format: "sarif" | "json" | "csv") => `/api/scans/${scanId}/export?format=${format}`,
  async download(scanId: string, format: "sarif" | "json" | "csv") {
    const res = await fetch(api.exportUrl(scanId, format), {
      headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
    });
    if (!res.ok) throw await parseError(res);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `securescan-${scanId.slice(0, 8)}.${format === "csv" ? "csv" : `${format}.json`}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // findings
  finding: (id: string) => request<FindingDetail>("GET", `/api/findings/${id}`),
  triage: (id: string, status: TriageStatus, note: string) =>
    request<FindingDetail>("POST", `/api/findings/${id}/triage`, { json: { status, note } }),
  explain: (id: string, regenerate = false) =>
    request<FindingDetail>("POST", `/api/findings/${id}/explain`, { json: { regenerate } }),
  verifyFix: (id: string) => request<FindingDetail>("POST", `/api/findings/${id}/verify-fix`),

  // misc
  dashboard: () => request<Dashboard>("GET", "/api/dashboard"),
  rules: () => request<Rule[]>("GET", "/api/rules"),
  playground: (source: string, filename: string, audit: boolean, signal?: AbortSignal) =>
    request<PlaygroundResult>("POST", "/api/playground/scan", { json: { source, filename, audit }, signal }),
};

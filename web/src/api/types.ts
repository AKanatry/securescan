export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type TriageStatus = "open" | "confirmed" | "false_positive" | "accepted_risk" | "fixed";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface User {
  id: string;
  email: string;
  display_name: string;
  role: "user" | "admin";
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  expires_in: number;
  user: User;
}

export type Counts = Record<Severity, number>;

export interface ScanSummary {
  id: string;
  status: ScanStatus;
  label: string;
  source_type: string;
  branch?: string | null;
  commit_sha?: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  counts: Counts;
  total_findings: number;
  new_count: number;
  fixed_count: number;
  risk_score: number;
  error: string | null;
}

export interface ScanDetail extends ScanSummary {
  project_id: string;
  stats: {
    files_scanned?: number;
    files_skipped?: number;
    lines_of_code?: number;
    functions_analyzed?: number;
    duration_ms?: number;
    phase_ms?: Record<string, number>;
  };
  diagnostics: { file: string; level: string; message: string }[];
  suppressed: number;
  config: Record<string, unknown>;
  active_counts: Counts;
  grade: string | null;
  incomplete?: boolean;
}

export interface Repository {
  configured: boolean;
  url: string | null;
  branch: string | null;
  webhook_path: string | null;
  webhook_url: string | null;
  /** present only in the response that creates or rotates it */
  webhook_secret: string | null;
  /** an access token is stored (it is never returned) */
  has_token?: boolean;
  report_status?: boolean;
  status_fail_on?: "low" | "medium" | "high" | "critical";
}

/** What can be changed about how SecureScan talks to the Git host. `token`: undefined keeps it, "" removes it. */
export interface RepositoryAccess {
  token?: string;
  report_status?: boolean;
  status_fail_on?: "low" | "medium" | "high" | "critical";
}

export interface AuthConfig {
  /** false when only single sign-on is accepted */
  password_login: boolean;
  registration_open: boolean;
  sso: { enabled: boolean; label: string; login_url: string };
}

export type Role = "viewer" | "developer" | "maintainer" | "owner";

export interface Member {
  user_id: string;
  email: string;
  display_name: string;
  role: Role;
  added_at: string | null;
}

export interface MemberList {
  your_role: Role;
  members: Member[];
  /** role -> what it allows, lowest first */
  roles: Record<Role, string>;
}

export interface Quota {
  projects: { used: number; limit: number };
  scans_24h: { used: number; limit: number };
}

export type ChannelKind = "slack" | "webhook" | "email";
export type ChannelTrigger = "new_findings" | "grade_drop" | "scan_failed";

export interface NotificationChannel {
  id: string;
  kind: ChannelKind;
  name: string;
  /** only the host: the full URL is a secret and is never returned */
  target_host: string | null;
  triggers: ChannelTrigger[];
  min_severity: Severity;
  enabled: boolean;
  last_status: "ok" | "failed" | "skipped" | null;
  last_error: string;
  last_sent_at: string | null;
  created_at: string;
  /** signing key of a generic webhook, present only in the response that creates or rotates it */
  secret: string | null;
}

export interface ChannelList {
  email_available: boolean;
  email_address: string | null;
  channels: NotificationChannel[];
}

export interface Delivery {
  id: string;
  scan_id: string | null;
  event: string;
  reasons: string[];
  status: "ok" | "failed" | "skipped";
  http_status: number | null;
  error: string;
  created_at: string;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  ai_enabled: boolean;
  settings: ProjectSettings;
  repo_url?: string | null;
  repo_branch?: string | null;
  /** the caller's role on this project */
  role?: Role;
  owner_email?: string | null;
  created_at: string;
  latest_scan: ScanSummary | null;
  grade: string | null;
  active_counts: Counts;
  scan_count: number;
}

export interface ProjectSettings {
  exclude?: string[];
  exclude_tests?: boolean;
  disable_rules?: string[];
  min_severity?: Severity;
  min_confidence?: Confidence;
  audit?: boolean;
}

export interface Finding {
  id: string;
  scan_id: string;
  fingerprint: string;
  rule_id: string;
  rule_name: string;
  title: string;
  category: "taint" | "pattern" | "secret";
  cwe: number | null;
  severity: Severity;
  confidence: Confidence;
  priority: number;
  message: string;
  file: string;
  line: number;
  snippet: string;
  status: TriageStatus;
  is_new: boolean;
  tags: string[];
  has_ai: boolean;
}

export interface TraceStep {
  kind: "source" | "assign" | "call" | "return" | "sanitizer" | "sink";
  location: { file: string; line: number; col: number; end_line: number; end_col: number };
  message: string;
  code: string;
}

export interface Trace {
  source_kind: string;
  steps: TraceStep[];
}

export interface FixedCode {
  start_line: number;
  end_line: number;
  replacement: string;
  explanation: string;
  origin?: "model" | "mechanical";
}

export interface AIExplanation {
  summary: string;
  why_it_matters: string;
  attack_scenario: string;
  fix_steps: string[];
  false_positive_likelihood: "low" | "medium" | "high";
  triage_reasoning: string;
  references: string[];
  fixed_code: FixedCode | null;
  provider: string;
  model: string | null;
  generated_at: string;
  verification?: { verified: boolean; finding_resolved: boolean; new_findings: number; detail: string };
}

export interface TriageEvent {
  id: string;
  from_status: string;
  to_status: string;
  note: string;
  user_id: string | null;
  created_at: string;
}

export interface FindingDetail extends Finding {
  owasp: string;
  remediation: string;
  end_line: number;
  col: number;
  traces: Trace[];
  priority_factors: string[];
  note: string;
  first_seen_at: string | null;
  history: TriageEvent[];
  ai: AIExplanation | null;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface FileEntry {
  file: string;
  count: number;
  max_severity: Severity;
}

export interface SourceFile {
  path: string;
  content: string;
  annotations: { line: number; end_line: number; severity: Severity; finding_id: string; title: string }[];
}

export interface Rule {
  id: string;
  name: string;
  title: string;
  category: string;
  cwe: number | null;
  owasp: string;
  severity: Severity;
  description: string;
  remediation: string;
}

export interface Dashboard {
  projects: number;
  scans: number;
  active_counts: Counts;
  total_active: number;
  risk_score: number;
  grade: string;
  trend: {
    scan_id: string;
    project_id: string;
    project: string;
    created_at: string;
    counts: Counts;
    total: number;
    risk_score: number;
  }[];
  top_rules: { rule_id: string; title: string; count: number }[];
  top_files: { file: string; count: number; max_severity: Severity; scan_id: string; project: string }[];
  recent_scans: {
    id: string;
    project_id: string;
    project: string;
    label: string;
    status: string;
    created_at: string;
    total: number;
    new: number;
    fixed: number;
  }[];
  mean_days_to_fix: number | null;
  priority_queue: QueueItem[];
  owasp: { category: string; count: number; max_severity: Severity }[];
  projects_health: ProjectHealth[];
  new_since_last: number;
  fixed_since_last: number;
}

export interface QueueItem {
  id: string;
  scan_id: string;
  project_id: string;
  project: string;
  rule_id: string;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  priority: number;
  is_new: boolean;
}

export interface ProjectHealth {
  id: string;
  name: string;
  grade: string | null;
  risk_score: number;
  counts: Counts;
  total: number;
  last_scan_id: string | null;
  last_scan_at: string | null;
  scanning: boolean;
  trend: number[];
  delta: number | null;
  new: number;
  fixed: number;
}

export interface SurfaceEntry {
  id: string;
  kind: string;
  name: string;
  file: string;
  line: number;
  end_line: number;
  route: string | null;
  methods: string[];
  /** "required" only with evidence (see auth_via); "unknown" otherwise - never "public", middleware is not modelled. */
  auth: "required" | "unknown";
  auth_via: string | null;
  params: { name: string; validated: boolean }[];
  counts: Counts;
  severity: Severity | null;
  findings: { id: string; title: string; severity: Severity; line: number; file: string }[];
}

export interface PlaygroundResult {
  findings: (Omit<Finding, "id" | "scan_id" | "fingerprint" | "priority" | "status" | "is_new" | "has_ai"> & {
    location: { file: string; line: number; col: number; end_line: number };
    remediation: string;
    owasp: string;
    traces: Trace[];
    fingerprint: string;
  })[];
  diagnostics: { file: string; level: string; message: string }[];
  stats: { lines_of_code: number; functions_analyzed: number; duration_ms: number };
  counts: Counts;
}

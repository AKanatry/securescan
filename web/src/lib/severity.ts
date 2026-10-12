import { AlertCircle, AlertTriangle, CircleDot, Info, ShieldAlert, type LucideIcon } from "lucide-react";
import type { Counts, Severity, TriageStatus } from "@/api/types";

export const SEVERITY_META: Record<Severity, { label: string; icon: LucideIcon; rank: number; color: string }> = {
  critical: { label: "Critical", icon: ShieldAlert, rank: 4, color: "var(--sev-critical)" },
  high: { label: "High", icon: AlertTriangle, rank: 3, color: "var(--sev-high)" },
  medium: { label: "Medium", icon: AlertCircle, rank: 2, color: "var(--sev-medium)" },
  low: { label: "Low", icon: Info, rank: 1, color: "var(--sev-low)" },
  info: { label: "Info", icon: CircleDot, rank: 0, color: "var(--sev-info)" },
};

export const STATUS_LABEL: Record<TriageStatus, string> = {
  open: "Open",
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  fixed: "Fixed",
};

export const emptyCounts = (): Counts => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

export function totalOf(c: Partial<Counts> | undefined): number {
  return c ? Object.values(c).reduce((a, b) => a + (b ?? 0), 0) : 0;
}

export function gradeClass(g: string | null | undefined): string {
  return g && "ABCDF".includes(g) ? `grade--${g}` : "grade--none";
}

export function worstSeverity(c: Partial<Counts> | undefined): Severity | null {
  if (!c) return null;
  for (const s of ["critical", "high", "medium", "low", "info"] as Severity[]) if ((c[s] ?? 0) > 0) return s;
  return null;
}

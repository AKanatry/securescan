import type { Dashboard } from "@/api/types";
import type { TrendPoint } from "@/components/charts/TrendChart";

type Raw = Dashboard["trend"][number];

/**
 * Combine per-scan counts into one organisation-wide series.
 * Each project's latest known state is carried forward (step function), so a point's total is the sum of the
 * most recent scan of every project at that moment.
 */
export function aggregateTrend(trend: Raw[]): TrendPoint[] {
  const sorted = [...trend].sort((a, b) => a.created_at.localeCompare(b.created_at));
  const latest = new Map<string, { total: number; urgent: number }>();
  const out: TrendPoint[] = [];
  for (const s of sorted) {
    latest.set(s.project_id, { total: s.total, urgent: (s.counts.critical ?? 0) + (s.counts.high ?? 0) });
    let total = 0;
    let urgent = 0;
    for (const v of latest.values()) {
      total += v.total;
      urgent += v.urgent;
    }
    out.push({ t: new Date(s.created_at).getTime(), total, urgent });
  }
  return out;
}

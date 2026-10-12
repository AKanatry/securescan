/** Small figures: grade ring (hero) and sparkline. */

export function GradeRing({ score, grade, size = 148 }: { score: number; grade: string; size?: number }) {
  const r = (size - 16) / 2;
  const c = 2 * Math.PI * r;
  const risk = Math.max(2, Math.min(100, score)); // the ring fills with risk: a full red ring is the worst case
  const color =
    grade === "A" ? "var(--good)" : grade === "B" ? "#8bc34a" : grade === "C" ? "var(--sev-medium)" : grade === "D" ? "var(--sev-high)" : grade === "F" ? "var(--sev-critical)" : "var(--text-3)";
  return (
    <div className="gradering" style={{ width: size, height: size }} role="img" aria-label={`Security grade ${grade}, risk score ${score} out of 100`}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--surface-3)" strokeWidth={8} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={8}
          strokeLinecap="round"
          strokeDasharray={`${(risk / 100) * c} ${c}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          style={{ transition: "stroke-dasharray 800ms var(--ease)" }}
        />
      </svg>
      <div className="gradering-center">
        <span className="gradering-grade" style={{ color }}>
          {grade === "-" ? "–" : grade}
        </span>
        <span className="gradering-label">risk {score.toFixed(0)}</span>
      </div>
    </div>
  );
}

export function Sparkline({ values, width = 96, height = 28, label }: { values: number[]; width?: number; height?: number; label: string }) {
  if (values.length < 2) return <span className="muted">–</span>;
  const max = Math.max(...values, 1);
  const x = (i: number) => 3 + (i / (values.length - 1)) * (width - 6);
  const y = (v: number) => height - 4 - (v / max) * (height - 8);
  const d = values.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const lastV = values[values.length - 1]!;
  const prev = values[values.length - 2]!;
  return (
    <svg width={width} height={height} role="img" aria-label={`${label}: latest ${lastV}, previously ${prev}`}>
      <path d={d} fill="none" stroke="var(--text-3)" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" />
      <circle cx={x(values.length - 1)} cy={y(lastV)} r={3.5} fill="var(--series-1)" stroke="var(--surface-1)" strokeWidth={2} />
    </svg>
  );
}

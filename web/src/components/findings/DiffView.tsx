/** Minimal side-effect-free diff for a contiguous line-range replacement. */
export function DiffView({
  before,
  after,
  startLine,
}: {
  before: string[];
  after: string[];
  startLine: number;
}) {
  // trim shared prefix/suffix so only the real change is highlighted
  let p = 0;
  while (p < before.length && p < after.length && before[p] === after[p]) p++;
  let s = 0;
  while (s < before.length - p && s < after.length - p && before[before.length - 1 - s] === after[after.length - 1 - s]) s++;
  const removed = before.slice(p, before.length - s);
  const added = after.slice(p, after.length - s);
  const ctxBefore = before.slice(Math.max(0, p - 2), p);
  const ctxAfter = before.slice(before.length - s, before.length - s + 2);

  return (
    <div className="diff" role="group" aria-label="Proposed change" tabIndex={0}>
      {ctxBefore.map((l, i) => (
        <div key={`c${i}`} className="diff-line">
          <span className="diff-gutter">{startLine + p - ctxBefore.length + i}</span>
          <span className="diff-sign"> </span>
          <code>{l || "​"}</code>
        </div>
      ))}
      {removed.map((l, i) => (
        <div key={`r${i}`} className="diff-line diff-line--del">
          <span className="diff-gutter">{startLine + p + i}</span>
          <span className="diff-sign" aria-label="removed">−</span>
          <code>{l || "​"}</code>
        </div>
      ))}
      {added.map((l, i) => (
        <div key={`a${i}`} className="diff-line diff-line--add">
          <span className="diff-gutter" />
          <span className="diff-sign" aria-label="added">+</span>
          <code>{l || "​"}</code>
        </div>
      ))}
      {ctxAfter.map((l, i) => (
        <div key={`t${i}`} className="diff-line">
          <span className="diff-gutter">{startLine + before.length - s + i}</span>
          <span className="diff-sign"> </span>
          <code>{l || "​"}</code>
        </div>
      ))}
    </div>
  );
}

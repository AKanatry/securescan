import { useQuery } from "@tanstack/react-query";
import { Beaker, CheckCircle2, ChevronDown, Wand2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError } from "@/api/client";
import type { Severity } from "@/api/types";
import { SeverityBar } from "@/components/charts/SeverityBar";
import { CodeEditor } from "@/components/code/CodeEditor";
import { TraceView } from "@/components/findings/TraceView";
import { PageHeader, SeverityBadge, Spinner } from "@/components/ui/primitives";
import { SEVERITY_META } from "@/lib/severity";

const SAMPLES: Record<string, { label: string; code: string }> = {
  sqli: {
    label: "SQL injection (Flask)",
    code: `from flask import Flask, request
import sqlite3

app = Flask(__name__)


def build_query(name):
    return "SELECT * FROM users WHERE name = '%s'" % name


@app.route("/user")
def user():
    name = request.args.get("name")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(build_query(name))   # tainted, crosses a function boundary
    return "ok"
`,
  },
  cmdi: {
    label: "Command injection",
    code: `import os
import subprocess
import sys


def ping(host):
    # shlex.quote would neutralise this; the f-string does not
    os.system(f"ping -c 1 {host}")


if __name__ == "__main__":
    ping(sys.argv[1])
    subprocess.run(["echo", "done"])   # list form: safe
`,
  },
  guarded: {
    label: "Guarded & sanitised (no findings)",
    code: `from flask import Flask, request
import os, re

app = Flask(__name__)
ALLOWED = {"start", "stop"}


@app.route("/a")
def a():
    action = request.args["action"]
    if action not in ALLOWED:          # allow-list guard
        return "no", 400
    os.system("service app " + action)
    return "ok"


@app.route("/b")
def b():
    name = request.args["name"]
    if not re.fullmatch(r"[A-Za-z0-9_]+", name):   # safe-charset regex guard
        return "bad", 400
    os.system("useradd " + name)
    return "ok"
`,
  },
  deser: {
    label: "Unsafe deserialization & secrets",
    code: `import pickle
import hashlib
import yaml

DB_PASSWORD = "Pr0d-Db-P@ssw0rd!2024"


def load(blob: bytes):
    return pickle.loads(blob)


def fingerprint(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def config(path):
    with open(path) as fh:
        return yaml.load(fh)
`,
  },
};

export function PlaygroundPage() {
  const [key, setKey] = useState("sqli");
  const [code, setCode] = useState(SAMPLES.sqli!.code);
  const [audit, setAudit] = useState(false);
  const [pick, setPick] = useState<{ of: unknown; index: number | null } | null>(null);
  const [debounced, setDebounced] = useState(code);
  const first = useRef(true);

  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    const t = setTimeout(() => setDebounced(code), 650);
    return () => clearTimeout(t);
  }, [code]);

  const q = useQuery({
    queryKey: ["playground", debounced, audit],
    queryFn: ({ signal }) => api.playground(debounced, "snippet.py", audit, signal),
    placeholderData: (p) => p,
    retry: false,
    enabled: debounced.trim().length > 0,
  });
  const data = q.data;
  const findings = useMemo(() => data?.findings ?? [], [data]);

  const flagged = useMemo(() => {
    const m: Record<number, Severity> = {};
    for (const f of findings) {
      const ln = f.location.line;
      if (!m[ln] || SEVERITY_META[f.severity].rank > SEVERITY_META[m[ln]!].rank) m[ln] = f.severity;
    }
    return m;
  }, [findings]);

  // a new result set opens its first finding; a choice made on the current set is kept until the next one arrives
  const selected = pick && pick.of === findings ? pick.index : findings.length ? 0 : null;
  const setSelected = (index: number | null) => setPick({ of: findings, index });
  const err = q.error as ApiError | null;

  return (
    <>
      <PageHeader title="Playground" subtitle="Paste Python and watch SecureScan trace untrusted data in real time. Nothing is stored." />
      <div className="play">
        <section className="card play-editor">
          <div className="play-toolbar">
            <div className="select-wrap">
              <Beaker aria-hidden />
              <select
                className="select select--sm"
                aria-label="Load an example"
                value={key}
                onChange={(e) => {
                  setKey(e.target.value);
                  setCode(SAMPLES[e.target.value]!.code);
                  setDebounced(SAMPLES[e.target.value]!.code);
                }}
              >
                {Object.entries(SAMPLES).map(([k, s]) => (
                  <option key={k} value={k}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>
            <label className="switch switch--sm" title="Also report speculative findings such as unvalidated parameters">
              <input type="checkbox" checked={audit} onChange={(e) => setAudit(e.target.checked)} />
              Audit mode
            </label>
            <span className="play-status muted" aria-live="polite">
              {q.isFetching ? (
                <>
                  <Spinner label="Scanning" /> scanning…
                </>
              ) : data ? (
                `${data.stats.lines_of_code} lines · ${data.stats.duration_ms.toFixed(0)} ms`
              ) : null}
            </span>
          </div>
          <CodeEditor value={code} onChange={setCode} flagged={flagged} height={520} label="Python source to analyse" />
        </section>

        <section className="play-results">
          <div className="card card--pad">
            {data && <SeverityBar counts={data.counts} height={10} />}
          </div>
          {err && (
            <div className="alert alert--danger" role="alert">
              <div>{err.message}</div>
            </div>
          )}
          {data?.diagnostics.some((d) => d.message.includes("syntax")) && (
            <div className="alert alert--warn">
              <Wand2 aria-hidden />
              <div>The snippet has a syntax error, so it cannot be analysed yet.</div>
            </div>
          )}
          {data && findings.length === 0 && !q.isFetching && (
            <div className="card card--pad play-clean">
              <CheckCircle2 aria-hidden />
              <div>
                <strong>No findings</strong>
                <p className="muted">Nothing exploitable was found in this snippet.</p>
              </div>
            </div>
          )}
          <ul className="play-list">
            {findings.map((f, i) => (
              <li key={`${f.rule_id}-${f.location.line}-${i}`}>
                <button className="play-item" aria-expanded={selected === i} onClick={() => setSelected(selected === i ? null : i)}>
                  <SeverityBadge severity={f.severity} />
                  <span className="play-item-title">
                    <strong>{f.title}</strong>
                    <span className="muted"> · line {f.location.line}</span>
                  </span>
                  <ChevronDown aria-hidden className="chev" />
                </button>
                {selected === i && (
                  <div className="play-item-body">
                    <p>{f.message}</p>
                    <code className="block-code">{f.snippet}</code>
                    {f.traces[0] && <TraceView trace={f.traces[0]} onSelect={() => {}} />}
                    <p className="muted">
                      <strong>Fix:</strong> {f.remediation}
                    </p>
                  </div>
                )}
              </li>
            ))}
          </ul>
        </section>
      </div>
    </>
  );
}

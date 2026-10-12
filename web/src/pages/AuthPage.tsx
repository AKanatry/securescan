import { useMutation } from "@tanstack/react-query";
import { ArrowRight, Eye, EyeOff, GitBranch, Lock, ScanSearch, Sparkles } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { ApiError } from "@/api/client";
import { Logo } from "@/components/layout/Shell";
import { Field, Spinner } from "@/components/ui/primitives";
import { useAuth } from "@/context/auth";

function FlowIllustration() {
  return (
    <svg className="flow-art" viewBox="0 0 480 210" role="img" aria-label="A tainted value flowing from a request into a SQL query">
      <defs>
        <linearGradient id="fa" x1="0" x2="1">
          <stop offset="0" stopColor="#7c8cff" />
          <stop offset="1" stopColor="#ef5a5f" />
        </linearGradient>
      </defs>
      <path d="M110 52 C 190 52, 190 105, 250 105 S 330 158, 400 158" fill="none" stroke="url(#fa)" strokeWidth="2.5" strokeLinecap="round" strokeDasharray="6 8" className="flow-dash" />
      {[
        { x: 110, y: 52, t: "request.args['id']", k: "source", c: "#7c8cff" },
        { x: 250, y: 105, t: "q = f\"… {uid}\"", k: "flows into", c: "#a8b0d0" },
        { x: 400, y: 158, t: "cursor.execute(q)", k: "sink", c: "#ef5a5f" },
      ].map((n) => (
        <g key={n.t}>
          <circle cx={n.x} cy={n.y} r="9" fill="#0e1117" stroke={n.c} strokeWidth="2.5" />
          <circle cx={n.x} cy={n.y} r="3.5" fill={n.c} />
          <text x={n.x} y={n.y - 20} textAnchor="middle" className="flow-art-kind">{n.k}</text>
          <text x={n.x} y={n.y + 30} textAnchor="middle" className="flow-art-code">{n.t}</text>
        </g>
      ))}
    </svg>
  );
}

export function AuthPage({ initialMode = "login" }: { initialMode?: "login" | "register" }) {
  const { user, loading, login, register } = useAuth();
  const loc = useLocation() as { state?: { from?: string } };
  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [show, setShow] = useState(false);

  const m = useMutation({
    mutationFn: () => (mode === "login" ? login(email, password) : register(email, password, name)),
  });

  if (!loading && user) return <Navigate to={loc.state?.from ?? "/"} replace />;

  const err = m.error as ApiError | null;
  const fieldErr = (f: string) => err?.fields.find((x) => x.field === f)?.message;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    m.mutate();
  };

  return (
    <div className="auth">
      <section className="auth-hero" aria-hidden={false}>
        <div className="auth-brand">
          <Logo size={34} />
          <span>SecureScan</span>
        </div>
        <div className="auth-pitch">
          <h1>
            Find the vulnerability.
            <br />
            <span className="grad">See exactly how it happens.</span>
          </h1>
          <p>
            Deterministic taint analysis across files and functions. Every finding comes with the full path from the
            untrusted source to the dangerous call, so you can trust it or dismiss it in seconds.
          </p>
          <FlowIllustration />
          <ul className="auth-points">
            <li><ScanSearch aria-hidden /> Inter-procedural data-flow with guards &amp; sanitizers</li>
            <li><Sparkles aria-hidden /> AI explanations with fixes that are re-verified by the engine</li>
            <li><GitBranch aria-hidden /> SARIF export, baselines and per-finding triage history</li>
          </ul>
        </div>
      </section>

      <section className="auth-panel">
        <form className="auth-card" onSubmit={submit} noValidate>
          <h2>{mode === "login" ? "Welcome back" : "Create your account"}</h2>
          <p className="secondary">
            {mode === "login" ? "Sign in to review your latest scans." : "The first account becomes the administrator."}
          </p>

          {err && (
            <div className="alert alert--danger" role="alert">
              <Lock aria-hidden />
              <div>{err.message}</div>
            </div>
          )}

          {mode === "register" && (
            <Field label="Name" htmlFor="name" error={fieldErr("display_name")}>
              <input id="name" className="input" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" maxLength={120} />
            </Field>
          )}
          <Field label="Email" htmlFor="email" error={fieldErr("email")}>
            <input
              id="email"
              className="input"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              required
              autoFocus
              placeholder="you@company.com"
            />
          </Field>
          <Field label="Password" htmlFor="password" error={fieldErr("password")} hint={mode === "register" ? "At least 10 characters." : undefined}>
            <div className="input-affix">
              <input
                id="password"
                className="input"
                type={show ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                required
                maxLength={256}
              />
              <button type="button" className="affix-btn" onClick={() => setShow((s) => !s)} aria-label={show ? "Hide password" : "Show password"}>
                {show ? <EyeOff /> : <Eye />}
              </button>
            </div>
          </Field>

          <button className="btn btn--primary btn--block" type="submit" disabled={m.isPending || !email || !password}>
            {m.isPending ? <Spinner label="Signing in" /> : null}
            {mode === "login" ? "Sign in" : "Create account"}
            {!m.isPending && <ArrowRight />}
          </button>

          <p className="auth-switch">
            {mode === "login" ? "New to SecureScan?" : "Already have an account?"}{" "}
            <button
              type="button"
              className="link-btn"
              onClick={() => {
                m.reset();
                setMode(mode === "login" ? "register" : "login");
              }}
            >
              {mode === "login" ? "Create an account" : "Sign in"}
            </button>
          </p>
        </form>
      </section>
    </div>
  );
}

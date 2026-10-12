import { useQuery } from "@tanstack/react-query";
import {
  BookOpenCheck,
  FlaskConical,
  FolderGit2,
  LayoutDashboard,
  LogOut,
  Menu,
  Monitor,
  Moon,
  Search,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { api } from "@/api/client";
import { useAuth } from "@/context/auth";
import { useTheme } from "@/context/theme";
import { CommandPalette } from "./CommandPalette";

const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/projects", label: "Projects", icon: FolderGit2 },
  { to: "/playground", label: "Playground", icon: FlaskConical },
  { to: "/rules", label: "Rules", icon: BookOpenCheck },
];

export function Logo({ size = 30 }: { size?: number }) {
  return (
    <span className="logo-mark" style={{ width: size, height: size }} aria-hidden>
      <ShieldCheck />
    </span>
  );
}

export function Shell() {
  const { user, logout } = useAuth();
  const { choice, cycle } = useTheme();
  const [open, setOpen] = useState(false);
  const [palette, setPalette] = useState(false);
  const loc = useLocation();
  const projects = useQuery({ queryKey: ["projects"], queryFn: api.projects, staleTime: 30_000 });

  useEffect(() => setOpen(false), [loc.pathname]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const ThemeIcon = choice === "system" ? Monitor : choice === "light" ? Sun : Moon;

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className="sidebar" data-open={open || undefined} aria-label="Primary">
        <div className="sidebar-brand">
          <Logo />
          <span>SecureScan</span>
        </div>
        <button className="sidebar-search" onClick={() => setPalette(true)} aria-label="Open command palette">
          <Search aria-hidden />
          <span>Search…</span>
          <kbd>Ctrl K</kbd>
        </button>
        <nav className="sidebar-nav">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end} className="nav-link">
              <n.icon aria-hidden />
              {n.label}
            </NavLink>
          ))}
        </nav>
        {projects.data && projects.data.length > 0 && (
          <div className="sidebar-section">
            <div className="sidebar-section-title">Projects</div>
            <nav className="sidebar-nav">
              {projects.data.slice(0, 6).map((p) => (
                <NavLink key={p.id} to={`/projects/${p.id}`} className="nav-link nav-link--sub">
                  <span className={`dot-grade grade--${p.grade && "ABCDF".includes(p.grade) ? p.grade : "none"}`} aria-hidden />
                  <span className="truncate">{p.name}</span>
                </NavLink>
              ))}
            </nav>
          </div>
        )}
        <div className="sidebar-foot">
          <div className="user-card">
            <span className="avatar" aria-hidden>
              {(user?.display_name || user?.email || "?").slice(0, 1).toUpperCase()}
            </span>
            <div className="user-meta">
              <strong className="truncate">{user?.display_name}</strong>
              <span className="muted truncate">{user?.email}</span>
            </div>
          </div>
          <div className="sidebar-actions">
            <button className="btn btn--ghost btn--sm" onClick={cycle} aria-label={`Theme: ${choice}. Click to change.`} title={`Theme: ${choice}`}>
              <ThemeIcon /> <span className="capitalize">{choice}</span>
            </button>
            <button className="btn btn--ghost btn--sm" onClick={() => logout()} aria-label="Sign out">
              <LogOut /> Sign out
            </button>
          </div>
        </div>
      </aside>
      {open && <div className="scrim" onClick={() => setOpen(false)} aria-hidden />}

      <div className="main-col">
        <header className="topbar">
          <button className="btn btn--ghost btn--icon" onClick={() => setOpen(true)} aria-label="Open navigation">
            <Menu />
          </button>
          <div className="topbar-brand">
            <Logo size={26} />
            <span>SecureScan</span>
          </div>
          <button className="btn btn--ghost btn--icon" onClick={() => setPalette(true)} aria-label="Search">
            <Search />
          </button>
        </header>
        <main id="main" className="main" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
      {palette && <CommandPalette onClose={() => setPalette(false)} />}
    </div>
  );
}

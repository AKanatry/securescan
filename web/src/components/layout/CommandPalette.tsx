import { useQuery } from "@tanstack/react-query";
import { BookOpenCheck, CornerDownLeft, FlaskConical, FolderGit2, LayoutDashboard, LogOut, Moon, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "@/api/client";
import { useAuth } from "@/context/auth";
import { useTheme } from "@/context/theme";

interface Cmd {
  id: string;
  label: string;
  hint?: string;
  icon: React.ReactNode;
  run: () => void;
}

export function CommandPalette({ onClose }: { onClose: () => void }) {
  const nav = useNavigate();
  const { logout } = useAuth();
  const { cycle } = useTheme();
  const [q, setQ] = useState("");
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const projects = useQuery({ queryKey: ["projects"], queryFn: api.projects, staleTime: 30_000 });

  const all: Cmd[] = useMemo(() => {
    const go = (to: string) => () => {
      nav(to);
      onClose();
    };
    const base: Cmd[] = [
      { id: "dash", label: "Go to Dashboard", icon: <LayoutDashboard />, run: go("/") },
      { id: "projects", label: "Go to Projects", icon: <FolderGit2 />, run: go("/projects") },
      { id: "play", label: "Open the Playground", hint: "Scan a snippet", icon: <FlaskConical />, run: go("/playground") },
      { id: "rules", label: "Browse rules", icon: <BookOpenCheck />, run: go("/rules") },
      { id: "theme", label: "Change theme", hint: "System / light / dark", icon: <Moon />, run: () => { cycle(); onClose(); } },
      { id: "out", label: "Sign out", icon: <LogOut />, run: () => { void logout(); onClose(); } },
    ];
    const ps: Cmd[] = (projects.data ?? []).map((p) => ({
      id: `p-${p.id}`,
      label: p.name,
      hint: "Project",
      icon: <FolderGit2 />,
      run: go(`/projects/${p.id}`),
    }));
    return [...ps, ...base];
  }, [projects.data, nav, onClose, cycle, logout]);

  const results = useMemo(() => {
    const t = q.trim().toLowerCase();
    return t ? all.filter((c) => c.label.toLowerCase().includes(t) || c.hint?.toLowerCase().includes(t)) : all;
  }, [all, q]);

  useEffect(() => inputRef.current?.focus(), []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop palette-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <div className="palette-input">
          <Search aria-hidden />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setIdx(0); // a new query starts at its first result
            }}
            placeholder="Jump to a project or run a command…"
            aria-label="Search commands"
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setIdx((i) => Math.min(i + 1, results.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIdx((i) => Math.max(i - 1, 0));
              } else if (e.key === "Enter") {
                results[idx]?.run();
              }
            }}
          />
          <kbd>Esc</kbd>
        </div>
        <ul id="palette-list" className="palette-list" role="listbox">
          {results.length === 0 && <li className="palette-empty">No matches for “{q}”</li>}
          {results.map((c, i) => (
            <li key={c.id} role="option" aria-selected={i === idx}>
              <button className="palette-item" data-active={i === idx || undefined} onMouseEnter={() => setIdx(i)} onClick={c.run}>
                {c.icon}
                <span className="truncate">{c.label}</span>
                {c.hint && <span className="muted">{c.hint}</span>}
                {i === idx && <CornerDownLeft className="palette-enter" aria-hidden />}
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

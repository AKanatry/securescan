import { useQuery } from "@tanstack/react-query";
import { FolderPlus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { UploadCard } from "@/components/project/UploadCard";
import { Field, Modal, Skeleton } from "@/components/ui/primitives";

/** Start a scan from anywhere: pick a project, drop a ZIP. */
export function NewScanModal({ onClose }: { onClose: () => void }) {
  const projects = useQuery({ queryKey: ["projects"], queryFn: api.projects, staleTime: 30_000 });
  const [pid, setPid] = useState<string>("");
  const list = projects.data ?? [];
  const selected = pid || list[0]?.id || "";

  return (
    <Modal title="Start a new scan" description="Upload a ZIP of your Python project. Findings appear as soon as the analysis finishes." onClose={onClose} width={640}>
      {projects.isLoading ? (
        <Skeleton h={120} />
      ) : list.length === 0 ? (
        <div className="empty" style={{ padding: "20px 0" }}>
          <div className="empty-icon" aria-hidden>
            <FolderPlus />
          </div>
          <h3>Create a project first</h3>
          <p>A project keeps the history of one code base so SecureScan can show what is new and what you fixed.</p>
          <Link className="btn btn--primary" to="/projects?new=1" onClick={onClose}>
            Create a project
          </Link>
        </div>
      ) : (
        <>
          <Field label="Project" htmlFor="ns-project">
            <select id="ns-project" data-autofocus className="select" value={selected} onChange={(e) => setPid(e.target.value)}>
              {list.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </Field>
          <UploadCard key={selected} project={{ id: selected }} />
        </>
      )}
    </Modal>
  );
}

const SHORTCUTS: { keys: string[]; label: string }[] = [
  { keys: ["Ctrl", "K"], label: "Open the command palette" },
  { keys: ["g", "d"], label: "Go to the dashboard" },
  { keys: ["g", "p"], label: "Go to projects" },
  { keys: ["g", "y"], label: "Go to the playground" },
  { keys: ["g", "r"], label: "Go to rules" },
  { keys: ["n"], label: "Start a new scan" },
  { keys: ["j"], label: "Next finding (findings list)" },
  { keys: ["k"], label: "Previous finding" },
  { keys: ["Esc"], label: "Close the open panel or dialog" },
  { keys: ["?"], label: "Show this help" },
];

export function ShortcutsModal({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="Keyboard shortcuts" onClose={onClose} width={440}>
      <ul className="shortcuts">
        {SHORTCUTS.map((s) => (
          <li key={s.label}>
            <span>{s.label}</span>
            <span className="shortcuts-keys">
              {s.keys.map((k, i) => (
                <kbd key={i}>{k}</kbd>
              ))}
            </span>
          </li>
        ))}
      </ul>
    </Modal>
  );
}

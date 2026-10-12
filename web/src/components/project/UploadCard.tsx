import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FileArchive, UploadCloud } from "lucide-react";
import { useCallback, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import { Field, Spinner } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";

const MAX_MB = 25;

export function UploadCard({ project }: { project: { id: string } }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [over, setOver] = useState(false);
  const [label, setLabel] = useState("");
  const [audit, setAudit] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const choose = useCallback((f: File | undefined) => {
    setProblem(null);
    if (!f) return;
    if (!f.name.toLowerCase().endsWith(".zip")) return setProblem("Please choose a .zip archive of your project.");
    if (f.size > MAX_MB * 1024 * 1024) return setProblem(`That archive is larger than ${MAX_MB} MB.`);
    setFile(f);
    setLabel((l) => l || f.name.replace(/\.zip$/i, ""));
  }, []);

  const m = useMutation({
    mutationFn: () => api.uploadScan(project.id, file!, label, audit),
    onSuccess: (scan) => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      qc.invalidateQueries({ queryKey: ["project-scans", project.id] });
      toast.success("Scan started");
      nav(`/scans/${scan.id}`);
    },
    onError: (e: ApiError) => setProblem(e.message),
  });

  return (
    <section className="card upload">
      <div
        className={`dropzone ${over ? "dropzone--over" : ""} ${file ? "dropzone--ready" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          choose(e.dataTransfer.files[0]);
        }}
      >
        <input ref={input} type="file" accept=".zip,application/zip" hidden onChange={(e) => choose(e.target.files?.[0])} aria-label="Choose a ZIP archive" />
        {file ? (
          <>
            <FileArchive className="dropzone-icon" aria-hidden />
            <div>
              <strong>{file.name}</strong>
              <div className="muted">{(file.size / 1024 / 1024).toFixed(2)} MB</div>
            </div>
            <button className="btn btn--ghost btn--sm" onClick={() => setFile(null)} disabled={m.isPending}>
              Change
            </button>
          </>
        ) : (
          <>
            <UploadCloud className="dropzone-icon" aria-hidden />
            <div>
              <strong>Drop a .zip of your project here</strong>
              <div className="muted">Only Python files and OpenAPI specs are read. Up to {MAX_MB} MB.</div>
            </div>
            <button className="btn" onClick={() => input.current?.click()}>
              Browse files
            </button>
          </>
        )}
      </div>
      {problem && (
        <div className="alert alert--danger" role="alert" style={{ marginTop: 12 }}>
          <div>{problem}</div>
        </div>
      )}
      {file && (
        <div className="upload-opts">
          <Field label="Label" htmlFor="scan-label">
            <input id="scan-label" className="input" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={200} placeholder="e.g. main @ 3f9a1c2" />
          </Field>
          <label className="switch">
            <input type="checkbox" checked={audit} onChange={(e) => setAudit(e.target.checked)} />
            <span>
              Audit mode
              <span className="field-hint" style={{ display: "block" }}>Also report speculative, low-confidence findings.</span>
            </span>
          </label>
          <button className="btn btn--primary" onClick={() => m.mutate()} disabled={m.isPending}>
            {m.isPending ? <Spinner label="Uploading" /> : <UploadCloud />} Start scan
          </button>
        </div>
      )}
    </section>
  );
}


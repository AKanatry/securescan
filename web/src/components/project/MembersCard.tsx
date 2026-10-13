import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LogOut, UserPlus, X } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import type { Member, Role } from "@/api/types";
import { Field, Modal, Skeleton, Spinner } from "@/components/ui/primitives";
import { useToast } from "@/context/toast";
import { atLeast, ROLE_LABEL } from "@/lib/roles";

type Assignable = Exclude<Role, "owner">;
const ASSIGNABLE: Assignable[] = ["viewer", "developer", "maintainer"];

function MemberRow({ member, projectId, canManage, roles, isYou }: {
  member: Member;
  projectId: string;
  canManage: boolean;
  roles: Record<Role, string>;
  isYou: boolean;
}) {
  const qc = useQueryClient();
  const toast = useToast();
  const [confirm, setConfirm] = useState(false);
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["members", projectId] });
    qc.invalidateQueries({ queryKey: ["project", projectId] });
  };
  const change = useMutation({
    mutationFn: (role: Assignable) => api.setMemberRole(projectId, member.user_id, role),
    onSuccess: () => {
      refresh();
      toast.success("Role updated");
    },
    onError: (e: ApiError) => toast.error("Could not change the role", e.message),
  });
  const remove = useMutation({
    mutationFn: () => api.removeMember(projectId, member.user_id),
    onSuccess: () => {
      setConfirm(false);
      refresh();
      toast.success("Access removed");
    },
    onError: (e: ApiError) => toast.error("Could not remove access", e.message),
  });
  const label = member.display_name || member.email;
  const editable = canManage && member.role !== "owner";

  return (
    <li className="member">
      <div className="member-main">
        <strong>{label}</strong>
        {isYou && <span className="badge badge--accent badge--plain" style={{ marginLeft: 8 }}>You</span>}
        {member.display_name && <div className="muted member-sub">{member.email}</div>}
      </div>
      {editable ? (
        <select
          className="select select--sm"
          aria-label={`Role of ${label}`}
          value={member.role}
          onChange={(e) => change.mutate(e.target.value as Assignable)}
          disabled={change.isPending}
          title={roles[member.role]}
        >
          {ASSIGNABLE.map((r) => (
            <option key={r} value={r}>{ROLE_LABEL[r]}</option>
          ))}
        </select>
      ) : (
        <span className="badge badge--neutral badge--plain" title={roles[member.role]}>{ROLE_LABEL[member.role]}</span>
      )}
      {editable && (
        <button className="btn btn--sm btn--ghost" onClick={() => setConfirm(true)} aria-label={`Remove ${label}`}>
          <X />
        </button>
      )}
      {confirm && (
        <Modal
          title={`Remove ${label}?`}
          description="They lose access to this project immediately."
          onClose={() => setConfirm(false)}
          footer={
            <>
              <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
              <button className="btn btn--danger" onClick={() => remove.mutate()} disabled={remove.isPending}>Remove access</button>
            </>
          }
        >
          <p className="secondary">Findings they triaged keep their history.</p>
        </Modal>
      )}
    </li>
  );
}

export function MembersCard({ projectId, userEmail }: { projectId: string; userEmail?: string }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const toast = useToast();
  const q = useQuery({ queryKey: ["members", projectId], queryFn: () => api.members(projectId) });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Assignable>("viewer");
  const [problem, setProblem] = useState<string | null>(null);
  const [leave, setLeave] = useState(false);

  const add = useMutation({
    mutationFn: () => api.addMember(projectId, email.trim(), role),
    onSuccess: () => {
      setProblem(null);
      setEmail("");
      qc.invalidateQueries({ queryKey: ["members", projectId] });
      toast.success("Member added", "They can open the project right away.");
    },
    onError: (e: ApiError) => setProblem(e.message),
  });
  const me = q.data?.members.find((m) => m.email === userEmail);
  const leaveMutation = useMutation({
    mutationFn: () => api.removeMember(projectId, me!.user_id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["projects"] });
      toast.success("You left the project");
      nav("/projects");
    },
    onError: (e: ApiError) => toast.error("Could not leave", e.message),
  });

  if (q.isLoading) return <Skeleton h={140} />;
  const data = q.data;
  if (!data) return null;
  const canManage = atLeast(data.your_role, "maintainer");
  const canLeave = data.your_role !== "owner" && !!me;

  return (
    <section className="card card--pad settings-form" aria-labelledby="members-title">
      <h2 id="members-title">Members</h2>
      <p className="secondary">
        You are {data.your_role === "owner" ? "the" : "a"} <strong>{ROLE_LABEL[data.your_role].toLowerCase()}</strong> of this project.
      </p>
      <ul className="members" aria-label="Project members">
        {data.members.map((m) => (
          <MemberRow key={m.user_id} member={m} projectId={projectId} canManage={canManage} roles={data.roles} isYou={m.email === userEmail} />
        ))}
      </ul>
      <details className="role-help">
        <summary>What can each role do?</summary>
        <dl>
          {(Object.keys(data.roles) as Role[]).map((r) => (
            <div key={r}>
              <dt>{ROLE_LABEL[r]}</dt>
              <dd>{data.roles[r]}</dd>
            </div>
          ))}
        </dl>
        <p className="muted">Each role includes everything the roles above it in this list allow.</p>
      </details>
      {canManage ? (
        <>
          <div className="divider" />
          <h3>Add a member</h3>
          <div className="settings-row">
            <Field label="E-mail address" htmlFor="member-email" hint="They need an account on this server.">
              <input id="member-email" className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="colleague@example.com" maxLength={320} autoComplete="off" />
            </Field>
            <Field label="Role" htmlFor="member-role">
              <select id="member-role" className="select" value={role} onChange={(e) => setRole(e.target.value as Assignable)}>
                {ASSIGNABLE.map((r) => (
                  <option key={r} value={r}>{ROLE_LABEL[r]}: {data.roles[r]}</option>
                ))}
              </select>
            </Field>
          </div>
          {problem && (
            <div className="alert alert--danger" role="alert">
              <div>{problem}</div>
            </div>
          )}
          <div>
            <button className="btn btn--primary" onClick={() => add.mutate()} disabled={add.isPending || !email.trim()}>
              {add.isPending ? <Spinner label="Adding" /> : <UserPlus />} Add member
            </button>
          </div>
        </>
      ) : null}
      {canLeave && (
        <>
          <div className="divider" />
          <div>
            <button className="btn" onClick={() => setLeave(true)}>
              <LogOut /> Leave this project
            </button>
          </div>
        </>
      )}
      {leave && (
        <Modal
          title="Leave this project?"
          description="You will lose access until a maintainer adds you again."
          onClose={() => setLeave(false)}
          footer={
            <>
              <button className="btn" onClick={() => setLeave(false)}>Cancel</button>
              <button className="btn btn--danger" onClick={() => leaveMutation.mutate()} disabled={leaveMutation.isPending}>Leave</button>
            </>
          }
        >
          <p className="secondary">The project and its scans stay with the other members.</p>
        </Modal>
      )}
    </section>
  );
}

import { useQuery } from "@tanstack/react-query";
import { ChevronRight } from "lucide-react";
import { Fragment } from "react";
import { Link, useLocation, useMatch } from "react-router-dom";
import { api } from "@/api/client";

interface Crumb {
  label: string;
  to?: string;
}

/** Route-derived trail. Names come from the same cached queries the pages use, so there is no extra loading. */
export function Breadcrumbs() {
  const { pathname } = useLocation();
  const projectMatch = useMatch("/projects/:id");
  const scanMatch = useMatch("/scans/:id");
  const scan = useQuery({ queryKey: ["scan", scanMatch?.params.id], queryFn: () => api.scan(scanMatch!.params.id!), enabled: !!scanMatch });
  const projectId = projectMatch?.params.id ?? scan.data?.project_id;
  const project = useQuery({ queryKey: ["project", projectId], queryFn: () => api.project(projectId!), enabled: !!projectId });

  let crumbs: Crumb[];
  if (pathname === "/") crumbs = [{ label: "Dashboard" }];
  else if (pathname === "/projects") crumbs = [{ label: "Projects" }];
  else if (projectMatch) crumbs = [{ label: "Projects", to: "/projects" }, { label: project.data?.name ?? "…" }];
  else if (scanMatch)
    crumbs = [
      { label: "Projects", to: "/projects" },
      { label: project.data?.name ?? "…", to: projectId ? `/projects/${projectId}` : undefined },
      { label: scan.data?.label || "Scan" },
    ];
  else if (pathname === "/playground") crumbs = [{ label: "Playground" }];
  else if (pathname === "/rules") crumbs = [{ label: "Rules" }];
  else crumbs = [{ label: "Not found" }];

  return (
    <nav className="crumbs" aria-label="Breadcrumb">
      <ol>
        {crumbs.map((c, i) => (
          <Fragment key={i}>
            <li>
              {c.to ? (
                <Link to={c.to}>{c.label}</Link>
              ) : (
                <span aria-current={i === crumbs.length - 1 ? "page" : undefined} className="truncate">
                  {c.label}
                </span>
              )}
            </li>
            {i < crumbs.length - 1 && <ChevronRight className="crumbs-sep" aria-hidden />}
          </Fragment>
        ))}
      </ol>
    </nav>
  );
}

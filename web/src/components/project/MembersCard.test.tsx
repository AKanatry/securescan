import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { MemberList, Role } from "@/api/types";
import { ToastProvider } from "@/context/toast";
import { MembersCard } from "./MembersCard";

const mocks = vi.hoisted(() => ({
  members: vi.fn(),
  addMember: vi.fn(),
  setMemberRole: vi.fn(),
  removeMember: vi.fn(),
}));

vi.mock("@/api/client", async (importActual) => {
  const actual = await importActual<typeof import("@/api/client")>();
  return { ...actual, api: { ...actual.api, ...mocks } };
});

const roles: Record<Role, string> = {
  viewer: "read findings and reports",
  developer: "run scans and triage findings",
  maintainer: "change settings, repository, alerts and members",
  owner: "delete the project",
};

function list(yourRole: Role): MemberList {
  return {
    your_role: yourRole,
    roles,
    members: [
      { user_id: "u0", email: "owner@example.com", display_name: "Olivia Owner", role: "owner", added_at: null },
      { user_id: "u1", email: "dev@example.com", display_name: "", role: "developer", added_at: null },
      { user_id: "u2", email: "me@example.com", display_name: "", role: yourRole === "owner" ? "maintainer" : yourRole, added_at: null },
    ],
  };
}

function renderCard(userEmail = "owner@example.com") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={["/projects/p1"]}>
          <Routes>
            <Route path="/projects/p1" element={<MembersCard projectId="p1" userEmail={userEmail} />} />
            <Route path="/projects" element={<p>projects page</p>} />
          </Routes>
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => Object.values(mocks).forEach((m) => m.mockReset()));

describe("MembersCard for someone who can manage", () => {
  it("lists everyone, the owner without a role selector", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    renderCard();
    const ul = await screen.findByRole("list", { name: "Project members" });
    expect(within(ul).getByText("Olivia Owner")).toBeInTheDocument();
    expect(within(ul).getByText("Owner")).toBeInTheDocument();
    expect(within(ul).queryByLabelText("Role of Olivia Owner")).toBeNull();
    expect(within(ul).getByLabelText("Role of dev@example.com")).toHaveValue("developer");
    expect(screen.getByText("You")).toBeInTheDocument();
  });

  it("adds a member with the chosen role", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    mocks.addMember.mockResolvedValue({});
    renderCard();
    await userEvent.type(await screen.findByLabelText("E-mail address"), "  New.Person@Example.com ");
    await userEvent.selectOptions(screen.getByLabelText("Role"), "maintainer");
    await userEvent.click(screen.getByRole("button", { name: /add member/i }));
    expect(mocks.addMember).toHaveBeenCalledWith("p1", "New.Person@Example.com", "maintainer");
  });

  it("cannot add without an address, and shows what the server said", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    const { ApiError } = await import("@/api/client");
    mocks.addMember.mockRejectedValue(new ApiError(404, "there is no active account with that e-mail address"));
    renderCard();
    const add = await screen.findByRole("button", { name: /add member/i });
    expect(add).toBeDisabled();
    await userEvent.type(screen.getByLabelText("E-mail address"), "ghost@example.com");
    await userEvent.click(add);
    expect(await screen.findByRole("alert")).toHaveTextContent("no active account");
  });

  it("changes a role", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    mocks.setMemberRole.mockResolvedValue({});
    renderCard();
    await userEvent.selectOptions(await screen.findByLabelText("Role of dev@example.com"), "viewer");
    expect(mocks.setMemberRole).toHaveBeenCalledWith("p1", "u1", "viewer");
  });

  it("asks before removing someone", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    mocks.removeMember.mockResolvedValue(undefined);
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: "Remove dev@example.com" }));
    expect(mocks.removeMember).not.toHaveBeenCalled();
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Remove access" }));
    await waitFor(() => expect(mocks.removeMember).toHaveBeenCalledWith("p1", "u1"));
  });

  it("explains the roles", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    renderCard();
    await userEvent.click(await screen.findByText("What can each role do?"));
    expect(screen.getByText("run scans and triage findings", { selector: "dd" })).toBeInTheDocument();
  });

  it("an owner cannot leave their own project", async () => {
    mocks.members.mockResolvedValue(list("owner"));
    renderCard();
    await screen.findByRole("list", { name: "Project members" });
    expect(screen.queryByRole("button", { name: /leave this project/i })).toBeNull();
  });
});

describe("MembersCard for a read-only member", () => {
  it("shows the team but offers no management", async () => {
    mocks.members.mockResolvedValue(list("viewer"));
    renderCard("me@example.com");
    const ul = await screen.findByRole("list", { name: "Project members" });
    expect(within(ul).queryByRole("combobox")).toBeNull();
    expect(within(ul).queryByRole("button")).toBeNull();
    expect(screen.queryByLabelText("E-mail address")).toBeNull();
    expect(screen.getByText(/You are a/)).toHaveTextContent("You are a viewer of this project.");
  });

  it("can leave the project after confirming", async () => {
    mocks.members.mockResolvedValue(list("viewer"));
    mocks.removeMember.mockResolvedValue(undefined);
    renderCard("me@example.com");
    await userEvent.click(await screen.findByRole("button", { name: /leave this project/i }));
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Leave" }));
    expect(mocks.removeMember).toHaveBeenCalledWith("p1", "u2");
    expect(await screen.findByText("projects page")).toBeInTheDocument();
  });
});

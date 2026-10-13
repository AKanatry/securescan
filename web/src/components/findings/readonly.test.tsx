import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { FindingDetail } from "@/api/types";
import { atLeast } from "@/lib/roles";
import { ToastProvider } from "@/context/toast";
import { AiPanel } from "./AiPanel";
import { TriagePanel } from "./TriagePanel";

const finding = {
  id: "f1",
  status: "open",
  note: "checked by Dana",
  first_seen_at: null,
  history: [],
  ai: null,
} as unknown as FindingDetail;

function wrap(ui: React.ReactElement) {
  const client = new QueryClient();
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>{ui}</ToastProvider>
    </QueryClientProvider>,
  );
}

describe("roles", () => {
  it("orders roles and treats an unknown role as no access", () => {
    expect(atLeast("owner", "viewer")).toBe(true);
    expect(atLeast("developer", "developer")).toBe(true);
    expect(atLeast("viewer", "developer")).toBe(false);
    expect(atLeast("maintainer", "owner")).toBe(false);
    expect(atLeast(undefined, "viewer")).toBe(false);
    expect(atLeast(null, "viewer")).toBe(false);
  });
});

describe("triage for a read-only role", () => {
  it("keeps the decision visible but removes every way to change it", () => {
    wrap(<TriagePanel finding={finding} canEdit={false} />);
    expect(screen.getByText(/checked by Dana/)).toBeInTheDocument();
    expect(screen.getByText(/read triage decisions but not change them/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Note/)).toBeNull();
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });

  it("offers the actions to a developer", () => {
    wrap(<TriagePanel finding={finding} canEdit />);
    expect(screen.getByLabelText(/Note/)).toBeInTheDocument();
    expect(screen.getAllByRole("button").length).toBeGreaterThan(0);
  });
});

describe("AI assistant for a read-only role", () => {
  it("explains why the button is disabled", () => {
    wrap(<AiPanel finding={finding} aiEnabled={false} canEdit={false} />);
    expect(screen.getByRole("button", { name: /Explain with AI/ })).toBeDisabled();
    expect(screen.getByText(/needs the developer role/i)).toBeInTheDocument();
  });

  it("is available to a developer", () => {
    wrap(<AiPanel finding={finding} aiEnabled={false} canEdit />);
    expect(screen.getByRole("button", { name: /Explain with AI/ })).toBeEnabled();
  });
});

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Repository } from "@/api/types";
import { ToastProvider } from "@/context/toast";
import { RepositoryCard, ScanRepositoryButton } from "./RepositoryCard";

const mocks = vi.hoisted(() => ({
  repository: vi.fn(),
  connectRepository: vi.fn(),
  disconnectRepository: vi.fn(),
  rotateWebhookSecret: vi.fn(),
  scanRepository: vi.fn(),
}));

vi.mock("@/api/client", async (importActual) => {
  const actual = await importActual<typeof import("@/api/client")>();
  return { ...actual, api: { ...actual.api, ...mocks } };
});

const none: Repository = { configured: false, url: null, branch: null, webhook_path: null, webhook_url: null, webhook_secret: null };
const connected: Repository = {
  configured: true,
  url: "https://github.com/org/repo",
  branch: "main",
  webhook_path: "/api/webhooks/p1",
  webhook_url: null,
  webhook_secret: null,
};

function renderCard(ui = <RepositoryCard projectId="p1" />) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={["/projects/p1"]}>
          <Routes>
            <Route path="/projects/p1" element={ui} />
            <Route path="/scans/:id" element={<p>scan page</p>} />
          </Routes>
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  Object.values(mocks).forEach((m) => m.mockReset());
});

describe("RepositoryCard", () => {
  it("connects a repository and shows the webhook secret once", async () => {
    mocks.repository.mockResolvedValueOnce(none).mockResolvedValue(connected);
    mocks.connectRepository.mockResolvedValue({ ...connected, webhook_secret: "s3cr3t-value-shown-once" });
    renderCard();
    await userEvent.type(await screen.findByLabelText("Repository URL"), "https://github.com/org/repo");
    await userEvent.type(screen.getByLabelText("Branch"), "main");
    await userEvent.click(screen.getByRole("button", { name: /connect repository/i }));

    expect(mocks.connectRepository).toHaveBeenCalledWith("p1", "https://github.com/org/repo", "main");
    expect(await screen.findByDisplayValue("s3cr3t-value-shown-once")).toHaveAttribute("readonly");
    expect(screen.getByDisplayValue(`${window.location.origin}/api/webhooks/p1`)).toBeInTheDocument();
    expect(screen.getByText(/shown only now/i)).toBeInTheDocument();
  });

  it("uses the configured public base URL for the payload URL", async () => {
    mocks.repository.mockResolvedValue({ ...connected, webhook_url: "https://scan.example.com/api/webhooks/p1" });
    renderCard();
    expect(await screen.findByDisplayValue("https://scan.example.com/api/webhooks/p1")).toBeInTheDocument();
  });

  it("shows what the server rejected, without a secret", async () => {
    mocks.repository.mockResolvedValue(none);
    const { ApiError } = await import("@/api/client");
    mocks.connectRepository.mockRejectedValue(new ApiError(422, "the repository host does not resolve to a public address"));
    renderCard();
    await userEvent.type(await screen.findByLabelText("Repository URL"), "https://localhost/x");
    await userEvent.click(screen.getByRole("button", { name: /connect repository/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("does not resolve to a public address");
    expect(screen.queryByLabelText("Secret")).toBeNull();
  });

  it("cannot connect without a URL", async () => {
    mocks.repository.mockResolvedValue(none);
    renderCard();
    expect(await screen.findByRole("button", { name: /connect repository/i })).toBeDisabled();
  });

  it("never shows a stored secret for an existing connection", async () => {
    mocks.repository.mockResolvedValue(connected);
    renderCard();
    expect(await screen.findByText("https://github.com/org/repo")).toBeInTheDocument();
    expect(screen.getByText("main")).toBeInTheDocument();
    expect(screen.queryByLabelText("Secret")).toBeNull();
  });

  it("rotates the secret and shows the new one", async () => {
    mocks.repository.mockResolvedValue(connected);
    mocks.rotateWebhookSecret.mockResolvedValue({ ...connected, webhook_secret: "brand-new-secret" });
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: /rotate secret/i }));
    expect(await screen.findByDisplayValue("brand-new-secret")).toBeInTheDocument();
  });

  it("asks before disconnecting", async () => {
    mocks.repository.mockResolvedValue(connected);
    mocks.disconnectRepository.mockResolvedValue(undefined);
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: /disconnect/i }));
    expect(mocks.disconnectRepository).not.toHaveBeenCalled();
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: /^disconnect$/i }));
    await waitFor(() => expect(mocks.disconnectRepository).toHaveBeenCalledWith("p1"));
  });
});

describe("RepositoryCard access settings", () => {
  it("sends a token typed while connecting, and clears the field afterwards", async () => {
    mocks.repository.mockResolvedValueOnce(none).mockResolvedValue(connected);
    mocks.connectRepository.mockResolvedValue({ ...connected, webhook_secret: "s3cr3t-value-shown-once", has_token: true });
    renderCard();
    await userEvent.type(await screen.findByLabelText("Repository URL"), "https://github.com/org/private");
    const field = screen.getByLabelText(/access token/i);
    expect(field).toHaveAttribute("type", "password");
    await userEvent.type(field, "ghp_exampletoken1234567890");
    await userEvent.click(screen.getByRole("button", { name: /connect repository/i }));
    expect(mocks.connectRepository).toHaveBeenCalledWith("p1", "https://github.com/org/private", "", { token: "ghp_exampletoken1234567890" });
    await screen.findByDisplayValue("s3cr3t-value-shown-once");
  });

  it("says a token is stored without ever showing it, and keeps it unless a new one is typed", async () => {
    mocks.repository.mockResolvedValue({ ...connected, has_token: true, report_status: false, status_fail_on: "high" });
    mocks.connectRepository.mockResolvedValue({ ...connected, has_token: true, report_status: true, status_fail_on: "medium" });
    renderCard();
    const field = await screen.findByLabelText(/access token/i);
    expect(field).toHaveValue("");
    expect(screen.getByText(/a token is stored/i)).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText(/report the result/i));
    await userEvent.selectOptions(screen.getByLabelText(/fail the status/i), "medium");
    await userEvent.click(screen.getByRole("button", { name: /save access settings/i }));
    expect(mocks.connectRepository).toHaveBeenCalledWith("p1", "https://github.com/org/repo", "main", { report_status: true, status_fail_on: "medium" });
  });

  it("removes the token and turns reporting off", async () => {
    mocks.repository.mockResolvedValue({ ...connected, has_token: true, report_status: true, status_fail_on: "high" });
    mocks.connectRepository.mockResolvedValue({ ...connected, has_token: false });
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: /^remove$/i }));
    expect(mocks.connectRepository).toHaveBeenCalledWith("p1", "https://github.com/org/repo", "main", { token: "", report_status: false });
  });

  it("shows why the server refused the settings", async () => {
    mocks.repository.mockResolvedValue({ ...connected, has_token: false });
    const { ApiError } = await import("@/api/client");
    mocks.connectRepository.mockRejectedValue(new ApiError(422, "reporting commit statuses needs an access token with permission to write them"));
    renderCard();
    await userEvent.click(await screen.findByLabelText(/report the result/i));
    await userEvent.click(screen.getByRole("button", { name: /save access settings/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("needs an access token");
  });
});

describe("ScanRepositoryButton", () => {
  it("starts a scan and opens it", async () => {
    mocks.scanRepository.mockResolvedValue({ id: "scan-42" });
    renderCard(<ScanRepositoryButton projectId="p1" />);
    await userEvent.click(screen.getByRole("button", { name: /scan repository/i }));
    expect(await screen.findByText("scan page")).toBeInTheDocument();
    expect(mocks.scanRepository).toHaveBeenCalledWith("p1");
  });
});

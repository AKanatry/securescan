import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ChannelList, NotificationChannel } from "@/api/types";
import { ToastProvider } from "@/context/toast";
import { NotificationsCard } from "./NotificationsCard";

const mocks = vi.hoisted(() => ({
  channels: vi.fn(),
  createChannel: vi.fn(),
  updateChannel: vi.fn(),
  deleteChannel: vi.fn(),
  testChannel: vi.fn(),
}));

vi.mock("@/api/client", async (importActual) => {
  const actual = await importActual<typeof import("@/api/client")>();
  return { ...actual, api: { ...actual.api, ...mocks } };
});

const slack: NotificationChannel = {
  id: "c1",
  kind: "slack",
  name: "#security",
  target_host: "hooks.slack.com",
  triggers: ["new_findings", "scan_failed"],
  min_severity: "high",
  enabled: true,
  last_status: "failed",
  last_error: "the endpoint answered HTTP 404",
  last_sent_at: new Date(Date.now() - 60_000).toISOString(),
  created_at: new Date().toISOString(),
  secret: null,
};
const empty: ChannelList = { email_available: false, email_address: "alice@example.com", channels: [] };

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter>
          <NotificationsCard projectId="p1" />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => Object.values(mocks).forEach((m) => m.mockReset()));

describe("NotificationsCard", () => {
  it("shows the channels with their trigger summary and last delivery, never the URL", async () => {
    mocks.channels.mockResolvedValue({ ...empty, channels: [slack] });
    renderCard();
    const list = await screen.findByRole("list", { name: "Alert channels" });
    expect(within(list).getByText("#security")).toBeInTheDocument();
    expect(within(list).getByText(/hooks\.slack\.com/)).toBeInTheDocument();
    expect(within(list).getByText(/new findings, scan fails \(high and above\)/i)).toBeInTheDocument();
    expect(within(list).getByText(/Last delivery failed/)).toHaveTextContent("HTTP 404");
  });

  it("adds a Slack channel with the chosen triggers", async () => {
    mocks.channels.mockResolvedValue(empty);
    mocks.createChannel.mockResolvedValue({ ...slack, secret: null });
    renderCard();
    await userEvent.type(await screen.findByLabelText("URL"), "https://hooks.slack.com/services/T/B/X");
    await userEvent.type(screen.getByLabelText(/Name/), "#alerts");
    await userEvent.click(screen.getByRole("checkbox", { name: /Grade drops/ }));
    await userEvent.selectOptions(screen.getByLabelText(/Minimum severity/), "critical");
    await userEvent.click(screen.getByRole("button", { name: "Add channel" }));
    expect(mocks.createChannel).toHaveBeenCalledWith("p1", {
      kind: "slack",
      name: "#alerts",
      target: "https://hooks.slack.com/services/T/B/X",
      triggers: ["new_findings", "scan_failed"],
      min_severity: "critical",
    });
    expect(screen.queryByLabelText("Signing secret")).toBeNull();
  });

  it("shows the signing secret of a new webhook exactly once", async () => {
    mocks.channels.mockResolvedValue(empty);
    mocks.createChannel.mockResolvedValue({ ...slack, kind: "webhook", secret: "whsec-shown-once-0123456789" });
    renderCard();
    await userEvent.selectOptions(await screen.findByLabelText("Type"), "webhook");
    await userEvent.type(screen.getByLabelText("URL"), "https://ops.example.com/hook");
    await userEvent.click(screen.getByRole("button", { name: "Add channel" }));
    expect(await screen.findByDisplayValue("whsec-shown-once-0123456789")).toHaveAttribute("readonly");
    expect(screen.getByText(/shown only now/i)).toBeInTheDocument();
  });

  it("explains what the server rejected", async () => {
    mocks.channels.mockResolvedValue(empty);
    const { ApiError } = await import("@/api/client");
    mocks.createChannel.mockRejectedValue(new ApiError(422, "the host does not resolve to a public address"));
    renderCard();
    await userEvent.type(await screen.findByLabelText("URL"), "https://localhost/x");
    await userEvent.click(screen.getByRole("button", { name: "Add channel" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("public address");
  });

  it("offers e-mail only when the server can send it, and says where it goes", async () => {
    mocks.channels.mockResolvedValue(empty);
    const { unmount } = renderCard();
    const option = (await screen.findByRole("option", { name: /E-mail/ })) as HTMLOptionElement;
    expect(option.disabled).toBe(true);
    unmount();

    mocks.channels.mockResolvedValue({ ...empty, email_available: true });
    mocks.createChannel.mockResolvedValue({ ...slack, kind: "email", target_host: null });
    renderCard();
    await userEvent.selectOptions(await screen.findByLabelText("Type"), "email");
    expect(screen.getByText("alice@example.com")).toBeInTheDocument();
    expect(screen.queryByLabelText("URL")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Add channel" }));
    expect(mocks.createChannel).toHaveBeenCalledWith("p1", expect.objectContaining({ kind: "email", target: "" }));
  });

  it("cannot add a channel without a URL or without a trigger", async () => {
    mocks.channels.mockResolvedValue(empty);
    renderCard();
    const add = await screen.findByRole("button", { name: "Add channel" });
    expect(add).toBeDisabled();
    await userEvent.type(screen.getByLabelText("URL"), "https://hooks.slack.com/x");
    expect(add).toBeEnabled();
    for (const name of [/New findings/, /Grade drops/, /Scan fails/]) await userEvent.click(screen.getByRole("checkbox", { name }));
    expect(add).toBeDisabled();
  });

  it("sends a test message and reports the outcome", async () => {
    mocks.channels.mockResolvedValue({ ...empty, channels: [slack] });
    mocks.testChannel.mockResolvedValue({ id: "d1", scan_id: null, event: "test", reasons: ["test"], status: "failed", http_status: 500, error: "the endpoint answered HTTP 500", created_at: "" });
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: /Send a test message to #security/ }));
    await waitFor(() => expect(mocks.testChannel).toHaveBeenCalledWith("c1"));
    expect(await screen.findByText(/HTTP 500/)).toBeInTheDocument();
  });

  it("switches a channel off and on", async () => {
    mocks.channels.mockResolvedValue({ ...empty, channels: [slack] });
    mocks.updateChannel.mockResolvedValue({ ...slack, enabled: false });
    renderCard();
    await userEvent.click(await screen.findByRole("checkbox", { name: "#security enabled" }));
    expect(mocks.updateChannel).toHaveBeenCalledWith("c1", { enabled: false });
  });

  it("asks before removing a channel", async () => {
    mocks.channels.mockResolvedValue({ ...empty, channels: [slack] });
    mocks.deleteChannel.mockResolvedValue(undefined);
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: "Remove #security" }));
    expect(mocks.deleteChannel).not.toHaveBeenCalled();
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(mocks.deleteChannel).toHaveBeenCalledWith("c1"));
  });
});

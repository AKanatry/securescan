import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "@/api/types";
import { AuthPage } from "./AuthPage";

const mocks = vi.hoisted(() => ({
  authConfig: vi.fn(),
  login: vi.fn(),
  register: vi.fn(),
}));

vi.mock("@/api/client", async (importActual) => {
  const actual = await importActual<typeof import("@/api/client")>();
  return { ...actual, api: { ...actual.api, authConfig: mocks.authConfig } };
});
vi.mock("@/context/auth", () => ({
  useAuth: () => ({ user: null, loading: false, login: mocks.login, register: mocks.register, logout: vi.fn() }),
}));

const open: AuthConfig = { password_login: true, registration_open: true, sso: { enabled: false, label: "", login_url: "" } };
const withSso = (over: Partial<AuthConfig> = {}): AuthConfig => ({
  ...open,
  sso: { enabled: true, label: "Sign in with Corp", login_url: "/api/auth/oidc/login" },
  ...over,
});

function renderPage(url = "/login", state?: unknown) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[{ pathname: url.split("?")[0]!, search: url.includes("?") ? "?" + url.split("?")[1] : "", state }]}>
        <AuthPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => Object.values(mocks).forEach((m) => m.mockReset()));

describe("sign-in page", () => {
  it("shows only the password form when SSO is not configured", async () => {
    mocks.authConfig.mockResolvedValue(open);
    renderPage();
    expect(await screen.findByLabelText("Password")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /sign in with/i })).toBeNull();
    expect(screen.getByRole("button", { name: /create an account/i })).toBeInTheDocument();
  });

  it("still works if the configuration cannot be loaded", async () => {
    mocks.authConfig.mockRejectedValue(new Error("offline"));
    renderPage();
    expect(await screen.findByLabelText("Password")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /sign in with/i })).toBeNull();
  });

  it("offers single sign-on next to the password form, remembering where the user was going", async () => {
    mocks.authConfig.mockResolvedValue(withSso());
    renderPage("/login", { from: "/projects/p1" });
    const link = await screen.findByRole("link", { name: "Sign in with Corp" });
    expect(link).toHaveAttribute("href", "/api/auth/oidc/login?return_to=%2Fprojects%2Fp1");
    expect(screen.getByText("or use a password")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
  });

  it("never passes an off-site return path to the server", async () => {
    mocks.authConfig.mockResolvedValue(withSso());
    renderPage("/login", { from: "https://evil.example/x" });
    expect(await screen.findByRole("link", { name: "Sign in with Corp" })).toHaveAttribute("href", "/api/auth/oidc/login?return_to=%2F");
  });

  it("is SSO-only when passwords are switched off", async () => {
    mocks.authConfig.mockResolvedValue(withSso({ password_login: false, registration_open: false }));
    renderPage();
    expect(await screen.findByRole("link", { name: "Sign in with Corp" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(screen.queryByLabelText("Email")).toBeNull();
    expect(screen.queryByRole("button", { name: /create an account/i })).toBeNull();
    expect(screen.queryByText("or use a password")).toBeNull();
  });

  it("hides account creation when registration is closed", async () => {
    mocks.authConfig.mockResolvedValue({ ...open, registration_open: false });
    renderPage();
    await screen.findByLabelText("Password");
    // the form renders with the default (open) configuration until the server's answer arrives, so wait for the switch
    await waitFor(() => expect(screen.queryByRole("button", { name: /create an account/i })).toBeNull());
  });

  it.each([
    ["invalid_state", /expired or did not start in this browser/],
    ["email_unverified", /not verified your e-mail/],
    ["domain_not_allowed", /domain is not allowed/],
    ["no_account", /no account for you/],
    ["account_disabled", /deactivated/],
    ["something_new_from_a_newer_server", /Single sign-on failed/],
  ])("explains the failure code %s", async (code, message) => {
    mocks.authConfig.mockResolvedValue(withSso());
    renderPage(`/login?sso_error=${code}`);
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
  });

  it("shows nothing alarming without an error code", async () => {
    mocks.authConfig.mockResolvedValue(withSso());
    renderPage();
    await screen.findByRole("link", { name: "Sign in with Corp" });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("does not echo arbitrary text from the address bar", async () => {
    mocks.authConfig.mockResolvedValue(withSso());
    renderPage("/login?sso_error=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Single sign-on failed");
    expect(alert.innerHTML).not.toContain("<img");
  });

  it("signs in with a password as before", async () => {
    mocks.authConfig.mockResolvedValue(withSso());
    mocks.login.mockResolvedValue(undefined);
    renderPage();
    await userEvent.type(await screen.findByLabelText("Email"), "a@b.co");
    await userEvent.type(screen.getByLabelText("Password"), "correct horse battery");
    await userEvent.click(screen.getByRole("button", { name: /^sign in$/i }));
    expect(mocks.login).toHaveBeenCalledWith("a@b.co", "correct horse battery");
  });
});

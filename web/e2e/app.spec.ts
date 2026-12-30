import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { fileURLToPath } from "node:url";

const EMAIL = "e2e@example.com";
const PASSWORD = "correct horse battery";
const FIXTURE = fileURLToPath(new URL("./fixtures/vulnerable.zip", import.meta.url));

async function register(page: Page) {
  await page.goto("/register");
  await page.fill("#name", "E2E User");
  await page.fill("#email", EMAIL);
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await expect(page.getByRole("heading", { name: /Welcome/ })).toBeVisible();
}

async function login(page: Page) {
  await page.goto("/login");
  await page.fill("#email", EMAIL);
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await expect(page.getByRole("button", { name: /Account menu/ })).toBeVisible(); // signed in (the session is established)
}

async function signOut(page: Page) {
  await page.getByRole("button", { name: /Account menu/ }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  // wait for the sign-out to finish: navigating away first would cancel the logout request and leave the session alive
  await expect(page).toHaveURL(/\/login/);
}

test.describe.configure({ mode: "serial" });

test("unauthenticated visitors are sent to the login page", async ({ page }) => {
  await page.goto("/projects");
  await expect(page).toHaveURL(/\/login/);
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
});

test("registration, session persistence and sign out", async ({ page }) => {
  await register(page);
  await page.reload(); // the httpOnly refresh cookie restores the session
  await expect(page.getByRole("heading", { name: /Welcome/ })).toBeVisible();
  await signOut(page);
  await expect(page).toHaveURL(/\/login/);
  await page.fill("#email", EMAIL);
  await page.fill("#password", "wrong password!!");
  await page.click("button[type=submit]");
  await expect(page.getByRole("alert")).toContainText("invalid e-mail or password");
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await expect(page).toHaveURL("/");
});

test("scan workflow: upload, inspect the data flow, AI explain, verified fix, triage, export", async ({ page }) => {
  await login(page);

  // create a project
  await page.goto("/projects?new=1");
  await page.fill("#proj-name", "e2e-project");
  await page.getByRole("button", { name: "Create project" }).click();
  await expect(page.getByRole("heading", { name: "e2e-project" })).toBeVisible();

  // upload and wait for the scan to finish
  await page.setInputFiles('input[type="file"]', FIXTURE);
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page).toHaveURL(/\/scans\//);
  await expect(page.locator(".finding-row").first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(/4 findings/)).toBeVisible();

  // inspect the SQL injection: the trace goes from the HTTP source to the sink
  await page.getByPlaceholder(/Search file/).fill("execute");
  await page.locator(".finding-row", { hasText: "SQL injection" }).click();
  const trace = page.getByRole("list", { name: "Data-flow path" });
  await expect(trace.getByRole("listitem").first()).toContainText("Source");
  await expect(trace.getByRole("listitem").last()).toContainText("Sink");
  await expect(page.locator(".code .pin--sink")).toBeVisible();

  // AI (built-in provider): explain and verify the mechanical fix for the weak hash
  await page.getByPlaceholder(/Search file/).fill("md5");
  await page.locator(".finding-row", { hasText: "Weak hash" }).click();
  await page.getByRole("tab", { name: /AI assistant/ }).click();
  await page.getByRole("button", { name: "Explain with AI" }).click();
  await expect(page.locator(".ai-summary")).toBeVisible();
  await expect(page.locator(".diff-line--add")).toContainText("sha256");
  await page.getByRole("button", { name: "Verify fix" }).click();
  await expect(page.getByText("Verified by re-scan")).toBeVisible();

  // triage: a false positive disappears from the default view
  await page.getByRole("tab", { name: /Triage/ }).click();
  await page.getByLabel("Note (optional)").fill("checksum only");
  await page.getByRole("button", { name: "False positive" }).click();
  await expect(page.getByText("Marked as false positive")).toBeVisible();
  await page.getByPlaceholder(/Search file/).fill("");
  await expect(page.locator(".finding-row", { hasText: "Weak hash" })).toHaveCount(0);

  // export SARIF
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "SARIF" }).click()]);
  expect(download.suggestedFilename()).toMatch(/\.sarif\.json$/);
});

test("keyboard navigation in the findings list", async ({ page }) => {
  await login(page);
  await page.goto("/projects");
  await page.locator("h2", { hasText: "e2e-project" }).click();
  await page.getByRole("link", { name: /Latest findings/ }).click();
  await expect(page.locator(".finding-row").first()).toBeVisible();
  await page.waitForLoadState("networkidle"); // the list's key handler is attached once its data has settled
  await page.keyboard.press("j");
  const first = page.locator(".finding-row").first();
  await expect(first).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("j");
  await expect(page.locator(".finding-row").nth(1)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Escape");
  await expect(page.locator(".finding-row[aria-selected=true]")).toHaveCount(0);
});

test("attack surface lists each route with the findings reachable from it", async ({ page }) => {
  await login(page);
  await page.goto("/projects");
  await page.locator("h2", { hasText: "e2e-project" }).click();
  await page.getByRole("link", { name: /Latest findings/ }).click();

  const surface = page.getByTestId("attack-surface");
  await expect(surface.getByText(/2 entry points/)).toBeVisible();
  await expect(surface.getByText("2 without detected auth")).toBeVisible();
  // something is exposed, so the panel is open without a click
  const entries = surface.getByRole("list", { name: "Entry points" }).locator("> li");
  await expect(entries).toHaveCount(2);
  const user = entries.filter({ hasText: "/user" });
  await expect(user).toContainText("GET");
  await expect(user).toContainText("Auth not detected"); // unknown, never claimed "public"
  await expect(user.getByRole("link", { name: "SQL injection" })).toBeVisible();
  const ping = entries.filter({ hasText: "/ping" });
  await expect(ping.getByRole("link", { name: "OS command injection" })).toBeVisible();
  // the false-positive weak hash from the workflow test is not reachable from any route
  await expect(surface.getByRole("link", { name: "Weak hash" })).toHaveCount(0);

  // filtering narrows the list; "exposed only" keeps both (each route has a finding)
  await surface.getByLabel("Filter entry points").fill("ping");
  await expect(entries).toHaveCount(1);
  await expect(entries.first()).toContainText("/ping");
  await surface.getByLabel("Filter entry points").fill("nothing-matches");
  await expect(surface.getByText("No entry points match.")).toBeVisible();
  await surface.getByLabel("Filter entry points").fill("");
  await surface.getByLabel("Exposed only").check();
  await expect(entries).toHaveCount(2);

  // the summary collapses and re-opens the panel
  await surface.locator("summary").click();
  await expect(entries.first()).toBeHidden();
  await surface.locator("summary").click();
  await expect(entries.first()).toBeVisible();

  // following a finding opens it in the explorer, with its data-flow path
  await user.getByRole("link", { name: "SQL injection" }).click();
  await expect(page).toHaveURL(/[?&]f=/);
  await expect(page.locator(".finding-row[aria-selected=true]")).toContainText("SQL injection");
  await expect(page.getByRole("list", { name: "Data-flow path" })).toBeVisible();
});

test("playground scans a snippet live", async ({ page }) => {
  await login(page);
  await page.goto("/playground");
  await expect(page.locator(".play-item").first()).toContainText("SQL injection");
  await page.getByLabel("Python source to analyse").fill("import os, sys\nos.system(sys.argv[1])\n");
  await expect(page.locator(".play-item").first()).toContainText("OS command injection", { timeout: 15_000 });
});

test("command palette navigates", async ({ page }) => {
  await login(page);
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Search commands" }).fill("rules");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/rules$/);
  await expect(page.getByRole("heading", { name: "Rules" })).toBeVisible();
});

test("single sign-on: a real browser round trip through the identity provider", async ({ page, request }) => {
  const IDP = `http://127.0.0.1:${process.env.E2E_IDP_PORT ?? 8125}`;
  await request.post(`${IDP}/control`, { data: { mode: "ok", email: "sso.user@example.com", sub: "sso-user-1", name: "Sam SSO" } });

  // the button comes from the server's configuration
  await page.goto("/login");
  const button = page.getByRole("link", { name: "Sign in with E2E IdP" });
  await expect(button).toBeVisible();

  // provider -> back to the app: the state cookie survives the cross-site redirect, and the session starts
  await button.click();
  await expect(page.getByRole("button", { name: /Account menu/ })).toBeVisible();
  await page.getByRole("button", { name: /Account menu/ }).click();
  await expect(page.getByText("sso.user@example.com")).toBeVisible();
  await page.keyboard.press("Escape");

  // the new account is an ordinary user, not an admin, and the API accepts the session
  const me = await page.evaluate(async () => {
    const r = await fetch("/api/auth/refresh", { method: "POST", headers: { "X-Requested-With": "securescan" } });
    const body = await r.json();
    return { email: body.user.email, role: body.user.role };
  });
  expect(me).toEqual({ email: "sso.user@example.com", role: "user" });

  // signing out and in again finds the same account
  await signOut(page);
  await page.goto("/login");
  await page.getByRole("link", { name: "Sign in with E2E IdP" }).click();
  await expect(page.getByRole("button", { name: /Account menu/ })).toBeVisible();
  const again = await page.evaluate(async () => {
    const r = await fetch("/api/auth/refresh", { method: "POST", headers: { "X-Requested-With": "securescan" } });
    return (await r.json()).user.id;
  });
  expect(again).toBeTruthy();
  await signOut(page);

  // a provider that does not vouch for the e-mail address is refused, with an explanation and no session
  await request.post(`${IDP}/control`, { data: { mode: "unverified", email: "someone.else@example.com", sub: "sso-user-2" } });
  await page.goto("/login");
  await page.getByRole("link", { name: "Sign in with E2E IdP" }).click();
  await expect(page).toHaveURL(/\/login\?sso_error=email_unverified/);
  await expect(page.getByRole("alert")).toContainText("not verified your e-mail");
  await expect(page.getByRole("button", { name: /Account menu/ })).toHaveCount(0);
  await request.post(`${IDP}/control`, { data: { mode: "ok", email: "sso.user@example.com", sub: "sso-user-1" } });
});

test("sharing: a viewer sees the project read-only, and can leave it", async ({ page, request }) => {
  const VIEWER = "viewer@example.com";
  const reg = await request.post("/api/auth/register", { data: { email: VIEWER, password: PASSWORD, display_name: "Vera Viewer" } });
  expect(reg.ok()).toBeTruthy();

  // the owner adds her as a viewer
  await login(page);
  await page.goto("/projects");
  await page.locator("h2", { hasText: "e2e-project" }).click();
  await page.getByRole("tab", { name: /Settings/ }).click();
  await expect(page.getByRole("heading", { name: "Members" })).toBeVisible();
  await page.locator("#member-email").fill(VIEWER);
  await page.getByRole("button", { name: "Add member" }).click();
  await expect(page.getByRole("list", { name: "Project members" }).getByText("Vera Viewer")).toBeVisible();
  await signOut(page);

  // she signs in: the project is listed as shared, and nothing offers what a viewer cannot do
  await page.goto("/login");
  await page.fill("#email", VIEWER);
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await expect(page.getByRole("button", { name: /Account menu/ })).toBeVisible();
  await page.goto("/projects");
  await expect(page.getByText(`shared by ${EMAIL}`)).toBeVisible();
  await page.locator("h2", { hasText: "e2e-project" }).click();
  await expect(page.getByRole("tab", { name: /Settings/ })).toBeVisible();
  const projectUrl = page.url();
  await expect(page.getByText(/Drop a \.zip/)).toHaveCount(0);
  await expect(page.getByText(/need the developer role/)).toBeVisible();
  await page.getByRole("link", { name: /Latest findings/ }).click();
  await page.locator(".finding-row").first().click();
  await page.getByRole("tab", { name: /Triage/ }).click();
  await expect(page.getByText(/read triage decisions but not change them/)).toBeVisible();
  await page.goto(projectUrl);
  await page.getByRole("tab", { name: /Settings/ }).click();
  await expect(page.getByText(/Your role on this project is/)).toContainText("viewer");
  await expect(page.getByRole("heading", { name: "Git repository" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Alerts" })).toHaveCount(0);

  // and she can leave
  await page.getByRole("button", { name: /Leave this project/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Leave" }).click();
  await expect(page).toHaveURL(/\/projects$/);
  await expect(page.locator("h2", { hasText: "e2e-project" })).toHaveCount(0);
});

test.describe("accessibility (axe, WCAG 2.1 A/AA)", () => {
  const scan = async (page: Page) =>
    new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();

  for (const scheme of ["dark", "light"] as const) {
    test(`main screens have no serious violations (${scheme})`, async ({ browser }) => {
      const ctx = await browser.newContext({ colorScheme: scheme, reducedMotion: "reduce" });
      const page = await ctx.newPage();
      const check = async (label: string) => {
        const r = await scan(page);
        const bad = r.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
        expect(bad.map((v) => `${label}: ${v.id} (${v.nodes.length}) ${v.help}`), label).toEqual([]);
      };
      await page.goto("/login");
      await check("login");
      await page.fill("#email", EMAIL);
      await page.fill("#password", PASSWORD);
      await page.click("button[type=submit]");
      await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
      await check("dashboard");
      await page.goto("/projects");
      await expect(page.locator("h2", { hasText: "e2e-project" })).toBeVisible();
      await check("projects");
      await page.locator("h2", { hasText: "e2e-project" }).click();
      await page.getByRole("tab", { name: /Settings/ }).click();
      await expect(page.getByRole("heading", { name: "Git repository" })).toBeVisible();
      await check("project/settings");
      await page.getByLabel("Repository URL").fill("http://example.com/not-https");
      await page.getByRole("button", { name: /Connect repository/ }).click();
      await expect(page.getByRole("alert")).toContainText("https");
      await check("project/settings (repository error)");
      await expect(page.getByRole("heading", { name: "Alerts" })).toBeVisible();
      await page.locator("#ch-url").fill("http://127.0.0.1:9/hook");
      await page.locator("#ch-name").fill(`Local test hook (${scheme})`);
      await page.getByRole("button", { name: "Add channel" }).click();
      const channels = page.getByRole("list", { name: "Alert channels" });
      // a name of its own: the other colour scheme's run leaves its channel behind, and a positional locator would
      // resolve to that one until the new row has rendered
      const hook = channels.getByRole("listitem").filter({ hasText: `Local test hook (${scheme})` });
      await expect(hook).toBeVisible();
      await hook.getByRole("button", { name: /Send a test message/ }).click();
      await expect(hook.getByText(/Last delivery failed/)).toBeVisible();
      await check("project/settings (alert channel)");
      await page.getByRole("tab", { name: /Scans/ }).click();
      await page.getByRole("link", { name: /Latest findings/ }).click();
      await page.locator(".finding-row").first().click();
      await expect(page.locator(".detail")).toBeVisible();
      await check("scan");
      await expect(page.getByRole("list", { name: "Entry points" })).toBeVisible();
      await check("scan/attack surface");
      for (const tab of ["Code", "AI assistant", "Triage", "Data flow"]) {
        await page.getByRole("tab", { name: new RegExp(tab) }).click();
        await check(`finding/${tab}`);
      }
      await page.goto("/rules");
      await expect(page.locator(".rule").first()).toBeVisible();
      await check("rules");
      await ctx.close();
    });
  }
});

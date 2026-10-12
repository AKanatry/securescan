import { chromium } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
const BASE = process.env.BASE_URL ?? "http://127.0.0.1:8000";
const scheme = process.argv[2] ?? "light";
const b = await chromium.launch();
const ctx = await b.newContext({ colorScheme: scheme, viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
const p = await ctx.newPage();
await p.goto(BASE + "/login");
await p.fill("#email", "demo@securescan.dev"); await p.fill("#password", "demo-password-123"); await p.click("button[type=submit]");
await p.waitForSelector("text=Sign out");
await p.goto(BASE + "/projects"); await p.locator("h2", { hasText: "vulnerable-flask-app" }).click();
await p.getByRole("link", { name: /Latest findings/ }).click();
await p.locator(".finding-row").first().click(); await p.waitForTimeout(800);
for (const tab of ["Data flow", "Code", "AI assistant", "Triage"]) {
  await p.getByRole("tab", { name: new RegExp(tab) }).click(); await p.waitForTimeout(500);
  if (tab === "AI assistant" && await p.locator("text=Explain with AI").count()) { await p.click("text=Explain with AI"); await p.waitForSelector(".ai-summary"); }
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a","wcag2aa","wcag21a","wcag21aa"]).analyze();
  console.log("==", scheme, tab);
  for (const v of r.violations) {
    console.log(v.impact, v.id, v.nodes.length);
    for (const n of v.nodes.slice(0, 5)) console.log("   ", n.target.join(" "), "|", (n.any[0]?.message ?? n.failureSummary ?? "").slice(0, 170));
  }
}
await b.close();

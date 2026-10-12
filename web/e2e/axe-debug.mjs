import { chromium } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
const BASE = process.env.BASE_URL ?? "http://127.0.0.1:8000";
const scheme = process.argv[2] ?? "dark";
const paths = (process.argv[3] ?? "/").split(",");
const b = await chromium.launch();
const ctx = await b.newContext({ colorScheme: scheme, viewport: { width: 1440, height: 900 } });
const p = await ctx.newPage();
await p.goto(BASE + "/login");
await p.fill("#email", "demo@securescan.dev"); await p.fill("#password", "demo-password-123"); await p.click("button[type=submit]");
await p.waitForSelector("text=Sign out");
for (const path of paths) {
  await p.goto(BASE + path); await p.waitForTimeout(1200);
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a","wcag2aa","wcag21a","wcag21aa"]).analyze();
  console.log("==", scheme, path);
  for (const v of r.violations) {
    console.log(v.impact, v.id, v.nodes.length);
    for (const n of v.nodes.slice(0, 6)) console.log("   ", n.target.join(" "), "|", (n.any[0]?.message ?? n.failureSummary ?? "").slice(0, 150));
  }
}
await b.close();

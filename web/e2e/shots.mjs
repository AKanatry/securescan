// Capture screenshots of the main screens against a running, seeded server (used for visual review and docs).
import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";

const BASE = process.env.BASE_URL ?? "http://127.0.0.1:8000";
const OUT = process.env.OUT ?? "../docs/screenshots";
mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch();
for (const scheme of ["dark", "light"]) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: scheme });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => console.log("PAGEERROR", e.message));
  page.on("console", (m) => m.type() === "error" && console.log("CONSOLE", m.text()));
  const shot = async (name) => {
    await page.waitForTimeout(700);
    await page.screenshot({ path: `${OUT}/${scheme}-${name}.png` });
    console.log("shot", scheme, name);
  };

  await page.goto(`${BASE}/login`);
  await shot("login");
  await page.fill("#email", "demo@securescan.dev");
  await page.fill("#password", "demo-password-123");
  await page.click("button[type=submit]");
  await page.waitForURL(`${BASE}/`);
  await page.waitForTimeout(900);
  await shot("dashboard");

  await page.goto(`${BASE}/projects`);
  await shot("projects");
  await page.click("text=vulnerable-flask-app");
  await page.waitForTimeout(500);
  await shot("project");
  await page.click("text=Latest findings");
  await page.waitForSelector(".finding-row");
  await shot("scan");
  await page.click(".finding-row >> nth=0");
  await page.waitForTimeout(500);
  await shot("finding-flow");
  await page.click("role=tab[name=/AI assistant/]");
  if (await page.locator("text=Explain with AI").count()) await page.click("text=Explain with AI");
  await page.waitForSelector(".ai-summary");
  await shot("finding-ai");

  await page.goto(`${BASE}/playground`);
  await page.waitForSelector(".play-item");
  await shot("playground");
  await page.goto(`${BASE}/rules`);
  await shot("rules");
  await ctx.close();
}
await browser.close();

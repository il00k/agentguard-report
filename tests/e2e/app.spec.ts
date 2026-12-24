import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import {
  BYOK_CHECKBOX_LABEL,
  BYOK_CLEAR_HELP,
  BYOK_DISCLAIMER,
  BYOK_HELPER_STEPS,
  BYOK_HELPER_TITLE,
  BYOK_LOCAL_BODY,
  BYOK_LOCAL_TITLE,
  byokConfirmMessage,
  byokCopy,
  byokRejectedNote,
} from "../../src/domain/byok.ts";
import { plainTitle } from "../../src/domain/fix-prompt.ts";

type Finding = {
  title: string;
  message: string;
  path: string;
  startLine: number;
  severity: string;
  engines: string[];
  owasp: { top10: string[]; llm: string[]; mcp: string[] };
};

type StoredReport = { findings: Finding[] };

const severities = ["all", "critical", "high", "medium", "low"] as const;

function tabLabel(severity: (typeof severities)[number]): string {
  if (severity === "all") {
    return "All";
  }
  return `${severity[0]?.toUpperCase() ?? ""}${severity.slice(1)}`;
}

function matching(
  findings: Finding[],
  filter: { severity: string; engine: string; owasp: string; query: string },
): Finding[] {
  return findings.filter((finding) => {
    if (filter.severity !== "all" && finding.severity !== filter.severity) {
      return false;
    }
    if (filter.engine !== "all" && !finding.engines.includes(filter.engine)) {
      return false;
    }
    if (filter.owasp !== "all") {
      const tags = [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp];
      if (!tags.includes(filter.owasp)) {
        return false;
      }
    }
    const query = filter.query.trim().toLowerCase();
    const haystack = `${plainTitle(finding)} ${finding.path} ${finding.message}`.toLowerCase();
    if (query.length > 0 && !haystack.includes(query)) {
      return false;
    }
    return true;
  });
}

async function storedReport(request: APIRequestContext): Promise<StoredReport> {
  const response = await request.get("/api/reports/.sample--planted-agent");
  expect(response.ok()).toBeTruthy();
  return (await response.json()) as StoredReport;
}

async function openSample(page: Page): Promise<void> {
  await page.goto("/");
  await page.getByRole("link", { name: "Open the sample report (fake example data)" }).click();
  await expect(page).toHaveURL(/\/report\/\.sample--planted-agent$/);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
}

const SESSION_REPORT = {
  id: "octocat--hello-world",
  source: { kind: "github", url: "https://github.com/octocat/Hello-World", owner: "octocat", repo: "hello-world" },
  scannedAt: "2026-12-19T00:00:00.000Z",
  risk: { label: "clean", counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
  engines: {},
  findings: [],
  omittedFindings: 0,
};

async function openSessionReport(page: Page): Promise<void> {
  const reportHtml = await (await page.request.get("/report/.sample--planted-agent")).text();
  await page.route("**/report/octocat--hello-world", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: reportHtml });
  });
  await page.route("**/api/reports/octocat--hello-world", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(SESSION_REPORT) });
  });
  await page.goto("/report/octocat--hello-world");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("octocat/hello-world");
}

const VISITOR_KEY = "xai-test-fixture-key-0001";

async function exerciseByok(page: Page): Promise<void> {
  const copy = byokCopy();
  await page.goto("/");
  const details = page.locator("#byok");
  await expect(details).toBeVisible();
  await expect(page.getByLabel("Grok Build / xAI API key")).toBeHidden();
  await details.locator("summary").click();
  await expect(page.locator("#hosted-auto-note")).toBeVisible();
  await expect(page.getByLabel("Challenge API key")).toBeHidden();
  await expect(page.getByLabel("Fix API key")).toBeHidden();
  await expect(page.locator("#challenge-provider")).toBeHidden();
  const field = page.getByLabel("Grok Build / xAI API key");
  await expect(field).toBeVisible();
  await expect(field).toHaveAttribute("type", "password");
  await expect(field).toHaveAttribute("autocomplete", "off");
  await expect(field).toHaveAttribute("spellcheck", "false");
  await expect(field).toHaveJSProperty("name", "");
  await expect(page.locator("#byok-how")).toHaveText(copy.how);
  await expect(page.locator("#byok-scope")).toHaveText(copy.scope);
  await expect(page.locator("#byok-wipe")).toHaveText(copy.wipe);
  await expect(page.locator("#byok-wipe")).not.toContainText("or logs.");
  await expect(page.getByText(BYOK_HELPER_TITLE)).toBeVisible();
  for (const step of BYOK_HELPER_STEPS) {
    await expect(page.locator("#byok-help")).toContainText(step);
  }
  await expect(page.getByLabel(BYOK_CHECKBOX_LABEL)).toBeVisible();
  await expect(page.locator("#byok-clear-help")).toHaveText(BYOK_CLEAR_HELP);
  await expect(page.locator("#byok-disclaimer")).toHaveText(BYOK_DISCLAIMER);
  await expect(page.locator("#byok-disclaimer")).not.toContainText("No warranty");
  await expect(page.locator("#byok-disclaimer")).not.toContainText("as is");
  await expect(page.locator("body")).not.toContainText("without warranties of any kind");
  await expect(page.getByText(BYOK_LOCAL_TITLE)).toBeVisible();
  await expect(page.getByText(BYOK_LOCAL_BODY)).toBeVisible();
  await expect(page.getByRole("link", { name: "Local-run instructions" })).toHaveAttribute(
    "href",
    "https://github.com/il00k/agentguard-report#run-it-yourself",
  );
  await field.fill(VISITOR_KEY);
  const clearRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/")) {
      clearRequests.push(request.url());
    }
  });
  await page.getByRole("button", { name: "Clear key" }).click();
  await expect(field).toHaveValue("");
  expect(clearRequests).toEqual([]);
  await field.fill(VISITOR_KEY);
  await page.getByLabel("GitHub repository URL").fill("https://example.com/owner/repo");
  await page.getByRole("button", { name: "Scan repository" }).click();
  await expect(page.getByRole("alert")).toHaveText(byokConfirmMessage());
  await expect(field).toHaveValue(VISITOR_KEY);
  await page.getByLabel(BYOK_CHECKBOX_LABEL).check();
  const requestPromise = page.waitForRequest((request) => request.url().includes("/api/scans"));
  const responsePromise = page.waitForResponse((item) => item.url().includes("/api/scans"));
  await page.getByLabel("GitHub repository URL").fill("https://example.com/owner/repo");
  await page.getByRole("button", { name: "Scan repository" }).click();
  const request = await requestPromise;
  expect(request.method()).toBe("POST");
  expect(request.url()).not.toContain(VISITOR_KEY);
  expect(request.url()).not.toContain("apiKey");
  expect(request.postData() ?? "").not.toContain(VISITOR_KEY);
  expect(request.headers()["x-agentguard-xai-key"]).toBe(VISITOR_KEY);
  expect(request.postData() ?? "").not.toContain("challengeProvider");
  expect(request.postData() ?? "").not.toContain("remediationTarget");
  const response = await responsePromise;
  expect(await response.text()).not.toContain(VISITOR_KEY);
  await expect(page.getByRole("alert")).toHaveText("Only https://github.com/owner/repo is accepted.");
  await expect(field).toHaveValue("");
  const stored: unknown = await page.evaluate(
    "JSON.stringify(localStorage) + '\\n' + JSON.stringify(sessionStorage) + '\\n' + document.cookie",
  );
  expect(String(stored)).not.toContain(VISITOR_KEY);
  await noOverflow(page);
}

async function noOverflow(page: Page): Promise<void> {
  const fits: unknown = await page.evaluate(
    "document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1",
  );
  expect(fits).toBe(true);
}

async function filterFieldFits(page: Page): Promise<{ text: string; width: number; needed: number }[]> {
  const fields: unknown = await page.evaluate(`(() => {
    return [...document.querySelectorAll(".controls select, .controls input[type='search']")].map((field) => {
      const style = getComputedStyle(field);
      const canvas = document.createElement("canvas");
      const context = canvas.getContext("2d");
      const text = field instanceof HTMLSelectElement
        ? (field.options[field.selectedIndex]?.text ?? "")
        : (field.getAttribute("placeholder") ?? "");
      if (!context) {
        return { text, width: field.clientWidth, needed: field.clientWidth + 1 };
      }
      context.font = style.fontWeight + " " + style.fontSize + " " + style.fontFamily;
      const pad = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
      const arrow = field instanceof HTMLSelectElement ? 28 : 8;
      return {
        text,
        width: field.clientWidth,
        needed: Math.ceil(context.measureText(text).width + pad + arrow),
      };
    });
  })()`);
  if (!Array.isArray(fields)) {
    throw new Error("Filter fields were not measured.");
  }
  return fields as { text: string; width: number; needed: number }[];
}

async function assertFilterLabelsFit(page: Page): Promise<void> {
  const fields = await filterFieldFits(page);
  expect(fields.map((field) => field.text)).toEqual([
    "All engines",
    "All signals",
    "All OWASP",
    "Search findings",
    "Open findings",
  ]);
  for (const field of fields) {
    expect(field.width, `${field.text} is ${String(field.width)}px and needs ${String(field.needed)}px`).toBeGreaterThanOrEqual(field.needed);
  }
  await page.getByLabel("Review").selectOption("dismissed");
  const dismissed = (await filterFieldFits(page)).find((field) => field.text === "Dismissed findings");
  expect(dismissed).toBeTruthy();
  expect(dismissed?.width ?? 0).toBeGreaterThanOrEqual(dismissed?.needed ?? 1);
  await page.getByLabel("Review").selectOption("open");
}

test.describe("desktop", () => {
  test.use({ viewport: { width: 1280, height: 800 } });

  test("landing explains the scan and rejects a non-GitHub URL", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Audit a repository before you open it." })).toBeVisible();
    await expect(page.getByText("Paste a public GitHub URL.")).toBeVisible();
    await expect(page.getByLabel("GitHub repository URL")).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan repository" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Clear", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "How AgentGuard works" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "What a scan checks" })).toBeVisible();
    await expect(page.locator("#byok")).toBeVisible();
    const byokBox = await page.locator("#byok").boundingBox();
    const howBox = await page.locator("#how").boundingBox();
    expect(byokBox).not.toBeNull();
    expect(howBox).not.toBeNull();
    expect((byokBox?.y ?? 0) < (howBox?.y ?? 0)).toBe(true);
    await page.getByLabel("GitHub repository URL").fill("https://example.com/owner/repo");
    await page.getByRole("button", { name: "Scan repository" }).click();
    await expect(page.getByRole("alert")).toHaveText("Only https://github.com/owner/repo is accepted.");
    await expect(page).toHaveURL("/");
    const clearRequest = page.waitForRequest((request) => request.url().includes("/api/session") && request.method() === "DELETE");
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    await clearRequest;
    await expect(page.getByLabel("GitHub repository URL")).toHaveValue("");
    await expect(page.getByRole("alert")).toHaveText("");
  });

  test("landing Clear reports a failed session delete", async ({ page }) => {
    await page.goto("/");
    await page.route("**/api/session", async (route) => {
      if (route.request().method() === "DELETE") {
        await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "failed" }) });
        return;
      }
      await route.continue();
    });
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("The session report could not be deleted.");
  });

  test("a late Clear failure does not replace a later scan error", async ({ page }) => {
    await page.goto("/");
    await page.route("**/api/session", async (route) => {
      if (route.request().method() === "DELETE") {
        await new Promise((resolve) => setTimeout(resolve, 800));
        await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "failed" }) });
        return;
      }
      await route.continue();
    });
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    await page.getByLabel("GitHub repository URL").fill("https://example.com/owner/repo");
    await page.getByRole("button", { name: "Scan repository" }).click();
    await expect(page.getByRole("alert")).toHaveText("Only https://github.com/owner/repo is accepted.");
    await page.waitForTimeout(1000);
    await expect(page.getByRole("alert")).toHaveText("Only https://github.com/owner/repo is accepted.");
  });

  test("the sample link opens the planted report", async ({ page }) => {
    await openSample(page);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("synthetic-example");
    await expect(page.getByText("This sample uses fake synthetic example data for demonstration. It is not a scan of a real repository.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Clear", exact: true })).toHaveCount(0);
  });

  test("report Clear keeps the report when the session delete fails", async ({ page }) => {
    const report = SESSION_REPORT;
    const samplePage = await page.request.get("/report/.sample--planted-agent");
    expect(samplePage.ok()).toBeTruthy();
    const reportHtml = await samplePage.text();
    let allowDelete = false;
    await page.route("**/api/scans", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(report),
      });
    });
    await page.route("**/report/octocat--hello-world", async (route) => {
      await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: reportHtml });
    });
    await page.route("**/api/reports/octocat--hello-world", async (route) => {
      if (route.request().method() === "DELETE") {
        await route.fulfill({
          status: allowDelete ? 200 : 500,
          contentType: "application/json",
          body: JSON.stringify(allowDelete ? { ok: true } : { error: "failed" }),
        });
        return;
      }
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(report) });
    });
    await page.goto("/");
    await page.getByLabel("GitHub repository URL").fill("https://github.com/octocat/Hello-World");
    await page.getByRole("button", { name: "Scan repository" }).click();
    await expect(page).toHaveURL(/\/report\/octocat--hello-world$/);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("octocat/hello-world");
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("The session report could not be deleted.");
    await expect(page).toHaveURL(/\/report\/octocat--hello-world$/);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("octocat/hello-world");
    allowDelete = true;
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    await expect(page).toHaveURL("/");
  });

  test("filters change the visible finding count", async ({ page, request }) => {
    const report = await storedReport(request);
    expect(report.findings.length).toBeGreaterThan(0);
    await openSample(page);

    for (const severity of severities) {
      const expected = matching(report.findings, { severity, engine: "all", owasp: "all", query: "" }).length;
      await page.getByRole("button", { name: `${tabLabel(severity)} ${String(expected)}`, exact: true }).click();
      await expect(page.locator("article.finding")).toHaveCount(expected);
    }

    await page.getByRole("button", { name: /^All / }).click();
    const engine = report.findings.find((finding) => finding.engines[0] !== undefined)?.engines[0];
    expect(engine).toBeTruthy();
    await page.getByLabel("Engine").selectOption(engine ?? "");
    const byEngine = matching(report.findings, { severity: "all", engine: engine ?? "", owasp: "all", query: "" }).length;
    await expect(page.getByRole("button", { name: `All ${String(byEngine)}`, exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator("article.finding")).toHaveCount(byEngine);

    await page.getByLabel("Engine").selectOption("all");
    const tag = report.findings.flatMap((finding) => [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp])[0];
    expect(tag).toBeTruthy();
    await page.getByLabel("OWASP").selectOption(tag ?? "");
    const byTag = matching(report.findings, { severity: "all", engine: "all", owasp: tag ?? "", query: "" }).length;
    await expect(page.locator("article.finding")).toHaveCount(byTag);

    await page.getByLabel("OWASP").selectOption("all");
    const query = report.findings[0]?.path ?? "";
    expect(query.length).toBeGreaterThan(0);
    await page.getByLabel("Search findings").fill(query);
    const byQuery = matching(report.findings, { severity: "all", engine: "all", owasp: "all", query }).length;
    await expect(page.getByRole("button", { name: `All ${String(byQuery)}`, exact: true })).toBeVisible();
    await expect(page.locator("article.finding")).toHaveCount(byQuery);
  });

  test("a finding shows its fix prompt, copy state, and source", async ({ page }) => {
    await openSample(page);
    const card = page.locator("article.finding").first();
    const path = await card.locator(".path").innerText();
    await card.getByRole("button", { name: "Preview prompt" }).click();
    const prompt = card.locator("pre.prompt");
    await expect(prompt).toBeVisible();
    await expect(prompt).toContainText(`File: ${path.split(":")[0] ?? ""}`);
    await expect(prompt).toContainText("OWASP:");
    await expect(prompt).toContainText("regression test");
    await card.getByRole("button", { name: "Copy fix prompt" }).click();
    await expect(card.getByRole("button", { name: "Copied" })).toBeVisible();
    const source = card.locator("details").last();
    await source.getByText("Source", { exact: true }).click();
    await expect(source).toContainText("·");
  });

  test("the report copies every fix and exports JSON, SARIF, and PDF", async ({ page }) => {
    await openSample(page);
    await page.getByRole("button", { name: "Copy all fixes as agent prompt" }).click();
    await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
    const jsonHref = await page.getByRole("link", { name: "JSON", exact: true }).getAttribute("href");
    const sarifHref = await page.getByRole("link", { name: "SARIF", exact: true }).getAttribute("href");
    const pdfHref = await page.getByRole("link", { name: "Download PDF", exact: true }).getAttribute("href");
    expect(pdfHref).toBe("/api/reports/.sample--planted-agent/export.pdf");
    const pdf = await page.request.get(pdfHref ?? "");
    expect(pdf.ok()).toBeTruthy();
    expect(pdf.headers()["content-type"]).toBe("application/pdf");
    expect(pdf.headers()["content-disposition"]).toMatch(/^attachment; filename="[A-Za-z0-9._-]+\.pdf"$/);
    expect((await pdf.body()).subarray(0, 5).toString("latin1")).toBe("%PDF-");
    expect(jsonHref).toBeTruthy();
    expect(sarifHref).toBeTruthy();
    const json = await page.request.get(jsonHref ?? "");
    expect(json.ok()).toBeTruthy();
    const report = (await json.json()) as StoredReport;
    expect(report.findings.length).toBeGreaterThan(0);
    const sarif = await page.request.get(sarifHref ?? "");
    expect(sarif.ok()).toBeTruthy();
    const body = (await sarif.json()) as { version?: string; runs?: unknown[] };
    expect(body.version).toBe("2.1.0");
    expect(body.runs?.length).toBeGreaterThan(0);
  });

  test("challenge verdicts stay beside the finding and Confirm or Dismiss is reversible", async ({ page }) => {
    await page.route("**/api/reports/.sample--planted-agent", async (route) => {
      const response = await route.fetch();
      const body = (await response.json()) as {
        findings: Array<Record<string, unknown>>;
        challenge?: unknown;
      };
      const first = body.findings[0];
      if (first) {
        first.challenge = {
          verdict: "likely_false_positive",
          confidence: "high",
          evidence: [{ path: String(first.path ?? "src/agent.ts"), line: Number(first.startLine ?? 1), quote: "fixture helper" }],
          rationale: "The snippet is a planted test helper, not a live secret.",
          model: "gpt-6.2-sol",
        };
      }
      body.challenge = { provider: "openai", model: "gpt-6.2-sol", outcome: "ok", detail: "Challenge pass: gpt-6.2-sol (ok). Original scanner findings stay visible." };
      await route.fulfill({ response, json: body });
    });
    await openSample(page);
    const card = page.locator("article.finding").first();
    await expect(card.getByText("Likely false positive")).toBeVisible();
    await expect(card.getByText("high confidence · gpt-6.2-sol")).toBeVisible();
    await expect(card.getByText("The snippet is a planted test helper, not a live secret.")).toBeVisible();
    await expect(card.locator(".scanner-finding")).toBeVisible();
    const openBefore = await page.locator("article.finding").count();
    expect(openBefore).toBeGreaterThan(0);
    await card.getByRole("button", { name: "Confirm" }).click();
    await expect(page.getByText(/1 confirmed/)).toBeVisible();
    await page.locator("article.finding").first().getByRole("button", { name: "Dismiss" }).click();
    await expect(page.locator("article.finding")).toHaveCount(openBefore - 1);
    await page.getByLabel("Review").selectOption("dismissed");
    await expect(page.locator("article.finding")).toHaveCount(1);
    await expect(page.getByRole("button", { name: "Restore" })).toBeVisible();
    await page.getByRole("button", { name: "Restore" }).click();
    await page.getByLabel("Review").selectOption("open");
    await expect(page.locator("article.finding")).toHaveCount(openBefore);
  });

  test("bring your own key stays masked, unstored, and out of the URL", async ({ page }) => {
    await exerciseByok(page);
    await page.goto("/");
    await page.evaluate(`sessionStorage.setItem("agentguard-grok-note", ${JSON.stringify(byokRejectedNote())})`);
    await page.getByRole("link", { name: "Open the sample report (fake example data)" }).click();
    await expect(page.getByText(byokRejectedNote())).toBeVisible();
    await expect.poll(() => page.evaluate("sessionStorage.getItem('agentguard-grok-note')")).toBeNull();
    await page.goto("/");
    await page.evaluate(`sessionStorage.setItem("agentguard-grok-note", ${JSON.stringify(VISITOR_KEY)})`);
    await page.getByRole("link", { name: "Open the sample report (fake example data)" }).click();
    await expect(page.getByText(VISITOR_KEY)).toHaveCount(0);
    await expect.poll(() => page.evaluate("sessionStorage.getItem('agentguard-grok-note')")).toBeNull();
  });

  test("feature cards expand by click and keyboard, and the scan flow stays in order", async ({ page }) => {
    await page.goto("/");
    const cards = page.locator("details.feature-card");
    await expect(cards).toHaveCount(4);
    await expect(page.locator("#feature-byok-paths")).toHaveJSProperty("open", false);
    await expect(page.getByText("Hosted mode.")).toBeHidden();
    await page.locator("#feature-byok-paths summary").click();
    await expect(page.locator("#feature-byok-paths")).toHaveJSProperty("open", true);
    await expect(page.getByText("Hosted mode.")).toBeVisible();
    await expect(page.getByText("Self-hosted Docker mode.")).toBeVisible();
    await page.locator("#feature-stack summary").focus();
    await page.keyboard.press("Enter");
    await expect(page.locator("#feature-stack")).toHaveJSProperty("open", true);
    await expect(page.getByText("The challenge pass is advisory.")).toBeVisible();
    await page.locator("#feature-switching summary").focus();
    await page.keyboard.press(" ");
    await expect(page.locator("#feature-switching")).toHaveJSProperty("open", true);
    await expect(page.locator("#feature-switching")).toContainText("leave model selection on Auto");
    await page.locator("#feature-checks summary").click();
    await expect(page.getByText("cfgaudit reads agent configs and skills.")).toBeVisible();
    await page.locator("#feature-byok-paths summary").click();
    await expect(page.locator("#feature-byok-paths")).toHaveJSProperty("open", false);
    const steps = page.locator("#scan-flow .scan-flow > li");
    await expect(steps).toHaveCount(4);
    await expect(steps.nth(0)).toContainText("6 static engines");
    await expect(steps.nth(1)).toContainText("Unified SARIF 2.1.0");
    await expect(steps.nth(2)).toContainText("Advisory challenge-agent pass");
    await expect(steps.nth(3)).toContainText("Fix-and-review loop");
    const tops = await steps.evaluateAll((nodes) => nodes.map((node) => Math.round(node.getBoundingClientRect().top)));
    expect(Math.max(...tops) - Math.min(...tops)).toBeLessThanOrEqual(4);
    await noOverflow(page);
  });

  test("the page stays inside the viewport and the action row is one line", async ({ page }) => {
    await page.goto("/");
    await noOverflow(page);
    await openSample(page);
    await noOverflow(page);
    const tops = await page.locator(".action-tools").locator("button, a").evaluateAll((nodes) => {
      return nodes.map((node) => Math.round(node.getBoundingClientRect().top));
    });
    expect(tops.length).toBe(5);
    expect(new Set(tops).size).toBe(1);
  });

  test("report filters use two rows and keep every label unclipped", async ({ page }) => {
    await openSample(page);
    await noOverflow(page);
    const tabs = await page.locator(".controls .tabs").boundingBox();
    const engine = await page.getByLabel("Engine").boundingBox();
    const signal = await page.getByLabel("Signal tier").boundingBox();
    const owasp = await page.getByLabel("OWASP").boundingBox();
    const search = await page.getByLabel("Search findings").boundingBox();
    const review = await page.getByLabel("Review").boundingBox();
    expect(tabs).not.toBeNull();
    expect(engine).not.toBeNull();
    expect(signal).not.toBeNull();
    expect(owasp).not.toBeNull();
    expect(search).not.toBeNull();
    expect(review).not.toBeNull();
    expect(engine?.y ?? 0).toBeGreaterThan((tabs?.y ?? 0) + (tabs?.height ?? 0) - 1);
    await assertFilterLabelsFit(page);
  });
});

test.describe("tablet", () => {
  test.use({ viewport: { width: 768, height: 1024 } });

  test("filters stay reachable", async ({ page }) => {
    await openSample(page);
    await noOverflow(page);
    const search = page.getByLabel("Search findings");
    await expect(search).toBeVisible();
    const box = await search.boundingBox();
    expect(box).not.toBeNull();
    expect(box?.width ?? 0).toBeGreaterThan(80);
    expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(768);
  });

  test("a session report's action row wraps inside a narrow tablet", async ({ page }) => {
    await page.setViewportSize({ width: 730, height: 1024 });
    await openSessionReport(page);
    await expect(page.getByRole("button", { name: "Clear", exact: true })).toBeVisible();
    await noOverflow(page);
    const rights = await page.locator(".action-tools").locator("button, a").evaluateAll((nodes) => {
      return nodes.map((node) => Math.round(node.getBoundingClientRect().right));
    });
    expect(rights.length).toBe(6);
    expect(Math.max(...rights)).toBeLessThanOrEqual(730);
  });

  test("the scan flow stacks on a tablet without overflow", async ({ page }) => {
    await page.goto("/");
    await noOverflow(page);
    const steps = page.locator("#scan-flow .scan-flow > li");
    await expect(steps).toHaveCount(4);
    const tops = await steps.evaluateAll((nodes) => nodes.map((node) => Math.round(node.getBoundingClientRect().top)));
    expect(tops[1] ?? 0).toBeGreaterThan(tops[0] ?? 0);
    expect(tops[2] ?? 0).toBeGreaterThan(tops[1] ?? 0);
    expect(tops[3] ?? 0).toBeGreaterThan(tops[2] ?? 0);
    await page.locator("#feature-stack summary").click();
    await expect(page.getByText("The challenge pass is advisory.")).toBeVisible();
  });
});

test.describe("mobile", () => {
  test.use({ viewport: { width: 390, height: 844 } });

  test("landing and report stay inside the viewport", async ({ page }) => {
    await page.goto("/");
    await noOverflow(page);
    await openSample(page);
    await noOverflow(page);
    await expect(page.getByRole("button", { name: "Copy all fixes as agent prompt" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Share link" })).toBeVisible();
    const pdf = page.getByRole("link", { name: "Download PDF", exact: true });
    await expect(pdf).toBeVisible();
    const pdfBox = await pdf.boundingBox();
    expect((pdfBox?.x ?? 0) + (pdfBox?.width ?? 0)).toBeLessThanOrEqual(390);
    await assertFilterLabelsFit(page);
    for (const label of ["Engine", "Signal tier", "OWASP", "Search findings", "Review"]) {
      const box = await page.getByLabel(label).boundingBox();
      expect(box).not.toBeNull();
      expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(390);
    }
  });

  test("feature cards and the scan flow stay usable on a phone", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("#byok")).toBeVisible();
    const byokBox = await page.locator("#byok").boundingBox();
    const howBox = await page.locator("#how").boundingBox();
    expect((byokBox?.y ?? 0) < (howBox?.y ?? 0)).toBe(true);
    await page.locator("#feature-byok-paths summary").click();
    await expect(page.getByText("Hosted mode.")).toBeVisible();
    await page.locator("#feature-checks summary").click();
    await expect(page.getByText("shellcheck checks shell scripts.")).toBeVisible();
    const steps = page.locator("#scan-flow .scan-flow > li");
    await expect(steps).toHaveCount(4);
    const boxes = await steps.evaluateAll((nodes) =>
      nodes.map((node) => {
        const box = node.getBoundingClientRect();
        return { top: Math.round(box.top), right: Math.round(box.right), width: Math.round(box.width) };
      }),
    );
    expect(boxes[1]?.top ?? 0).toBeGreaterThan(boxes[0]?.top ?? 0);
    expect(boxes[2]?.top ?? 0).toBeGreaterThan(boxes[1]?.top ?? 0);
    expect(boxes[3]?.top ?? 0).toBeGreaterThan(boxes[2]?.top ?? 0);
    for (const box of boxes) {
      expect(box.right).toBeLessThanOrEqual(390);
      expect(box.width).toBeGreaterThan(200);
    }
    await noOverflow(page);
  });

  test("bring your own key fits the mobile scan form", async ({ page }) => {
    await exerciseByok(page);
  });

  test("self-hosted health reveals model ID fields", async ({ page }) => {
    await page.route("**/api/health", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          demoEnabled: true,
          selfHosted: true,
          models: { grok: "grok-4.7", challengeProvider: "openai", challengeModel: "gpt-6.2-sol", fixModel: "claude-opus-5-5" },
        }),
      });
    });
    await page.goto("/");
    await page.locator("#byok summary").click();
    await expect(page.getByLabel("Grok model ID")).toBeVisible();
    await expect(page.getByLabel("Challenge model ID")).toBeVisible();
    await expect(page.getByLabel("Fix model ID")).toBeVisible();
    await expect(page.getByLabel("Challenge API key")).toBeVisible();
    await page.getByLabel("Challenge model ID").fill("future-challenge-model");
    await expect(page.getByLabel("Challenge model ID")).toHaveValue("future-challenge-model");
    await page.getByLabel("Challenge provider").selectOption("gemini");
    await expect(page.getByLabel("Challenge model ID")).toHaveValue("future-challenge-model");
    await page.getByLabel("Challenge model ID").fill("gpt-6.2-sol");
    await page.getByLabel("Challenge provider").selectOption("openai");
    await page.getByLabel("Challenge provider").selectOption("gemini");
    await expect(page.getByLabel("Challenge model ID")).toHaveValue("gemini-4-neon");
  });

  test("self-hosted health default provider updates the model on switch", async ({ page }) => {
    await page.route("**/api/health", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          demoEnabled: true,
          selfHosted: true,
          models: { grok: "grok-4.7", challengeProvider: "gemini", challengeModel: "gemini-4-neon", fixModel: "claude-opus-5-5" },
        }),
      });
    });
    await page.goto("/");
    await page.locator("#byok summary").click();
    await expect(page.getByLabel("Challenge provider")).toHaveValue("gemini");
    await expect(page.getByLabel("Challenge model ID")).toHaveValue("gemini-4-neon");
    await page.getByLabel("Challenge provider").selectOption("openai");
    await expect(page.getByLabel("Challenge model ID")).toHaveValue("gpt-6.2-sol");
    await page.getByLabel("Challenge model ID").fill("future-challenge-model");
    await page.getByLabel("Challenge provider").selectOption("xai");
    await expect(page.getByLabel("Challenge model ID")).toHaveValue("future-challenge-model");
  });

  test("hosted landing keeps the local Grok CLI hint hidden", async ({ page }) => {
    await page.goto("/");
    await page.locator("#byok summary").click();
    await expect(page.locator("#grok-cli-status")).toBeHidden();
  });

  test("self-hosted Grok CLI health shows the local subscription hint", async ({ page }) => {
    await page.route("**/api/health", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ok: true,
          demoEnabled: true,
          selfHosted: true,
          grokCli: { enabled: true, available: true, authenticated: true },
          models: { grok: "grok-4.7", challengeProvider: "xai", challengeModel: "grok-4.7", fixModel: "claude-opus-5-5" },
        }),
      });
    });
    await page.goto("/");
    await page.locator("#byok summary").click();
    await expect(page.locator("#grok-cli-status")).toHaveText("Local Grok CLI subscription auth is active (signed in).");
  });

  test("a partial challenge pass shows one banner and no ok status", async ({ page }) => {
    const reportHtml = await (await page.request.get("/report/.sample--planted-agent")).text();
    await page.route("**/report/octocat--hello-world", async (route) => {
      await route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: reportHtml });
    });
    await page.route("**/api/reports/octocat--hello-world", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ...SESSION_REPORT,
          challenge: {
            provider: "openai",
            model: "gpt-6.2-sol",
            outcome: "partial",
            reviewed: 1,
            total: 3,
            detail: "The AI challenge pass reviewed 1 of 3 findings. The rest were not verified or cleared.",
          },
        }),
      });
    });
    await page.goto("/report/octocat--hello-world");
    await expect(page.locator(".challenge-banner")).toHaveCount(1);
    await expect(page.locator("body")).not.toContainText("(ok)");
  });
});

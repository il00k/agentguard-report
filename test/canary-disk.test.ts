import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { Server } from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { BYOK_HEADER, byokRejectedNote } from "../src/domain/byok.ts";
import { redactText } from "../src/boundary/redact.ts";
import { readSnippet } from "../src/boundary/snippet.ts";
import { challengeFindings } from "../src/domain/challenge.ts";
import { explainFindings, type ExplainInput } from "../src/domain/explain.ts";
import { reportToPdf } from "../src/domain/pdf-export.ts";
import { reportToSarif } from "../src/domain/sarif-export.ts";
import { reportIdFor, type Report } from "../src/domain/model.ts";
import { createApp, resetInflight, type AppDeps } from "../src/http/server.ts";
import { packageRoot } from "../src/paths.ts";
import { openStore } from "../src/store/reports.ts";

const CANARY = "xai-FAKEKEYTESTCANARY0001";
const REPO_URL = "https://github.com/octocat/hello-world";
const SCAN_BODY = JSON.stringify({ url: REPO_URL, byokRiskAccepted: true });
const ROOT = packageRoot();

function listen(server: Server): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address && typeof address === "object") {
        resolve(address.port);
      }
    });
  });
}

function walkFiles(dir: string, found: string[]): void {
  if (!fs.existsSync(dir)) {
    return;
  }
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, found);
    } else if (entry.isFile()) {
      found.push(full);
    }
  }
}

function filesContaining(roots: string[], secret: string): string[] {
  const hits: string[] = [];
  const needle = Buffer.from(secret);
  for (const root of roots) {
    const files: string[] = [];
    if (fs.existsSync(root) && fs.statSync(root).isFile()) {
      files.push(root);
    } else {
      walkFiles(root, files);
    }
    for (const file of files) {
      try {
        if (fs.readFileSync(file).includes(needle)) {
          hits.push(file);
        }
      } catch {
        // Unreadable files are reported by omission; the test still fails on readable hits.
      }
    }
  }
  return hits;
}

function agentguardTemps(): string[] {
  return fs
    .readdirSync(os.tmpdir())
    .filter((name) => name.startsWith("agentguard-"))
    .map((name) => path.join(os.tmpdir(), name));
}

function finding(): ExplainInput {
  return {
    id: "one",
    title: "eval",
    message: "eval runs a string",
    path: "src/handler.py",
    startLine: 4,
    severity: "high",
    rules: ["agentguard.python-eval"],
    owasp: {
      top10: ["A03:2021 Injection"],
      llm: ["LLM05:2025 Improper Output Handling"],
      mcp: ["MCP05:2025 Command Injection & Execution"],
    },
    fixHint: "Use json.loads.",
    snippet: "eval(user_code)",
  };
}

function sampleReport(): Report {
  const id = reportIdFor("octocat", "hello-world");
  assert.ok(id);
  return {
    version: 1,
    id,
    source: { kind: "github", url: REPO_URL, owner: "octocat", repo: "hello-world" },
    commitSha: null,
    scannedAt: "2026-12-18T00:00:00.000Z",
    risk: { score: 25, label: "medium", counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
    engines: {
      cfgaudit: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      zizmor: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      actionlint: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      opengrep: { state: "ok", detail: "opengrep", durationMs: 10, findingCount: 1 },
      trivy: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      shellcheck: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
    },
    findings: [
      {
        id: "one",
        engines: ["opengrep"],
        rules: ["agentguard.python-eval"],
        title: "eval",
        message: "eval runs a string",
        severity: "high",
        path: "src/handler.py",
        startLine: 4,
        endLine: 4,
        snippet: "eval(user_code)",
        owasp: {
          top10: ["A03:2021 Injection"],
          llm: ["LLM05:2025 Improper Output Handling"],
          mcp: ["MCP05:2025 Command Injection & Execution"],
        },
        explanation: { source: "fallback", impact: "Impact in src/handler.py at line 4.", fix: "Remove eval." },
        signal: "high-signal",
      },
    ],
    omittedFindings: 0,
  };
}

function grokOk(): typeof fetch {
  return async () =>
    Response.json({
      choices: [{ message: { content: JSON.stringify({ items: [{ id: "one", impact: "Impact.", fix: "Fix." }] }) } }],
    });
}

test("a planted generic password never appears in model requests or report exports", async () => {
  const password = "planted-generic-password-9f3a";
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-secret-"));
  fs.writeFileSync(path.join(repo, "settings.py"), `password = "${password}"\n`);
  const snippet = readSnippet(repo, "settings.py", 1, 1);
  assert.equal(snippet.includes(password), false);
  const seen: string[] = [];
  const input = { ...finding(), snippet, message: `password = "${password}"`, path: "settings.py", startLine: 1 };
  await explainFindings([input], {}, async (_url, init) => {
    seen.push(String(init?.body ?? ""));
    return Response.json({ choices: [{ message: { content: JSON.stringify({ items: [{ id: "one", impact: "Impact.", fix: "Fix." }] }) } }] });
  }, { byok: true, apiKey: "explain-key-0001", timeoutMs: 5_000, maxCalls: 1 });
  await challengeFindings([{
    id: "one",
    engines: ["opengrep"],
    rules: ["agentguard.python-eval"],
    title: "secret",
    message: input.message,
    severity: "high",
    path: "settings.py",
    startLine: 1,
    endLine: 1,
    snippet,
    owasp: input.owasp,
    explanation: { source: "fallback", impact: "Impact.", fix: "Fix." },
    signal: "high-signal",
  }], async (_url, init) => {
    seen.push(String(init?.body ?? ""));
    return Response.json({ choices: [{ message: { content: "{\"verdicts\":[]}" } }] });
  }, { apiKey: "challenge-key-0001", provider: "openai" });
  const report: Report = {
    version: 1,
    id: reportIdFor("octocat", "hello-world") ?? (() => { throw new Error("report id"); })(),
    source: { kind: "github", url: REPO_URL, owner: "octocat", repo: "hello-world" },
    commitSha: null,
    scannedAt: "2026-12-17T00:00:00.000Z",
    risk: { score: 10, label: "high", counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
    engines: {
      cfgaudit: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      zizmor: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      actionlint: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      opengrep: { state: "ok", detail: "opengrep", durationMs: 1, findingCount: 1 },
      trivy: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
      shellcheck: { state: "skipped", detail: "missing", durationMs: 0, findingCount: 0 },
    },
    findings: [{
      id: "one",
      engines: ["opengrep"],
      rules: ["agentguard.python-eval"],
      title: "secret",
      message: redactText(input.message),
      severity: "high",
      path: "settings.py",
      startLine: 1,
      endLine: 1,
      snippet,
      owasp: input.owasp,
      explanation: { source: "fallback", impact: "Impact.", fix: "Fix." },
      signal: "high-signal",
    }],
    omittedFindings: 0,
  };
  const pdf = await reportToPdf(report);
  const exported = [JSON.stringify(report), JSON.stringify(reportToSarif(report)), pdf.toString("latin1"), ...seen];
  for (const body of exported) {
    assert.equal(body.includes(password), false);
  }
  fs.rmSync(repo, { recursive: true, force: true });
});

test("a canary key is absent from disk, logs, responses, and HTML after success, 401, timeout, and disconnect", { timeout: 60_000 }, async () => {
  resetInflight();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-canary-"));
  const dataDir = path.join(dir, "data");
  fs.mkdirSync(dataDir);
  const store = openStore();
  const logs: string[] = [];
  const original = process.stderr.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    logs.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return original.call(process.stderr, chunk);
  }) as typeof process.stderr.write;

  const responses: string[] = [];
  let mode: "ok" | "unauthorized" | "timeout" = "ok";
  const fetchImpl: typeof fetch = async (url, init) => {
    if (mode === "unauthorized") {
      return Response.json({ error: CANARY }, { status: 401 });
    }
    if (mode === "timeout") {
      return new Promise((_resolve, reject) => {
        const signal = init?.signal;
        const fail = () => reject(Object.assign(new Error(`timeout ${CANARY}`), { name: "AbortError" }));
        if (signal?.aborted) {
          fail();
          return;
        }
        signal?.addEventListener("abort", fail, { once: true });
      });
    }
    return grokOk()(url, init);
  };

  const deps: AppDeps = {
    store,
    rulesDir: path.join(ROOT, "rules"),
    trivyCacheDir: path.join(dir, "trivy"),
    webDir: path.join(ROOT, "web"),
    fetchImpl,
    executeScan: async (execution) => {
      const work = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-canary-work-"));
      try {
        fs.writeFileSync(path.join(work, "scan.txt"), "scan work without the visitor key\n");
        const explained = await explainFindings([finding()], {}, execution.deps.fetchImpl ?? fetch, {
          byok: true,
          apiKey: execution.byok?.read(),
          timeoutMs: 20_000,
          maxCalls: 1,
          signal: execution.signal,
        });
        execution.onGrok?.(explained.use);
        const report = sampleReport();
        const explanation = explained.byId.get("one");
        if (report.findings[0] && explanation) {
          report.findings[0].explanation = explanation;
        }
        return report;
      } finally {
        fs.rmSync(work, { recursive: true, force: true });
      }
    },
  };
  const server = createApp(deps);
  const port = await listen(server);
  const tempsBefore = new Set(agentguardTemps());

  try {
    mode = "ok";
    const success = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: CANARY },
      body: SCAN_BODY,
    });
    const successText = await success.text();
    responses.push(successText, JSON.stringify([...success.headers.entries()]));
    assert.equal(success.status, 200);
    const successBody = JSON.parse(successText) as { id?: string };
    assert.equal(typeof successBody.id, "string");

    mode = "unauthorized";
    const rejected = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: CANARY },
      body: SCAN_BODY,
    });
    const rejectedText = await rejected.text();
    responses.push(rejectedText, JSON.stringify([...rejected.headers.entries()]));
    assert.equal(rejected.status, 200);
    assert.equal(rejectedText.includes(byokRejectedNote()), true);

    mode = "timeout";
    deps.byokRunTimeoutMs = 1_500;
    const timed = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: CANARY },
      body: SCAN_BODY,
    });
    const timedText = await timed.text();
    responses.push(timedText, JSON.stringify([...timed.headers.entries()]));
    assert.equal(timed.status, 408);

    mode = "timeout";
    const disconnectBody = SCAN_BODY;
    await new Promise<void>((resolve, reject) => {
      const request = http.request({
        host: "127.0.0.1",
        port,
        path: "/api/scans",
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(disconnectBody),
          [BYOK_HEADER]: CANARY,
        },
      });
      request.on("error", () => resolve());
      request.on("close", () => resolve());
      request.end(disconnectBody);
      setTimeout(() => {
        request.destroy();
      }, 250);
      setTimeout(() => reject(new Error("disconnect did not finish")), 10_000);
    });
    await new Promise((resolve) => setTimeout(resolve, 500));

    const landing = await fetch(`http://127.0.0.1:${String(port)}/`);
    const landingHtml = await landing.text();
    responses.push(landingHtml, JSON.stringify([...landing.headers.entries()]));
    if (typeof successBody.id === "string") {
      const cookies = typeof success.headers.getSetCookie === "function" ? success.headers.getSetCookie() : [];
      const cookie = cookies.find((item) => item.startsWith("agentguard_session="))?.split(";")[0];
      assert.ok(cookie);
      const reportPage = await fetch(`http://127.0.0.1:${String(port)}/report/${successBody.id}`, {
        headers: { cookie },
      });
      responses.push(await reportPage.text());
      const stored = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${successBody.id}`, {
        headers: { cookie },
      });
      assert.equal(stored.status, 200);
      responses.push(await stored.text(), JSON.stringify([...stored.headers.entries()]));
    }
    const clientJs = await fetch(`http://127.0.0.1:${String(port)}/assets/client.js`);
    responses.push(await clientJs.text());

    store.close();
    assert.equal(fs.existsSync(path.join(dataDir, "reports.db")), false);
    assert.equal(fs.existsSync(path.join(dataDir, "reports.db-wal")), false);
    assert.equal(fs.existsSync(path.join(dataDir, "reports.db-shm")), false);
    assert.equal(fs.existsSync(path.join(dataDir, "reports.db-journal")), false);
    const leftoverTemps = agentguardTemps().filter((item) => !tempsBefore.has(item) && item !== dir);
    const diskHits = filesContaining([dataDir, dir, ...leftoverTemps, path.join(ROOT, "web")], CANARY);
    const logText = logs.join("");
    const responseText = responses.join("\n");

    assert.deepEqual(diskHits, []);
    assert.equal(logText.includes(CANARY), false);
    assert.equal(responseText.includes(CANARY), false);
    assert.equal(leftoverTemps.some((item) => filesContaining([item], CANARY).length > 0), false);
  } finally {
    process.stderr.write = original;
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
    try {
      store.close();
    } catch {
      // The success path already closed the store before the disk search.
    }
    fs.rmSync(dir, { recursive: true, force: true });
    resetInflight();
  }
});

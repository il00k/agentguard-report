import assert from "node:assert/strict";
import fs from "node:fs";
import type { Server } from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { reportIdFor, type Report } from "../src/domain/model.ts";
import { createApp } from "../src/http/server.ts";
import { openStore, parseReport } from "../src/store/reports.ts";

function sampleReport(): Report {
  const id = reportIdFor("fixture", "planted-agent");
  assert.ok(id);
  return {
    version: 1,
    id,
    source: { kind: "fixture", name: "planted-agent" },
    commitSha: null,
    scannedAt: "2026-12-17T00:00:00.000Z",
    risk: { score: 25, label: "medium", counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 } },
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
        id: "abc",
        engines: ["opengrep"],
        rules: ["agentguard.python-eval"],
        title: "eval",
        message: "eval runs a string",
        severity: "critical",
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
      },
    ],
    omittedFindings: 0,
  };
}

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

test("a saved report survives a new store connection", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-db-"));
  const report = sampleReport();
  const store = openStore(path.join(dir, "reports.db"));
  store.save(report);
  store.close();
  const again = openStore(path.join(dir, "reports.db"));
  const loaded = again.get(report.id);
  assert.equal(loaded?.findings[0]?.path, "src/handler.py");
  assert.equal(again.list()[0]?.id, report.id);
  again.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("the HTTP API rejects a non-GitHub URL and serves a stored report", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-http-"));
  const store = openStore(path.join(dir, "reports.db"));
  const report = sampleReport();
  store.save(report);
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(dir, "web"),
  });
  const port = await listen(server);
  const bad = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://127.0.0.1/a/b" }),
  });
  assert.equal(bad.status, 422);
  assert.equal(bad.headers.get("cache-control"), "no-store");
  assert.equal(bad.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const health = await fetch(`http://127.0.0.1:${String(port)}/api/health`);
  assert.equal(health.status, 200);
  assert.equal(health.headers.get("cache-control"), "no-store");
  assert.equal(health.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const missing = await fetch(`http://127.0.0.1:${String(port)}/api/does-not-exist`);
  assert.equal(missing.status, 404);
  assert.equal(missing.headers.get("cache-control"), "no-store");
  const page = await fetch(`http://127.0.0.1:${String(port)}/`);
  assert.equal(page.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const got = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`);
  assert.equal(got.status, 200);
  assert.equal(got.headers.get("cache-control"), "no-store");
  const body: unknown = await got.json();
  assert.equal(parseReport(body)?.id, report.id);
  const sarif = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}/export.sarif`);
  const sarifBody: unknown = await sarif.json();
  assert.equal(typeof sarifBody === "object" && sarifBody !== null && "version" in sarifBody, true);
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

import assert from "node:assert/strict";
import fs from "node:fs";
import type { Server } from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { BYOK_HEADER, byokConfirmMessage, byokHeaderOnlyMessage, createByokRateGate } from "../src/domain/byok.ts";
import { CHALLENGE_HEADER, FIX_HEADER, challengeFindings } from "../src/domain/challenge.ts";
import { reportIdFor, type Report } from "../src/domain/model.ts";
import { createApp, resetInflight, type ScanExecution } from "../src/http/server.ts";
import { openStore, type ReportStore } from "../src/store/reports.ts";

const CHALLENGE_KEY = "challenge-fixture-key-0001";
const FIX_KEY = "fix-fixture-key-0000001";
const REPO_URL = "https://github.com/octocat/hello-world";
const SCAN_BODY = JSON.stringify({
  url: REPO_URL,
  byokRiskAccepted: true,
  challengeProvider: "openai",
  remediationTarget: "codex",
});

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
        id: "abc",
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

function containsSecret(dir: string, secret: string): boolean {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (containsSecret(full, secret)) {
        return true;
      }
    } else if (fs.readFileSync(full).includes(Buffer.from(secret))) {
      return true;
    }
  }
  return false;
}

type Harness = {
  dir: string;
  store: ReportStore;
  port: number;
  calls: ScanExecution[];
  close: () => Promise<void>;
};

async function harness(execute?: (input: ScanExecution) => Promise<Report>): Promise<Harness> {
  resetInflight();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-challenge-"));
  const store = openStore();
  const calls: ScanExecution[] = [];
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(dir, "web"),
    byokRateGate: createByokRateGate(),
    executeScan: async (execution) => {
      calls.push(execution);
      if (execute) {
        return execute(execution);
      }
      return sampleReport();
    },
  });
  const port = await listen(server);
  return {
    dir,
    store,
    port,
    calls,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      });
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
      resetInflight();
    },
  };
}

test("a challenge key is header-only, requires acknowledgement, and never lands in the report", async () => {
  const app = await harness(async (execution) => {
    assert.equal(execution.challengeKey?.read(), CHALLENGE_KEY);
    assert.equal(execution.fixKey?.read(), FIX_KEY);
    const report = sampleReport();
    const challenged = await challengeFindings(report.findings, async () => {
      return Response.json({
        choices: [{
          message: {
            content: JSON.stringify({
              verdicts: [{
                id: "abc",
                verdict: "likely_false_positive",
                confidence: "medium",
                evidence: [{ path: "src/handler.py", line: 4, quote: `echo ${CHALLENGE_KEY}` }],
                rationale: `Looks like a fixture ${CHALLENGE_KEY}`,
                model: "gpt-6.2-sol",
              }],
            }),
          },
        }],
      });
    }, { apiKey: execution.challengeKey?.read(), provider: "openai" });
    report.findings = challenged.findings;
    report.challenge = { provider: "openai", model: "gpt-6.2-sol", outcome: "ok", detail: "Challenge pass: gpt-6.2-sol (ok). Original scanner findings stay visible." };
    report.remediationTarget = "codex";
    execution.onChallenge?.(challenged.use);
    return report;
  });
  try {
    const missing = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [CHALLENGE_HEADER]: CHALLENGE_KEY },
      body: JSON.stringify({ url: REPO_URL }),
    });
    assert.equal(missing.status, 400);
    assert.equal(await missing.text(), JSON.stringify({ error: byokConfirmMessage() }));

    const query = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans?challengeKey=${CHALLENGE_KEY}`, {
      method: "POST",
      headers: { "content-type": "application/json", [CHALLENGE_HEADER]: CHALLENGE_KEY },
      body: SCAN_BODY,
    });
    assert.equal(query.status, 400);
    assert.equal(await query.text(), JSON.stringify({ error: byokHeaderOnlyMessage() }));

    const badProvider = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [CHALLENGE_HEADER]: CHALLENGE_KEY },
      body: JSON.stringify({ url: REPO_URL, byokRiskAccepted: true, challengeProvider: "gemini-typo" }),
    });
    assert.equal(badProvider.status, 400);
    assert.match(await badProvider.text(), /supported challenge provider/);
    assert.equal(app.calls.length, 0);

    const bodyKey = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: REPO_URL, challengeKey: CHALLENGE_KEY, byokRiskAccepted: true }),
    });
    assert.equal(bodyKey.status, 400);
    assert.equal((await bodyKey.text()).includes(CHALLENGE_KEY), false);

    const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [CHALLENGE_HEADER]: CHALLENGE_KEY,
        [FIX_HEADER]: FIX_KEY,
      },
      body: SCAN_BODY,
    });
    const text = await response.text();
    assert.equal(response.status, 200);
    assert.equal(text.includes(CHALLENGE_KEY), false);
    assert.equal(text.includes(FIX_KEY), false);
    const cookie = response.headers.getSetCookie().find((item) => item.startsWith("agentguard_session="))?.split(";")[0];
    assert.ok(cookie);
    const token = cookie.slice("agentguard_session=".length);
    const saved = app.store.readSession(token, sampleReport().id);
    assert.equal(saved?.findings.length, 1);
    assert.equal(saved?.findings[0]?.challenge?.verdict, "likely_false_positive");
    assert.equal(JSON.stringify(saved).includes(CHALLENGE_KEY), false);
    const unauth = await fetch(`http://127.0.0.1:${String(app.port)}/api/reports/${sampleReport().id}/export.json`);
    assert.equal(unauth.status, 404);
    const exported = await fetch(`http://127.0.0.1:${String(app.port)}/api/reports/${sampleReport().id}/export.json`, {
      headers: { cookie },
    });
    const exportedText = await exported.text();
    assert.equal(exported.status, 200);
    assert.match(exportedText, /likely_false_positive/);
    const sarif = await fetch(`http://127.0.0.1:${String(app.port)}/api/reports/${sampleReport().id}/export.sarif`, {
      headers: { cookie },
    });
    assert.equal(sarif.status, 200);
    assert.match(await sarif.text(), /likely_false_positive/);
    assert.equal(containsSecret(app.dir, CHALLENGE_KEY), false);
    assert.equal(containsSecret(app.dir, FIX_KEY), false);
    assert.equal(app.calls[0]?.challengeKey?.read(), undefined);
  } finally {
    await app.close();
  }
});

test("an xAI key still works when no challenge key is sent", async () => {
  let challengeProvider: string | undefined;
  let challengeModel: string | undefined;
  let reusedKey = false;
  const app = await harness(async (execution) => {
    challengeProvider = execution.challengeProvider;
    challengeModel = execution.challengeModel;
    reusedKey = execution.challengeKey === execution.byok && execution.byok?.read() === "xai-test-fixture-key-0001";
    return sampleReport();
  });
  try {
    const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: "xai-test-fixture-key-0001" },
      body: JSON.stringify({ url: REPO_URL, byokRiskAccepted: true }),
    });
    assert.equal(response.status, 200);
    assert.equal(app.calls[0]?.byok?.read(), undefined);
    assert.equal(reusedKey, true);
    assert.equal(challengeProvider, "xai");
    assert.equal(challengeModel, "grok-4.7");
  } finally {
    await app.close();
  }
});

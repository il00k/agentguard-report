import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { Server } from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BYOK_CAPS,
  BYOK_HEADER,
  ByokRunCanceled,
  byokCapSentence,
  byokConfirmMessage,
  byokCopy,
  byokHeaderOnlyMessage,
  byokRateMessage,
  byokRejectedNote,
  byokShapeMessage,
  byokTableMessage,
  byokTimeoutMessage,
  BYOK_LOG_QUALIFIER,
  createByokRateGate,
  type ByokRateGate,
  leaseKey,
  parseXaiKey,
  queryCarriesSecret,
  readByokHeader,
  recordCarriesSecret,
  type KeyLease,
} from "../src/domain/byok.ts";
import { explainFindings, type ExplainInput } from "../src/domain/explain.ts";
import { reportIdFor, type Report } from "../src/domain/model.ts";
import { createApp, resetInflight, type ScanExecution } from "../src/http/server.ts";
import { runIsolated } from "../src/process/run-isolated.ts";
import { openStore, type ReportStore } from "../src/store/reports.ts";

const KEY = "xai-test-fixture-key-0001";
const SERVER_KEY = "server-key-not-used-0001";
const REPO_URL = "https://github.com/octocat/hello-world";
const SCAN_BODY = JSON.stringify({ url: REPO_URL, byokRiskAccepted: true });

function input(id: string): ExplainInput {
  return {
    id,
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

function sampleReport(message = "eval runs a string"): Report {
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
        message,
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

async function withStderr(run: () => Promise<void>): Promise<string> {
  const lines: string[] = [];
  const original = process.stderr.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  try {
    await run();
  } finally {
    process.stderr.write = original;
  }
  return lines.join("");
}

type Harness = {
  dir: string;
  store: ReportStore;
  port: number;
  calls: ScanExecution[];
  errors: unknown[];
  close: () => Promise<void>;
};

async function harness(options?: {
  execute?: (input: ScanExecution) => Promise<Report>;
  timeoutMs?: number;
  maxConcurrentScans?: number;
  gate?: ByokRateGate;
  trustRailwayProxy?: boolean;
}): Promise<Harness> {
  resetInflight();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-byok-"));
  const store = openStore();
  const calls: ScanExecution[] = [];
  const errors: unknown[] = [];
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(dir, "web"),
    maxConcurrentScans: options?.maxConcurrentScans,
    byokRunTimeoutMs: options?.timeoutMs,
    byokRateGate: options?.gate ?? createByokRateGate(),
    trustRailwayProxy: options?.trustRailwayProxy,
    executeScan: async (execution) => {
      calls.push(execution);
      if (options?.execute) {
        return options.execute(execution);
      }
      execution.onGrok?.(execution.byok ? { mode: "byok", outcome: "ok" } : { mode: "fallback" });
      return sampleReport();
    },
    onServerError: (error) => {
      errors.push(error);
    },
  });
  const port = await listen(server);
  return {
    dir,
    store,
    port,
    calls,
    errors,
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

function modelPayload(impact: string, fix: string, id = "one"): string {
  return JSON.stringify({ items: [{ id, impact, fix }] });
}

test("the caps are one sentence the page and the docs share", () => {
  const sentence = byokCapSentence();
  assert.match(sentence, new RegExp(String(BYOK_CAPS.runTimeoutMs / 1000)));
  assert.match(sentence, new RegExp(String(BYOK_CAPS.llmTimeoutMs / 1000)));
  assert.match(sentence, new RegExp(String(BYOK_CAPS.maxFindings)));
  assert.match(sentence, new RegExp(String(BYOK_CAPS.maxLlmCalls)));
  assert.match(sentence, new RegExp(String(BYOK_CAPS.maxRunsPerIp)));
  const copy = byokCopy();
  assert.ok(copy.wipe.includes(sentence));
  assert.ok(copy.wipe.includes(BYOK_LOG_QUALIFIER));
  assert.equal(copy.wipe.includes("or logs."), false);
  for (const file of ["README.md", "SECURITY.md"]) {
    const text = fs.readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
    assert.match(text, /X-AgentGuard-XAI-Key/);
    assert.ok(text.includes(sentence), file);
    assert.ok(text.includes(BYOK_LOG_QUALIFIER), file);
    assert.equal(text.includes("not written to SQLite, disk, the response, the HTML, or logs"), false);
    assert.equal(text.includes("SQLite"), false);
  }
});

test("a blank key uses the built-in explanation and does not call Grok", async () => {
  let called = false;
  const outcome = await explainFindings([input("one")], {}, async () => {
    called = true;
    return new Response("nope");
  });
  assert.equal(called, false);
  assert.equal(outcome.use.mode, "fallback");
  assert.equal(outcome.byId.get("one")?.source, "fallback");
});

test("a visitor key is sent once for that run and is not kept from the server key", async () => {
  const seen: string[] = [];
  const fetchImpl: typeof fetch = async (_url, init) => {
    seen.push(new Headers(init?.headers).get("authorization") ?? "");
    const body = JSON.parse(String(init?.body)) as { messages: { content: string }[] };
    assert.equal(body.messages.some((message) => message.content.includes(KEY)), false);
    return Response.json({
      choices: [{ message: { content: modelPayload(`impact mentions ${KEY}`, `fix mentions ${KEY}`) } }],
    });
  };
  const first = await explainFindings([input("one")], { XAI_API_KEY: SERVER_KEY }, fetchImpl, {
    byok: true,
    apiKey: KEY,
    maxFindings: BYOK_CAPS.maxFindings,
    maxCalls: BYOK_CAPS.maxLlmCalls,
    timeoutMs: BYOK_CAPS.llmTimeoutMs,
  });
  const second = await explainFindings([input("one")], { XAI_API_KEY: SERVER_KEY }, fetchImpl);
  assert.deepEqual(seen, [`Bearer ${KEY}`, `Bearer ${SERVER_KEY}`]);
  assert.equal(first.use.mode, "byok");
  if (first.use.mode === "byok") {
    assert.equal(first.use.outcome, "ok");
  }
  assert.equal(first.byId.get("one")?.source, "grok");
  assert.equal(JSON.stringify(first).includes(KEY), false);
  assert.match(first.byId.get("one")?.impact ?? "", /\[redacted\]/);
  assert.equal(second.use.mode, "server");
});

test("Grok receives at most the capped finding count in one call", async () => {
  const inputs = Array.from({ length: BYOK_CAPS.maxFindings + 4 }, (_item, index) => input(`f${String(index)}`));
  let calls = 0;
  let sent = 0;
  const outcome = await explainFindings(inputs, { AGENTGUARD_DISABLE_GROK: "1" }, async (_url, init) => {
    calls += 1;
    const body = JSON.parse(String(init?.body)) as { messages: { role: string; content: string }[] };
    const user = body.messages.find((message) => message.role === "user");
    const findings = JSON.parse(user?.content ?? "{}") as { findings: { id: string }[] };
    sent = findings.findings.length;
    const first = findings.findings[0]?.id ?? "f0";
    return Response.json({
      choices: [{ message: { content: modelPayload("impact", "fix", first) } }],
    });
  }, {
    byok: true,
    apiKey: KEY,
    maxFindings: BYOK_CAPS.maxFindings,
    maxCalls: BYOK_CAPS.maxLlmCalls,
  });
  assert.equal(calls, BYOK_CAPS.maxLlmCalls);
  assert.equal(sent, BYOK_CAPS.maxFindings);
  assert.equal(outcome.byId.size, inputs.length);
  assert.equal(outcome.use.mode, "byok");
});

test("a zero call cap does not call Grok", async () => {
  let calls = 0;
  const outcome = await explainFindings([input("one")], {}, async () => {
    calls += 1;
    return new Response("nope");
  }, { byok: true, apiKey: KEY, maxCalls: 0 });
  assert.equal(calls, 0);
  assert.deepEqual(outcome.use, { mode: "byok", outcome: "capped" });
  assert.equal(outcome.byId.get("one")?.source, "fallback");
});

test("an unauthorized visitor key falls back without the response body", async () => {
  const outcome = await explainFindings([input("one")], { XAI_API_KEY: SERVER_KEY }, async () => {
    return Response.json({ error: KEY }, { status: 401 });
  }, { byok: true, apiKey: KEY });
  assert.deepEqual(outcome.use, { mode: "byok", outcome: "rejected" });
  assert.equal(outcome.byId.get("one")?.source, "fallback");
  assert.equal(JSON.stringify(outcome).includes(KEY), false);
});

test("a rate-limited visitor key is named without the key", async () => {
  const outcome = await explainFindings([input("one")], {}, async () => new Response(KEY, { status: 429 }), {
    byok: true,
    apiKey: KEY,
  });
  assert.deepEqual(outcome.use, { mode: "byok", outcome: "rate-limited" });
  assert.equal(JSON.stringify(outcome).includes(KEY), false);
});

test("the lease drops the key and the header parser refuses query and body fields", () => {
  const parsed = parseXaiKey(`  ${KEY}  `);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) {
    return;
  }
  const lease = leaseKey(parsed.key);
  assert.equal(lease.read(), KEY);
  lease.release();
  assert.equal(lease.read(), undefined);
  lease.release();
  assert.equal(lease.read(), undefined);
  assert.equal(readByokHeader(undefined).state, "absent");
  assert.equal(readByokHeader("short").state, "invalid");
  assert.equal(readByokHeader(`${KEY}\n${KEY}`).state, "invalid");
  assert.equal(readByokHeader([KEY, KEY]).state, "invalid");
  assert.equal(queryCarriesSecret(new URL(`https://app.example/api/scans?apiKey=${KEY}`)), true);
  assert.equal(queryCarriesSecret(new URL("https://app.example/api/scans")), false);
  assert.equal(recordCarriesSecret({ url: REPO_URL, token: KEY }), true);
  assert.equal(recordCarriesSecret({ url: REPO_URL }), false);
  const gate = createByokRateGate();
  const start = 1_000_000;
  for (let index = 0; index < BYOK_CAPS.maxRunsPerIp; index += 1) {
    assert.equal(gate.allow("203.0.113.5", start + index), "allow");
  }
  assert.equal(gate.allow("203.0.113.5", start + 10), "address");
  assert.equal(gate.allow("203.0.113.9", start + 10), "allow");
  assert.equal(gate.allow("203.0.113.5", start + BYOK_CAPS.ipWindowMs + 11), "allow");
});

test("the scan response and the session store omit the visitor key on success and on failure", async () => {
  let lease: KeyLease | undefined;
  const app = await harness({
    execute: (execution) => {
      lease = execution.byok;
      assert.equal(execution.byok?.read(), KEY);
      execution.onGrok?.({ mode: "byok", outcome: "rejected" });
      return Promise.resolve(sampleReport(KEY));
    },
  });
  try {
    const logs = await withStderr(async () => {
      const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
        body: SCAN_BODY,
      });
      const text = await response.text();
      assert.equal(response.status, 200);
      assert.equal(text.includes(KEY), false);
      assert.match(text, /\[redacted\]/);
      assert.ok(text.includes(byokRejectedNote()));
      const cookie = response.headers.getSetCookie().find((item) => item.startsWith("agentguard_session="))?.split(";")[0];
      assert.ok(cookie);
      const token = cookie.slice("agentguard_session=".length);
      const saved = app.store.readSession(token, sampleReport().id);
      assert.equal(JSON.stringify(saved).includes(KEY), false);
      assert.equal(JSON.stringify(saved).includes("grokNote"), false);
      const again = await fetch(`http://127.0.0.1:${String(app.port)}/api/reports/${sampleReport().id}`, {
        headers: { cookie },
      });
      const stored = await again.text();
      assert.equal(again.status, 200);
      assert.equal(stored.includes(KEY), false);
      assert.equal(stored.includes("grokNote"), false);
    });
    assert.equal(logs.includes(KEY), false);
    assert.equal(containsSecret(app.dir, KEY), false);
    assert.equal(lease?.read(), undefined);
    assert.equal(JSON.stringify(app.errors).includes(KEY), false);
  } finally {
    await app.close();
  }
});

test("a thrown error is scrubbed and the key is still released", async () => {
  let lease: KeyLease | undefined;
  const app = await harness({
    execute: (execution) => {
      lease = execution.byok;
      return Promise.reject(new Error(`failed ${KEY}`));
    },
  });
  try {
    const logs = await withStderr(async () => {
      const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
        body: SCAN_BODY,
      });
      const text = await response.text();
      assert.equal(response.status, 500);
      assert.equal(text.includes(KEY), false);
      assert.match(text, /The scan failed before a report could be saved/);
    });
    assert.equal(logs.includes(KEY), false);
    assert.equal(containsSecret(app.dir, KEY), false);
    assert.equal(lease?.read(), undefined);
    const failure = app.errors[0];
    assert.ok(failure instanceof Error);
    assert.equal(failure.message.includes(KEY), false);
    assert.match(failure.message, /\[redacted\]/);
    assert.equal(failure.stack?.includes(KEY) ?? false, false);
  } finally {
    await app.close();
  }
});

test("a missing key does not forward a previous visitor key", async () => {
  const app = await harness();
  try {
    const withKey = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    assert.equal(withKey.status, 200);
    const without = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: SCAN_BODY,
    });
    assert.equal(without.status, 200);
    assert.equal(app.calls[0]?.byok?.read(), undefined);
    assert.equal(app.calls[1]?.byok, undefined);
    assert.equal((await withKey.text()).includes(KEY), false);
  } finally {
    await app.close();
  }
});

test("the key is refused in the URL and in the JSON body", async () => {
  const app = await harness();
  try {
    const logs = await withStderr(async () => {
      const query = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans?key=${KEY}`, {
        method: "POST",
        headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
        body: SCAN_BODY,
      });
      const queryText = await query.text();
      assert.equal(query.status, 400);
      assert.equal(queryText, JSON.stringify({ error: byokHeaderOnlyMessage() }));
      const body = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: REPO_URL, apiKey: KEY }),
      });
      const bodyText = await body.text();
      assert.equal(body.status, 400);
      assert.equal(bodyText.includes(KEY), false);
      const shaped = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json", [BYOK_HEADER]: "not a key" },
        body: SCAN_BODY,
      });
      assert.equal(shaped.status, 400);
      assert.equal(await shaped.text(), JSON.stringify({ error: byokShapeMessage() }));
    });
    assert.equal(app.calls.length, 0);
    assert.equal(logs.includes(KEY), false);
    assert.equal(containsSecret(app.dir, KEY), false);
  } finally {
    await app.close();
  }
});

test("the run cap stops the response and does not save a late report", async () => {
  let lease: KeyLease | undefined;
  const app = await harness({
    timeoutMs: 40,
    execute: (execution) => {
      lease = execution.byok;
      return new Promise((resolve) => {
        setTimeout(() => resolve(sampleReport(KEY)), 250);
      });
    },
  });
  try {
    const started = Date.now();
    const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    const text = await response.text();
    assert.equal(response.status, 408);
    assert.equal(text, JSON.stringify({ error: byokTimeoutMessage(40) }));
    assert.ok(Date.now() - started < 1_000);
    assert.equal(lease?.read(), undefined);
    await new Promise((resolve) => setTimeout(resolve, 300));
    const unsaved = await fetch(`http://127.0.0.1:${String(app.port)}/api/reports/${sampleReport().id}`);
    assert.equal(unsaved.status, 404);
    assert.equal(containsSecret(app.dir, KEY), false);
  } finally {
    await app.close();
  }
});

test("bring-your-own-key runs stop after the address cap and do not bypass a busy server", async () => {
  let release: (() => void) | undefined;
  const app = await harness({
    maxConcurrentScans: 1,
    execute: () => new Promise((resolve) => {
      release = () => resolve(sampleReport());
    }),
  });
  try {
    const first = fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: SCAN_BODY,
    });
    await new Promise((resolve) => setTimeout(resolve, 30));
    const busy = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    assert.equal(busy.status, 429);
    assert.match(await busy.text(), /Too many scans/);
    release?.();
    assert.equal((await first).status, 200);
  } finally {
    await app.close();
  }

  const limited = await harness();
  try {
    for (let index = 0; index < BYOK_CAPS.maxRunsPerIp; index += 1) {
      const response = await fetch(`http://127.0.0.1:${String(limited.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
        body: SCAN_BODY,
      });
      assert.equal(response.status, 200);
      await response.arrayBuffer();
    }
    const blocked = await fetch(`http://127.0.0.1:${String(limited.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    const text = await blocked.text();
    assert.equal(blocked.status, 429);
    assert.equal(text, JSON.stringify({ error: byokRateMessage() }));
    assert.equal(text.includes(KEY), false);
    assert.equal(limited.calls.length, BYOK_CAPS.maxRunsPerIp);
    const plain = await fetch(`http://127.0.0.1:${String(limited.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: SCAN_BODY,
    });
    assert.equal(plain.status, 200);
    await plain.arrayBuffer();
    assert.equal(limited.calls.length, BYOK_CAPS.maxRunsPerIp + 1);
  } finally {
    await limited.close();
  }
});

test("a visitor scan does not reuse an in-flight scan, and the reverse is also true", async () => {
  const pending: Array<(report: Report) => void> = [];
  const app = await harness({
    maxConcurrentScans: 2,
    execute: () => new Promise((resolve) => {
      pending.push(resolve);
    }),
  });
  try {
    const first = fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: SCAN_BODY,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    const visitor = fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(app.calls.length, 2);
    assert.equal(app.calls[1]?.byok?.read(), KEY);
    pending[1]?.(sampleReport());
    const visitorResponse = await visitor;
    assert.equal(visitorResponse.status, 200);
    await visitorResponse.arrayBuffer();
    assert.equal(app.calls[1]?.byok?.read(), undefined);
    pending[0]?.(sampleReport());
    assert.equal((await first).status, 200);
  } finally {
    await app.close();
  }
});

test("closing the response before it finishes aborts the scan and drops the key", async () => {
  let lease: KeyLease | undefined;
  let signal: AbortSignal | undefined;
  let markStarted: () => void = () => undefined;
  const started = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  const app = await harness({
    execute: (execution) => new Promise((_resolve, reject) => {
      lease = execution.byok;
      signal = execution.signal;
      markStarted();
      const timer = setTimeout(() => reject(new Error("the scan was not aborted")), 2_000);
      execution.signal?.addEventListener("abort", () => {
        clearTimeout(timer);
        reject(new ByokRunCanceled());
      }, { once: true });
    }),
  });
  try {
    const body = SCAN_BODY;
    const request = http.request({
      host: "127.0.0.1",
      port: app.port,
      path: "/api/scans",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
        [BYOK_HEADER]: KEY,
      },
    });
    request.on("error", () => undefined);
    request.end(body);
    await started;
    request.destroy();
    const deadline = Date.now() + 1_000;
    while (lease?.read() !== undefined || signal?.aborted !== true) {
      if (Date.now() > deadline) {
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 15));
    }
    assert.equal(signal?.aborted, true);
    assert.equal(lease?.read(), undefined);
  } finally {
    await app.close();
  }
});

test("a timed-out visitor scan frees its concurrency slot", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-slot-"));
  const app = await harness({
    timeoutMs: 40,
    maxConcurrentScans: 1,
    execute: async (execution) => {
      if (execution.byok === undefined) {
        return sampleReport();
      }
      const result = await runIsolated({
        command: "/bin/sleep",
        args: ["30"],
        cwd: home,
        homeDir: home,
        timeoutMs: 30_000,
        maxOutputBytes: 1_000,
        signal: execution.signal,
      });
      assert.equal(result.ok, false);
      if (!result.ok) {
        assert.equal(result.reason, "aborted");
      }
      return sampleReport();
    },
  });
  try {
    const first = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    assert.equal(first.status, 408);
    await first.arrayBuffer();
    let status = 0;
    const deadline = Date.now() + 1_000;
    while (Date.now() < deadline) {
      const second = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: SCAN_BODY,
      });
      status = second.status;
      await second.arrayBuffer();
      if (status !== 429) {
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.equal(status, 200);
  } finally {
    await app.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("a full rate map does not forget an address that has used its allowance", () => {
  const gate = createByokRateGate(BYOK_CAPS, 2);
  const start = 5_000_000;
  assert.equal(gate.allow("old", start), "allow");
  for (let index = 0; index < BYOK_CAPS.maxRunsPerIp; index += 1) {
    assert.equal(gate.allow("held", start + BYOK_CAPS.ipWindowMs + index), "allow");
  }
  const full = start + BYOK_CAPS.ipWindowMs + 10;
  assert.equal(gate.allow("held", full), "address");
  assert.equal(gate.allow("fresh", full), "allow");
  assert.equal(gate.allow("held", full), "address");
  assert.equal(gate.allow("another", full), "table");
  assert.equal(gate.allow("held", full), "address");
  const later = full + BYOK_CAPS.ipWindowMs + 1;
  assert.equal(gate.allow("later", later), "allow");
  assert.equal(gate.allow("held", later), "allow");
});

test("a full address table does not say the new address used its own allowance", async () => {
  const gate = createByokRateGate(BYOK_CAPS, 1);
  assert.equal(gate.allow("203.0.113.8", Date.now()), "allow");
  const app = await harness({ gate });
  try {
    const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    const text = await response.text();
    assert.equal(response.status, 429);
    assert.equal(text, JSON.stringify({ error: byokTableMessage() }));
    assert.equal(text.includes("has used"), false);
    assert.equal(app.calls.length, 0);
  } finally {
    await app.close();
  }
});

test("a disconnect while the body is still arriving does not keep the key", async () => {
  let held = false;
  const app = await harness({
    execute: (execution) => new Promise((_resolve, reject) => {
      held = true;
      const timer = setTimeout(() => reject(new Error("the scan kept running")), 1_000);
      execution.signal?.addEventListener("abort", () => {
        clearTimeout(timer);
        held = false;
        reject(new ByokRunCanceled());
      }, { once: true });
    }),
  });
  try {
    const body = SCAN_BODY;
    const request = http.request({
      host: "127.0.0.1",
      port: app.port,
      path: "/api/scans",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body) + 20,
        [BYOK_HEADER]: KEY,
      },
    });
    request.on("error", () => undefined);
    request.end(body);
    request.destroy();
    await new Promise((resolve) => setTimeout(resolve, 250));
    assert.equal(held, false);
  } finally {
    await app.close();
  }
});

test("a keyed scan without the risk confirmation is refused", async () => {
  const app = await harness();
  try {
    const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: JSON.stringify({ url: REPO_URL }),
    });
    const text = await response.text();
    assert.equal(response.status, 400);
    assert.equal(text, JSON.stringify({ error: byokConfirmMessage() }));
    assert.equal(text.includes(KEY), false);
    assert.equal(app.calls.length, 0);
    assert.equal(response.headers.get("cache-control"), "no-store");
  } finally {
    await app.close();
  }
});

test("spoofed X-Forwarded-For values do not bypass the keyed scan cap", async () => {
  const app = await harness();
  try {
    for (let index = 0; index < BYOK_CAPS.maxRunsPerIp; index += 1) {
      const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [BYOK_HEADER]: KEY,
          "x-forwarded-for": `198.51.100.${String(index + 1)}`,
          "x-real-ip": `203.0.113.${String(index + 1)}`,
        },
        body: SCAN_BODY,
      });
      assert.equal(response.status, 200);
      await response.arrayBuffer();
    }
    const blocked = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [BYOK_HEADER]: KEY,
        "x-forwarded-for": "198.51.100.99, 192.0.2.10",
        "x-real-ip": "203.0.113.99",
      },
      body: SCAN_BODY,
    });
    assert.equal(blocked.status, 429);
    assert.equal(await blocked.text(), JSON.stringify({ error: byokRateMessage() }));
    assert.equal(app.calls.length, BYOK_CAPS.maxRunsPerIp);
  } finally {
    await app.close();
  }
});

test("a zero-finding keyed scan still counts toward the address cap", async () => {
  const empty = sampleReport();
  empty.findings = [];
  empty.risk = { score: 0, label: "clean", counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
  const app = await harness({
    execute: (execution) => {
      execution.onGrok?.({ mode: "byok", outcome: "capped" });
      return Promise.resolve(empty);
    },
  });
  try {
    for (let index = 0; index < BYOK_CAPS.maxRunsPerIp; index += 1) {
      const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
        body: SCAN_BODY,
      });
      assert.equal(response.status, 200);
      await response.arrayBuffer();
    }
    const blocked = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: { "content-type": "application/json", [BYOK_HEADER]: KEY },
      body: SCAN_BODY,
    });
    assert.equal(blocked.status, 429);
    await blocked.arrayBuffer();
  } finally {
    await app.close();
  }
});

test("Railway mode keys the cap on X-Real-IP and ignores a spoofed forwarded prefix", async () => {
  const app = await harness({ trustRailwayProxy: true });
  try {
    for (let index = 0; index < BYOK_CAPS.maxRunsPerIp; index += 1) {
      const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [BYOK_HEADER]: KEY,
          "x-railway-edge": "jfk1",
          "x-real-ip": "203.0.113.40",
          "x-forwarded-for": `198.51.100.${String(index + 1)}, 203.0.113.40`,
        },
        body: SCAN_BODY,
      });
      assert.equal(response.status, 200);
      await response.arrayBuffer();
    }
    const blocked = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [BYOK_HEADER]: KEY,
        "x-railway-edge": "jfk1",
        "x-real-ip": "203.0.113.40",
        "x-forwarded-for": "192.0.2.77, 203.0.113.40",
      },
      body: SCAN_BODY,
    });
    assert.equal(blocked.status, 429);
    await blocked.arrayBuffer();
    const other = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [BYOK_HEADER]: KEY,
        "x-railway-edge": "jfk1",
        "x-real-ip": "203.0.113.41",
        "x-forwarded-for": "192.0.2.77, 203.0.113.41",
      },
      body: SCAN_BODY,
    });
    assert.equal(other.status, 200);
    await other.arrayBuffer();
  } finally {
    await app.close();
  }
});

test("an xAI 401 and a timeout on a scan with findings leave the canary key out of logs and the response", async () => {
  const cases: Array<{ name: string; fetchImpl: typeof fetch }> = [
    {
      name: "unauthorized",
      fetchImpl: async () => Response.json({ error: KEY }, { status: 401 }),
    },
    {
      name: "timeout",
      fetchImpl: (_url, init) =>
        new Promise((_resolve, reject) => {
          const signal = init?.signal;
          if (signal?.aborted) {
            reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
            return;
          }
          signal?.addEventListener("abort", () => {
            reject(Object.assign(new Error(`timeout ${KEY}`), { name: "AbortError" }));
          });
        }),
    },
  ];
  for (const item of cases) {
    const app = await harness({
      execute: async (execution) => {
        const explained = await explainFindings([input("one")], {}, item.fetchImpl, {
          byok: true,
          apiKey: execution.byok?.read(),
          timeoutMs: 40,
          maxCalls: 1,
        });
        execution.onGrok?.(explained.use);
        const report = sampleReport();
        const explanation = explained.byId.get("one");
        if (report.findings[0] && explanation) {
          report.findings[0].explanation = explanation;
        }
        return report;
      },
    });
    try {
      const logs = await withStderr(async () => {
        const response = await fetch(`http://127.0.0.1:${String(app.port)}/api/scans`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${KEY}`,
            [BYOK_HEADER]: KEY,
          },
          body: SCAN_BODY,
        });
        const text = await response.text();
        const headerDump = JSON.stringify([...response.headers.entries()]);
        assert.equal(response.status, 200, item.name);
        assert.equal(text.includes(KEY), false, item.name);
        assert.equal(headerDump.includes(KEY), false, item.name);
        assert.match(text, /built-in explanation/);
      });
      assert.equal(logs.includes(KEY), false, item.name);
      assert.equal(logs.toLowerCase().includes("x-agentguard-xai-key"), false, item.name);
      assert.equal(logs.toLowerCase().includes("authorization"), false, item.name);
      assert.equal(containsSecret(app.dir, KEY), false, item.name);
      assert.equal(JSON.stringify(app.errors).includes(KEY), false, item.name);
    } finally {
      await app.close();
    }
  }
});

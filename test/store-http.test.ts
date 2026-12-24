import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { Server } from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { reportIdFor, type Report } from "../src/domain/model.ts";
import { createApp, SAMPLE_REPORT_ID, SESSION_COOKIE } from "../src/http/server.ts";
import { MAX_SESSIONS, openStore, parseReport } from "../src/store/reports.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function sampleReport(): Report {
  const id = reportIdFor(".sample", "planted-agent");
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
        signal: "high-signal",
      },
    ],
    omittedFindings: 0,
  };
}

function userReport(): Report {
  const id = reportIdFor("octocat", "hello-world");
  assert.ok(id);
  return {
    ...sampleReport(),
    id,
    source: { kind: "github", url: "https://github.com/octocat/hello-world", owner: "octocat", repo: "hello-world" },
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

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
    server.closeAllConnections();
  });
}

function cookieHeader(response: Response): string | undefined {
  const cookies = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : [];
  const match = cookies.find((item) => item.startsWith(`${SESSION_COOKIE}=`));
  if (!match) {
    return undefined;
  }
  return match.split(";")[0];
}

function sessionToken(response: Response): string | undefined {
  const header = cookieHeader(response);
  if (!header) {
    return undefined;
  }
  return header.slice(`${SESSION_COOKIE}=`.length);
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = address && typeof address === "object" ? address.port : 0;
      server.close((error) => (error ? reject(error) : resolve(port)));
    });
  });
}

async function waitForHealth(port: number): Promise<Response> {
  const deadline = Date.now() + 15_000;
  let last: unknown;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${String(port)}/api/health`);
      if (response.ok) {
        return response;
      }
      last = response.status;
    } catch (error) {
      last = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`server did not become healthy: ${String(last)}`);
}

async function withServer(
  env: NodeJS.ProcessEnv,
  run: (port: number, child: ChildProcess) => Promise<void>,
): Promise<void> {
  const port = await freePort();
  const child = spawn(process.execPath, ["--experimental-strip-types", "src/index.ts"], {
    cwd: root,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: "127.0.0.1",
      AGENTGUARD_DISABLE_GROK: "1",
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await waitForHealth(port);
    await run(port, child);
  } finally {
    child.kill("SIGTERM");
    await new Promise<void>((resolve) => {
      child.once("exit", () => resolve());
      setTimeout(() => {
        child.kill("SIGKILL");
        resolve();
      }, 2_000);
    });
  }
}

test("a new store starts empty", () => {
  const report = userReport();
  const store = openStore();
  const saved = store.saveSession(report);
  assert.equal(store.readSession(saved.tokenHex, report.id)?.id, report.id);
  store.close();
  const again = openStore();
  assert.equal(again.readSession(saved.tokenHex, report.id), undefined);
  again.close();
});

test("session reads reject missing, short, and mismatched tokens", () => {
  const store = openStore();
  const report = userReport();
  const saved = store.saveSession(report);
  assert.equal(store.readSession(undefined, report.id), undefined);
  assert.equal(store.readSession("abcd", report.id), undefined);
  assert.equal(store.readSession("0".repeat(64), report.id), undefined);
  assert.equal(store.readSession(saved.tokenHex, report.id)?.findings[0]?.path, "src/handler.py");
  store.saveSample(sampleReport());
  store.deleteSession(saved.tokenHex, report.id);
  assert.equal(store.readSession(saved.tokenHex, report.id), undefined);
  assert.equal(store.readSample(sampleReport().id)?.id, sampleReport().id);
  store.close();
});

test("the HTTP API rejects a non-GitHub URL and serves a stored report", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-http-"));
  const store = openStore();
  const report = userReport();
  const saved = store.saveSession(report);
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
    executeScan: async () => report,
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
  const healthBody = (await health.json()) as { demoEnabled?: boolean };
  assert.equal(healthBody.demoEnabled, false);
  const missing = await fetch(`http://127.0.0.1:${String(port)}/api/does-not-exist`);
  assert.equal(missing.status, 404);
  assert.equal(missing.headers.get("cache-control"), "no-store");
  const page = await fetch(`http://127.0.0.1:${String(port)}/`);
  assert.equal(page.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const listed = await fetch(`http://127.0.0.1:${String(port)}/api/reports`);
  assert.equal(listed.status, 404);
  const unauth = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`);
  assert.equal(unauth.status, 404);
  const got = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    headers: { cookie: `${SESSION_COOKIE}=${saved.tokenHex}` },
  });
  assert.equal(got.status, 200);
  assert.equal(got.headers.get("cache-control"), "no-store");
  const body: unknown = await got.json();
  assert.equal(parseReport(body)?.id, report.id);
  const partial = parseReport({
    ...report,
    challenge: {
      provider: "openai",
      model: "gpt-6.2-sol",
      outcome: "partial",
      reviewed: 1,
      total: 3,
    },
  });
  assert.equal(partial?.challenge?.outcome, "partial");
  assert.match(partial?.challenge?.detail ?? "", /not verified or cleared/);
  const sarif = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}/export.sarif`, {
    headers: { cookie: `${SESSION_COOKIE}=${saved.tokenHex}` },
  });
  const sarifBody: unknown = await sarif.json();
  assert.equal(typeof sarifBody === "object" && sarifBody !== null && "version" in sarifBody, true);
  const pdf = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}/export.pdf`, {
    headers: { cookie: `${SESSION_COOKIE}=${saved.tokenHex}` },
  });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get("content-type"), "application/pdf");
  assert.equal(
    pdf.headers.get("content-disposition"),
    'attachment; filename="agentguard-octocat--hello-world-2026-12-17.pdf"',
  );
  assert.equal(pdf.headers.get("cache-control"), "no-store");
  assert.equal(pdf.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  assert.equal(pdf.headers.get("x-content-type-options"), "nosniff");
  assert.ok(pdf.headers.get("content-security-policy"));
  const pdfBytes = Buffer.from(await pdf.arrayBuffer());
  assert.equal(pdfBytes.subarray(0, 5).toString("latin1"), "%PDF-");
  assert.equal(pdf.headers.get("content-length"), String(pdfBytes.length));
  const ownedPage = await fetch(`http://127.0.0.1:${String(port)}/report/${report.id}`, {
    headers: { cookie: `${SESSION_COOKIE}=${saved.tokenHex}` },
  });
  assert.equal(ownedPage.status, 200);
  const hiddenPage = await fetch(`http://127.0.0.1:${String(port)}/report/${report.id}`);
  assert.equal(hiddenPage.status, 404);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("scan sets a session cookie and a later scan replaces the previous session", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-scan-"));
  const store = openStore();
  const report = userReport();
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
    executeScan: async () => report,
  });
  const port = await listen(server);
  const first = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://github.com/octocat/hello-world" }),
  });
  assert.equal(first.status, 200);
  const firstCookie = cookieHeader(first);
  const firstToken = sessionToken(first);
  assert.ok(firstCookie);
  assert.ok(firstToken);
  assert.match(first.headers.get("set-cookie") ?? "", /HttpOnly/);
  assert.match(first.headers.get("set-cookie") ?? "", /SameSite=Strict/);
  assert.match(first.headers.get("set-cookie") ?? "", /Path=\//);
  assert.equal(first.headers.get("cache-control"), "no-store");
  assert.equal(first.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const second = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie: firstCookie ?? "" },
    body: JSON.stringify({ url: "https://github.com/octocat/hello-world" }),
  });
  assert.equal(second.status, 200);
  const secondToken = sessionToken(second);
  assert.ok(secondToken);
  assert.notEqual(secondToken, firstToken);
  const stale = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    headers: { cookie: firstCookie ?? "" },
  });
  assert.equal(stale.status, 404);
  const fresh = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    headers: { cookie: `${SESSION_COOKIE}=${secondToken}` },
  });
  assert.equal(fresh.status, 200);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("unauthenticated and cross-session report reads, exports, and deletes return 404", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-cross-"));
  const store = openStore();
  const report = userReport();
  const owner = store.saveSession(report);
  const otherId = reportIdFor("octocat", "spoon-knife");
  assert.ok(otherId);
  const other = store.saveSession({
    ...report,
    id: otherId,
    source: { kind: "github", url: "https://github.com/octocat/spoon-knife", owner: "octocat", repo: "spoon-knife" },
  });
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
  });
  const port = await listen(server);
  const paths = [
    `/api/reports/${report.id}`,
    `/api/reports/${report.id}/export.json`,
    `/api/reports/${report.id}/export.sarif`,
    `/api/reports/${report.id}/export.pdf`,
  ];
  for (const pathname of paths) {
    const bare = await fetch(`http://127.0.0.1:${String(port)}${pathname}`);
    assert.equal(bare.status, 404, pathname);
    const crossed = await fetch(`http://127.0.0.1:${String(port)}${pathname}`, {
      headers: { cookie: `${SESSION_COOKIE}=${other.tokenHex}` },
    });
    assert.equal(crossed.status, 404, pathname);
    const wrong = await fetch(`http://127.0.0.1:${String(port)}${pathname}`, {
      headers: { cookie: `${SESSION_COOKIE}=${"ab".repeat(32)}` },
    });
    assert.equal(wrong.status, 404, pathname);
  }
  const deleted = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, { method: "DELETE" });
  assert.equal(deleted.status, 404);
  const crossedDelete = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    method: "DELETE",
    headers: { cookie: `${SESSION_COOKIE}=${other.tokenHex}` },
  });
  assert.equal(crossedDelete.status, 404);
  const stillThere = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    headers: { cookie: `${SESSION_COOKIE}=${owner.tokenHex}` },
  });
  assert.equal(stillThere.status, 200);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("DELETE removes the session report so later reads and exports return 404", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-delete-"));
  const store = openStore();
  const report = userReport();
  store.saveSample(sampleReport());
  const saved = store.saveSession(report);
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
    demoEnabled: true,
  });
  const port = await listen(server);
  const cookie = `${SESSION_COOKIE}=${saved.tokenHex}`;
  const removed = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    method: "DELETE",
    headers: { cookie },
  });
  assert.equal(removed.status, 200);
  assert.match(removed.headers.get("set-cookie") ?? "", /Max-Age=0/);
  assert.equal(removed.headers.get("cache-control"), "no-store");
  for (const pathname of [
    `/api/reports/${report.id}`,
    `/api/reports/${report.id}/export.json`,
    `/api/reports/${report.id}/export.sarif`,
    `/api/reports/${report.id}/export.pdf`,
    `/report/${report.id}`,
  ]) {
    const response = await fetch(`http://127.0.0.1:${String(port)}${pathname}`, { headers: { cookie } });
    assert.equal(response.status, 404, pathname);
  }
  const sample = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${SAMPLE_REPORT_ID}`);
  assert.equal(sample.status, 200);
  const sampleDelete = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${SAMPLE_REPORT_ID}`, {
    method: "DELETE",
  });
  assert.equal(sampleDelete.status, 404);
  const sampleAgain = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${SAMPLE_REPORT_ID}`);
  assert.equal(sampleAgain.status, 200);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("the public sample is readable without a cookie when it is seeded", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-demo-"));
  const store = openStore();
  store.saveSample(sampleReport());
  const open = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
  });
  const openPort = await listen(open);
  const shown = await fetch(`http://127.0.0.1:${String(openPort)}/api/reports/${SAMPLE_REPORT_ID}`);
  assert.equal(shown.status, 200);
  const shownHealth = (await (await fetch(`http://127.0.0.1:${String(openPort)}/api/health`)).json()) as {
    demoEnabled?: boolean;
    selfHosted?: boolean;
  };
  assert.equal(shownHealth.demoEnabled, true);
  assert.equal(shownHealth.selfHosted, false);
  const exported = await fetch(`http://127.0.0.1:${String(openPort)}/api/reports/${SAMPLE_REPORT_ID}/export.json`);
  assert.equal(exported.status, 200);
  const samplePdf = await fetch(`http://127.0.0.1:${String(openPort)}/api/reports/${SAMPLE_REPORT_ID}/export.pdf`);
  assert.equal(samplePdf.status, 200);
  assert.equal(samplePdf.headers.get("content-type"), "application/pdf");
  assert.equal(
    samplePdf.headers.get("content-disposition"),
    'attachment; filename="agentguard-sample--planted-agent-2026-12-17.pdf"',
  );
  assert.equal(Buffer.from(await samplePdf.arrayBuffer()).subarray(0, 5).toString("latin1"), "%PDF-");
  await closeServer(open);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("fresh server boot seeds a synthetic sample and creates no reports.db", { timeout: 20_000 }, async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-boot-"));
  assert.equal(fs.existsSync(path.join(root, "fixtures", "planted-agent")), false);
  await withServer({ AGENTGUARD_DATA: dataDir }, async (port) => {
    const health = await waitForHealth(port);
    const body = (await health.json()) as { ok?: boolean; demoEnabled?: boolean };
    assert.equal(body.ok, true);
    assert.equal(body.demoEnabled, true);
    assert.equal(fs.existsSync(path.join(dataDir, "reports.db")), false);
    const sample = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${SAMPLE_REPORT_ID}`);
    assert.equal(sample.status, 200);
    const report = (await sample.json()) as { source?: { name?: string }; findings?: Array<{ path?: string; message?: string }> };
    assert.equal(report.source?.name, "synthetic-example");
    assert.equal(report.findings?.some((finding) => finding.path?.startsWith("examples/")), true);
    assert.equal(report.findings?.some((finding) => finding.message?.includes("Synthetic example")), true);
    const listed = await fetch(`http://127.0.0.1:${String(port)}/api/reports`);
    assert.equal(listed.status, 404);
  });
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("legacy reports.db files in AGENTGUARD_DATA are unlinked on startup", { timeout: 20_000 }, async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-legacy-"));
  for (const name of ["reports.db", "reports.db-wal", "reports.db-shm", "reports.db-journal"]) {
    fs.writeFileSync(path.join(dataDir, name), "legacy");
  }
  await withServer({ AGENTGUARD_DATA: dataDir }, async () => {
    for (const name of ["reports.db", "reports.db-wal", "reports.db-shm", "reports.db-journal"]) {
      assert.equal(fs.existsSync(path.join(dataDir, name)), false, name);
    }
  });
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("DELETE /api/session drops the cookie session even without a remembered report id", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-session-"));
  const store = openStore();
  const report = userReport();
  const saved = store.saveSession(report);
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
  });
  const port = await listen(server);
  const cookie = `${SESSION_COOKIE}=${saved.tokenHex}`;
  const cleared = await fetch(`http://127.0.0.1:${String(port)}/api/session`, {
    method: "DELETE",
    headers: { cookie },
  });
  assert.equal(cleared.status, 200);
  assert.match(cleared.headers.get("set-cookie") ?? "", /Max-Age=0/);
  const gone = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    headers: { cookie },
  });
  assert.equal(gone.status, 404);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("POST /api/scans refuses a non-JSON content type", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ctype-"));
  const store = openStore();
  const report = userReport();
  const saved = store.saveSession(report);
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
    executeScan: async () => report,
  });
  const port = await listen(server);
  const refused = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: {
      "content-type": "text/plain",
      cookie: `${SESSION_COOKIE}=${saved.tokenHex}`,
    },
    body: JSON.stringify({ url: "https://github.com/octocat/hello-world" }),
  });
  assert.equal(refused.status, 415);
  assert.equal(refused.headers.get("set-cookie"), null);
  const stillThere = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`, {
    headers: { cookie: `${SESSION_COOKIE}=${saved.tokenHex}` },
  });
  assert.equal(stillThere.status, 200);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a disconnected scan does not save a session or keep the scan slot", { timeout: 10_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-gone-"));
  const store = openStore();
  const report = userReport();
  let release: (() => void) | undefined;
  let started = 0;
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
    maxConcurrentScans: 1,
    executeScan: () => {
      started += 1;
      if (started > 1) {
        return Promise.resolve(report);
      }
      return new Promise((resolve) => {
        release = () => resolve(report);
      });
    },
  });
  const port = await listen(server);
  const body = JSON.stringify({ url: "https://github.com/octocat/hello-world" });
  await new Promise<void>((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port,
      path: "/api/scans",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
      },
    });
    request.on("error", () => resolve());
    request.on("close", () => resolve());
    request.end(body);
    const timer = setTimeout(() => reject(new Error("scan did not start")), 2_000);
    const wait = setInterval(() => {
      if (started === 1) {
        clearInterval(wait);
        clearTimeout(timer);
        request.destroy();
      }
    }, 10);
  });
  await new Promise((resolve) => setTimeout(resolve, 50));
  release?.();
  await new Promise((resolve) => setTimeout(resolve, 50));
  const hidden = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${report.id}`);
  assert.equal(hidden.status, 404);
  const retry = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
  });
  assert.equal(retry.status, 200);
  const cookie = cookieHeader(retry);
  assert.ok(cookie);
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a retry does not join a scan that was already canceled", { timeout: 10_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-rejoin-"));
  const store = openStore();
  const report = userReport();
  let release: (() => void) | undefined;
  let started = 0;
  let firstAborted = false;
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(root, "web"),
    maxConcurrentScans: 2,
    executeScan: (execution) => {
      started += 1;
      if (started > 1) {
        return Promise.resolve(report);
      }
      return new Promise((resolve, reject) => {
        release = () => resolve(report);
        execution.signal?.addEventListener("abort", () => {
          firstAborted = true;
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        });
      });
    },
  });
  const port = await listen(server);
  const body = JSON.stringify({ url: "https://github.com/octocat/hello-world" });
  await new Promise<void>((resolve, reject) => {
    const request = http.request({
      host: "127.0.0.1",
      port,
      path: "/api/scans",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
      },
    });
    request.on("error", () => resolve());
    request.on("close", () => resolve());
    request.end(body);
    const timer = setTimeout(() => reject(new Error("scan did not start")), 2_000);
    const wait = setInterval(() => {
      if (started === 1) {
        clearInterval(wait);
        clearTimeout(timer);
        request.destroy();
      }
    }, 10);
  });
  const abortDeadline = Date.now() + 2_000;
  while (!firstAborted && Date.now() < abortDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(firstAborted, true);
  const retry = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
  });
  assert.equal(retry.status, 200);
  release?.();
  await closeServer(server);
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("the session store evicts the oldest report when the cap is reached", () => {
  const store = openStore();
  const report = userReport();
  const first = store.saveSession(report);
  for (let index = 1; index < MAX_SESSIONS; index += 1) {
    store.saveSession(report);
  }
  store.saveSession(report);
  assert.equal(store.readSession(first.tokenHex, report.id), undefined);
  store.close();
});

test("self-hosted health exposes configurable model defaults", { timeout: 30_000 }, async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-self-hosted-"));
  await withServer({
    AGENTGUARD_DATA: dataDir,
    AGENTGUARD_SELF_HOSTED: "1",
    AGENTGUARD_CHALLENGE_MODEL: "future-challenge-model",
    AGENTGUARD_FIX_MODEL: "future-fix-model",
  }, async (port) => {
    const health = await waitForHealth(port);
    const body = (await health.json()) as {
      selfHosted?: boolean;
      models?: { challengeModel?: string; fixModel?: string };
      grokCli?: { enabled?: boolean; available?: boolean; authenticated?: boolean };
    };
    assert.equal(body.selfHosted, true);
    assert.equal(body.models?.challengeModel, "future-challenge-model");
    assert.equal(body.models?.fixModel, "future-fix-model");
    assert.equal(body.grokCli?.enabled, false);
    assert.equal(JSON.stringify(body.grokCli).includes("/"), false);
  });
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("hosted health ignores AGENTGUARD_GROK_CLI and Railway blocks the local CLI", { timeout: 30_000 }, async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-cli-hosted-"));
  await withServer({
    AGENTGUARD_DATA: dataDir,
    AGENTGUARD_GROK_CLI: "1",
    RAILWAY_ENVIRONMENT: "production",
    AGENTGUARD_SELF_HOSTED: "1",
  }, async (port) => {
    const health = await waitForHealth(port);
    const body = (await health.json()) as { selfHosted?: boolean; grokCli?: { enabled?: boolean } };
    assert.equal(body.grokCli?.enabled, false);
    assert.equal(JSON.stringify(body).includes("auth.json"), false);
    assert.equal(JSON.stringify(body).includes("/home/"), false);
  });
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("self-hosted health reports Grok CLI readiness without paths", { timeout: 30_000 }, async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-cli-local-"));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-cli-auth-"));
  fs.mkdirSync(path.join(home, ".grok"), { recursive: true });
  fs.writeFileSync(path.join(home, ".grok", "auth.json"), "present\n");
  await withServer({
    AGENTGUARD_DATA: dataDir,
    AGENTGUARD_SELF_HOSTED: "1",
    AGENTGUARD_GROK_CLI: "1",
    HOME: home,
  }, async (port) => {
    const health = await waitForHealth(port);
    const body = (await health.json()) as {
      selfHosted?: boolean;
      grokCli?: { enabled?: boolean; available?: boolean; authenticated?: boolean };
    };
    assert.equal(body.selfHosted, true);
    assert.equal(body.grokCli?.enabled, true);
    assert.equal(body.grokCli?.authenticated, true);
    assert.equal(typeof body.grokCli?.available, "boolean");
    assert.equal(JSON.stringify(body).includes(home), false);
    assert.equal(JSON.stringify(body).includes("auth.json"), false);
  });
  fs.rmSync(dataDir, { recursive: true, force: true });
  fs.rmSync(home, { recursive: true, force: true });
});

test("health reports hosted Auto defaults and a seeded synthetic sample", { timeout: 30_000 }, async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-demo-boot-"));
  await withServer({ AGENTGUARD_DATA: dataDir }, async (port) => {
    const health = await waitForHealth(port);
    const body = (await health.json()) as {
      demoEnabled?: boolean;
      selfHosted?: boolean;
      models?: { grok?: string; challengeProvider?: string };
      grokCli?: { enabled?: boolean; available?: boolean; authenticated?: boolean };
    };
    assert.equal(body.demoEnabled, true);
    assert.equal(body.selfHosted, false);
    assert.equal(body.models?.grok, "grok-4.7");
    assert.equal(body.models?.challengeProvider, "xai");
    assert.deepEqual(body.grokCli, { enabled: false });
    const sample = await fetch(`http://127.0.0.1:${String(port)}/api/reports/${SAMPLE_REPORT_ID}`);
    assert.equal(sample.status, 200);
    assert.equal(fs.existsSync(path.join(dataDir, "reports.db")), false);
  });
  fs.rmSync(dataDir, { recursive: true, force: true });
});

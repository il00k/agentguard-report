import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { isSecretPath } from "../src/boundary/redact.ts";
import { parsePublicGitHubRepo } from "../src/boundary/github-url.ts";
import { readChallengeEvidence } from "../src/boundary/challenge-evidence.ts";
import { readSnippet } from "../src/boundary/snippet.ts";
import { explainFindings } from "../src/domain/explain.ts";
import { reportIdFor, type Report } from "../src/domain/model.ts";
import { scoreRisk } from "../src/domain/risk.ts";
import { createApp } from "../src/http/server.ts";
import { stopTrackedChildren, runIsolated } from "../src/process/run-isolated.ts";
import { sampleNeedsRescan } from "../src/scan/sample.ts";
import { workflowFiles } from "../src/scanners/actionlint.ts";
import { listShellFiles } from "../src/scanners/shellcheck.ts";
import { trivyFailureNeedsDbRetry } from "../src/scanners/trivy.ts";
import { openStore } from "../src/store/reports.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("public repositories whose names start with a dot or underscore are accepted", () => {
  const parsed = parsePublicGitHubRepo("https://github.com/github/.github");
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.repo.repo, ".github");
    assert.ok(reportIdFor(parsed.repo.owner, parsed.repo.repo));
  }
  assert.ok(reportIdFor("_tools", "repo"));
  assert.equal(reportIdFor(".sample", "planted-agent"), ".sample--planted-agent");
});

test("secret-file snippets include dotenv variants", () => {
  assert.equal(isSecretPath(".env.local"), true);
  assert.equal(isSecretPath("config/.env.production"), true);
  assert.equal(isSecretPath("src/environment.ts"), false);
});

test("a snippet keeps bare SQL concatenation when the opening quote is outside the window", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-sql-"));
  fs.writeFileSync(path.join(dir, "app.js"), [
    `query = "SELECT * FROM users`,
    "  FROM accounts",
    "  JOIN roles",
    `WHERE password = "+req.body["password"]+" AND x=1"`,
    "",
  ].join("\n"));
  const snippet = readSnippet(dir, "app.js", 4, 4);
  assert.match(snippet, /WHERE password = "\+req\.body\["password"\]\+" AND x=1"/);
  assert.doesNotMatch(snippet, /\[redacted\]/);
  const evidence = readChallengeEvidence(dir, {
    path: "app.js",
    startLine: 4,
    endLine: 4,
    title: "sql",
    message: "concat",
  });
  assert.match(evidence, /WHERE password = "\+req\.body\["password"\]\+" AND x=1"/);
  assert.doesNotMatch(evidence, /\[redacted\]/);
  let sent = "";
  await explainFindings([{
    id: "sql",
    title: "sql",
    message: "concat",
    path: "app.js",
    startLine: 4,
    severity: "high",
    rules: ["agentguard.sql"],
    owasp: { top10: ["A03:2021 Injection"], llm: [], mcp: [] },
    fixHint: "Use a parameter.",
    snippet,
  }], { XAI_API_KEY: "server-key-not-used-0001" }, async (_url, init) => {
    sent = String(init?.body);
    return Response.json({ choices: [{ message: { content: "{\"findings\":[]}" } }] });
  });
  assert.match(sent, /req\.body/);
  assert.equal(sent.includes("[redacted]"), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a snippet keeps the original line after a multiline private key", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-key-"));
  fs.writeFileSync(path.join(dir, "app.py"), [
    "before",
    "-----BEGIN RSA PRIVATE KEY-----",
    "MIIEowIBAAKCAQEAprivatekeybodymaterial0001",
    "-----END RSA PRIVATE KEY-----",
    "after-the-key",
    "",
  ].join("\n"));
  const snippet = readSnippet(dir, "app.py", 5, 5);
  assert.match(snippet, /^ {3}5 {2}after-the-key$/m);
  assert.doesNotMatch(snippet, /privatekeybodymaterial0001/);
  assert.doesNotMatch(snippet, /BEGIN RSA PRIVATE KEY/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a snippet stays visible when the checkout path is a symlink", () => {
  const real = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-real-"));
  fs.writeFileSync(path.join(real, "app.ts"), "const value = 1;\n");
  const linkParent = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-link-"));
  const link = path.join(linkParent, "repo");
  fs.symlinkSync(real, link);
  const snippet = readSnippet(link, "app.ts", 1, 1);
  assert.match(snippet, /const value = 1/);
  fs.rmSync(real, { recursive: true, force: true });
  fs.rmSync(linkParent, { recursive: true, force: true });
});

test("info-only findings are not labeled clean", () => {
  assert.equal(scoreRisk(["info"]).label, "low");
  assert.equal(scoreRisk([]).label, "clean");
});

test("trivy retries only when the vulnerability database is the failure", () => {
  assert.equal(trivyFailureNeedsDbRetry("FATAL: vulnerability DB may be missing"), true);
  assert.equal(trivyFailureNeedsDbRetry("permission denied reading Dockerfile"), false);
});

test("shellcheck reports scripts past the cap instead of dropping them silently", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-sh-"));
  for (let index = 0; index < 201; index += 1) {
    fs.writeFileSync(path.join(dir, `script-${String(index)}.sh`), "#!/bin/sh\ntrue\n");
  }
  const listed = listShellFiles(dir);
  assert.equal(listed.files.length, 200);
  assert.equal(listed.omitted, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a workflows file does not throw when actionlint lists targets", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-wf-"));
  fs.mkdirSync(path.join(dir, ".github"));
  fs.writeFileSync(path.join(dir, ".github", "workflows"), "not a directory\n");
  const listed = workflowFiles(dir);
  assert.equal(listed.files.length, 0);
  assert.match(listed.problem ?? "", /not a directory/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("stopping the server kills detached scanner processes", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-stop-"));
  const pending = runIsolated({
    command: "/bin/sleep",
    args: ["30"],
    cwd: home,
    homeDir: home,
    timeoutMs: 20_000,
    maxOutputBytes: 1000,
  });
  await new Promise((resolve) => setTimeout(resolve, 150));
  stopTrackedChildren();
  const result = await pending;
  assert.equal(result.ok, true);
  fs.rmSync(home, { recursive: true, force: true });
});

test("a sample scanned before engines exist is scanned again once they are installed", () => {
  const report = {
    engines: {
      cfgaudit: { state: "skipped", detail: "cfgaudit is not installed", durationMs: 0, findingCount: 0 },
      zizmor: { state: "ok", detail: "zizmor", durationMs: 1, findingCount: 0 },
      actionlint: { state: "skipped", detail: "no GitHub Actions workflows", durationMs: 0, findingCount: 0 },
      opengrep: { state: "ok", detail: "opengrep", durationMs: 1, findingCount: 0 },
      trivy: { state: "ok", detail: "trivy", durationMs: 1, findingCount: 0 },
      shellcheck: { state: "ok", detail: "shellcheck", durationMs: 1, findingCount: 0 },
    },
  } as Report;
  assert.equal(sampleNeedsRescan(report, () => false), false);
  assert.equal(sampleNeedsRescan(report, (id) => id === "cfgaudit"), true);
});

test("the image installs find and uses an init process", () => {
  const dockerfile = fs.readFileSync(path.join(root, "Dockerfile"), "utf8");
  assert.match(dockerfile, /findutils/);
  assert.match(dockerfile, /tini/);
  const installAt = dockerfile.indexOf("findutils");
  const scriptAt = dockerfile.indexOf("install-engines.sh");
  assert.ok(installAt >= 0 && scriptAt > installAt);
});

test("scans past the concurrency limit are refused before a clone", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-limit-"));
  const store = openStore();
  const server = createApp({
    store,
    rulesDir: dir,
    trivyCacheDir: dir,
    webDir: path.join(dir, "web"),
    maxConcurrentScans: 0,
  });
  const port = await new Promise<number>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve(address && typeof address === "object" ? address.port : 0);
    });
  });
  const response = await fetch(`http://127.0.0.1:${String(port)}/api/scans`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://github.com/octocat/Hello-World" }),
  });
  assert.equal(response.status, 429);
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { resolveBinary } from "../src/process/which.ts";
import { opengrepPlugin } from "../src/scanners/opengrep.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const requireEngines = process.env.AGENTGUARD_REQUIRE_ENGINES === "1";

const SSRF_CASES: { call: string; flagged: boolean }[] = [
  { call: "fetch(`/api/reports/${encodeURIComponent(id)}`, { method: \"DELETE\" });", flagged: false },
  { call: "fetch(`/api/items/${encodeURIComponent(id)}`);", flagged: false },
  { call: "fetch('/api/items/' + id);", flagged: false },
  { call: "fetch(\"/api/items/\" + id, { method: \"POST\" });", flagged: false },
  { call: "fetch(\"/api/health\");", flagged: false },
  { call: "fetch(userUrl);", flagged: true },
  { call: "fetch(`https://${host}/items`);", flagged: true },
  { call: "fetch(`//${host}/items`);", flagged: true },
  { call: "fetch('//' + host + '/items');", flagged: true },
  { call: "fetch('/' + rest);", flagged: true },
  { call: "fetch(`/${rest}`);", flagged: true },
  { call: "fetch('/\\\\' + host);", flagged: true },
];

function ssrfSource(): string {
  return [
    "export async function load(id, userUrl, host, rest) {",
    ...SSRF_CASES.map((item) => `  await ${item.call}`),
    "}",
    "",
  ].join("\n");
}

test("agentguard.js-ssrf-fetch ignores same-origin paths and flags host-controlled URLs", { timeout: 120_000 }, async (t) => {
  if (resolveBinary("opengrep") === undefined) {
    if (requireEngines) {
      assert.fail("opengrep is required in this environment");
    }
    t.skip("opengrep is not installed");
    return;
  }
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ssrf-"));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ssrf-home-"));
  try {
    fs.writeFileSync(path.join(repoDir, "client.js"), ssrfSource());
    fs.writeFileSync(path.join(repoDir, "client.ts"), ssrfSource());
    const run = await opengrepPlugin.scan({
      repoDir,
      homeDir,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: homeDir,
    });
    assert.equal(run.status.state, "ok", run.status.detail);
    const expected = SSRF_CASES.flatMap((item, index) => (item.flagged ? [index + 2] : []));
    for (const file of ["client.js", "client.ts"]) {
      const flagged = run.findings
        .filter((finding) => finding.ruleId === "agentguard.js-ssrf-fetch" && finding.path === file)
        .map((finding) => finding.startLine)
        .sort((left, right) => left - right);
      assert.deepEqual(flagged, expected, file);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

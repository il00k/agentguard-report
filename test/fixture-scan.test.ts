import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { resolveBinary } from "../src/process/which.ts";
import { materializePlantedFixture } from "../src/scan/fixture.ts";
import { scanDirectory } from "../src/scan/pipeline.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const requireEngines = process.env.AGENTGUARD_REQUIRE_ENGINES === "1";

test("fixture scan covers planted agent, CI, code, dependency, and shell issues", { timeout: 180_000 }, async () => {
  assert.equal(fs.existsSync(path.join(root, "fixtures", "planted-agent")), false);
  const planted = await materializePlantedFixture();
  const report = await scanDirectory({
    repoDir: planted.dir,
    source: { kind: "fixture", name: "planted-agent" },
    commitSha: null,
    rulesDir: path.join(root, "rules"),
    trivyCacheDir: process.env.TRIVY_CACHE_DIR ?? path.join(root, "data", "trivy-cache"),
    now: new Date("2026-12-17T00:00:00.000Z"),
  }).finally(() => planted.cleanup());
  assert.equal(report.id, ".sample--planted-agent");
  for (const finding of report.findings) {
    assert.ok(finding.owasp.top10.length > 0);
    const aiFinding = finding.engines.includes("cfgaudit")
      || finding.path.includes("AGENTS.md")
      || finding.path.includes(".claude")
      || finding.path.includes("SKILL.md")
      || finding.path.includes(".mcp")
      || finding.rules.some((rule) => rule.includes("llm") || rule.includes("prompt") || rule.includes("instruction-override"));
    if (aiFinding) {
      assert.ok(finding.owasp.llm.length > 0);
      assert.ok(finding.owasp.mcp.length > 0);
    } else {
      assert.equal(finding.owasp.llm.length, 0);
      assert.equal(finding.owasp.mcp.length, 0);
    }
    assert.match(finding.explanation.impact, new RegExp(finding.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.match(finding.explanation.fix, /\S/);
  }
  const rules = new Set(report.findings.flatMap((finding) => finding.rules));
  const expectEngine = (name: "cfgaudit" | "zizmor" | "actionlint" | "opengrep" | "trivy" | "shellcheck", present: () => void) => {
    const status = report.engines[name];
    if (resolveBinary(name)) {
      assert.equal(status.state, "ok", `${name} ${status.detail}`);
      present();
    } else if (requireEngines) {
      assert.fail(`${name} is required in this environment`);
    } else {
      assert.equal(status.state, "skipped");
    }
  };
  expectEngine("cfgaudit", () => {
    assert.equal(rules.has("CFG014"), true);
    assert.equal(rules.has("CFG026"), true);
  });
  expectEngine("zizmor", () => {
    assert.equal([...rules].some((rule) => rule.startsWith("zizmor/")), true);
  });
  expectEngine("actionlint", () => {
    assert.equal([...rules].some((rule) => rule.startsWith("actionlint/")), true);
  });
  expectEngine("opengrep", () => {
    assert.equal(rules.has("agentguard.python-eval"), true);
    assert.equal(rules.has("agentguard.instruction-override"), true);
    assert.equal(rules.has("agentguard.js-llm-to-shell"), true);
  });
  expectEngine("trivy", () => {
    assert.equal([...rules].some((rule) => rule.startsWith("CVE-")), true);
    assert.equal([...rules].some((rule) => rule.startsWith("secret:") || rule.startsWith("DS-")), true);
  });
  expectEngine("shellcheck", () => {
    assert.equal(rules.has("SC2086"), true);
  });
});

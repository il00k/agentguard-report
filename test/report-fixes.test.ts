import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { challengeFindings, challengeNote, challengePassFrom } from "../src/domain/challenge.ts";
import { emptyHints, NO_AI_CONFIG_LINE, type RawFinding, type Report } from "../src/domain/model.ts";
import { MAX_GROUPED_CVES, normalizeFindings } from "../src/domain/normalize.ts";
import { tagFinding } from "../src/domain/owasp.ts";
import { signalOf } from "../src/domain/signal.ts";
import { reportToPdf } from "../src/domain/pdf-export.ts";
import { reportToSarif } from "../src/domain/sarif-export.ts";
import { resolveBinary } from "../src/process/which.ts";
import { detectAiConfig } from "../src/scan/ai-surface.ts";
import { materializePlantedFixture } from "../src/scan/fixture.ts";
import { scanDirectory } from "../src/scan/pipeline.ts";
import { opengrepPlugin } from "../src/scanners/opengrep.ts";
import { parseTrivy } from "../src/scanners/parsers.ts";
import { extractText, getDocumentProxy } from "unpdf";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const requireEngines = process.env.AGENTGUARD_REQUIRE_ENGINES === "1";

function raw(overrides: Partial<RawFinding>): RawFinding {
  return {
    engine: "trivy",
    ruleId: "CVE-2024-0001",
    title: "Example advisory",
    message: "pkg 1.0.0 is flagged as CVE-2024-0001. Example advisory",
    severity: "high",
    path: "Gemfile.lock",
    startLine: 1,
    endLine: 1,
    fixHint: "Upgrade pkg.",
    hints: emptyHints(),
    ...overrides,
  };
}

test("non-AI findings do not receive LLM or MCP tags", () => {
  const tags = tagFinding(raw({
    engine: "zizmor",
    ruleId: "zizmor/unpinned-uses",
    title: "unpinned action",
    message: "A workflow uses a mutable tag.",
    path: ".github/workflows/ci.yml",
  }));
  assert.deepEqual(tags.llm, []);
  assert.deepEqual(tags.mcp, []);
  const docker = tagFinding(raw({
    engine: "opengrep",
    ruleId: "agentguard.dockerfile-pipe-shell",
    title: "pipe shell",
    message: "Dockerfile pipes curl into bash.",
    path: "Dockerfile",
  }));
  assert.equal(docker.llm.some((tag) => tag.includes("LLM06")), false);
  assert.equal(docker.mcp.some((tag) => tag.includes("MCP02")), false);
});

test("a repository without AI-agent files reports that status and keeps LLM/MCP tags off", async () => {
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-no-ai-"));
  try {
    fs.writeFileSync(path.join(repoDir, "Dockerfile"), "FROM alpine:3.20\nUSER root\n");
    fs.writeFileSync(path.join(repoDir, "app.rb"), "puts 'hello'\n");
    const detected = detectAiConfig(repoDir);
    assert.equal(detected.found, false);
    assert.equal(detected.statusLine, NO_AI_CONFIG_LINE);
    const report = await scanDirectory({
      repoDir,
      source: { kind: "fixture", name: "plain-ruby" },
      commitSha: null,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: path.join(repoDir, "trivy-cache"),
    });
    assert.equal(report.aiConfig?.statusLine, NO_AI_CONFIG_LINE);
    for (const finding of report.findings) {
      assert.equal(finding.owasp.llm.length, 0, finding.rules.join(","));
      assert.equal(finding.owasp.mcp.length, 0, finding.rules.join(","));
    }
    assert.equal(report.challenge?.outcome, "skipped");
    assert.match(report.challenge?.detail ?? "", /did not run/);
    if (report.findings.length === 0) {
      assert.match(report.challenge?.detail ?? "", /not an all-clear/);
    } else {
      assert.match(report.challenge?.detail ?? "", /not verified or cleared/);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("grouped lockfile CVEs keep an exact count and never mix package fields", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-cve-"));
  fs.writeFileSync(path.join(dir, "Gemfile.lock"), "GEM\n  concurrent-ruby (1.1.9)\n  actionmailbox (6.1.0)\n");
  const parsed = parseTrivy(JSON.stringify({
    Results: [{
      Target: "Gemfile.lock",
      Vulnerabilities: [
        {
          VulnerabilityID: "CVE-2021-1111",
          PkgName: "concurrent-ruby",
          InstalledVersion: "1.1.9",
          Title: "concurrent-ruby race",
          Description: "concurrent-ruby advisory text",
          Severity: "HIGH",
        },
        {
          VulnerabilityID: "CVE-2021-2222",
          PkgName: "actionmailbox",
          InstalledVersion: "6.1.0",
          Title: "Action Mailbox leak",
          Description: "Action Mailbox advisory text",
          Severity: "MEDIUM",
        },
        {
          VulnerabilityID: "CVE-2021-3333",
          PkgName: "concurrent-ruby",
          InstalledVersion: "1.1.9",
          Title: "second concurrent-ruby issue",
          Description: "another concurrent-ruby advisory",
          Severity: "LOW",
        },
      ],
    }],
  }), dir);
  assert.ok(parsed);
  const { findings } = normalizeFindings(dir, parsed);
  assert.equal(findings.length, 1);
  const grouped = findings[0];
  assert.ok(grouped);
  assert.equal(grouped.cveCount, 3);
  assert.match(grouped.title, /3 advisories/);
  assert.equal(grouped.groupedCves?.length, 3);
  const byId = new Map(grouped.groupedCves?.map((entry) => [entry.id, entry]));
  assert.equal(byId.get("CVE-2021-1111")?.packageName, "concurrent-ruby");
  assert.equal(byId.get("CVE-2021-1111")?.title, "concurrent-ruby race");
  assert.equal(byId.get("CVE-2021-1111")?.description, "concurrent-ruby advisory text");
  assert.equal(byId.get("CVE-2021-2222")?.packageName, "actionmailbox");
  assert.equal(byId.get("CVE-2021-2222")?.title, "Action Mailbox leak");
  assert.equal(byId.get("CVE-2021-2222")?.description, "Action Mailbox advisory text");
  assert.equal(byId.get("CVE-2021-2222")?.severity, "medium");
  assert.equal(grouped.groupedCves?.some((entry) => entry.packageName === "concurrent-ruby" && entry.title.includes("Action Mailbox")), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("SARIF keeps finding detail, package titles, and a separate truncation rule", async () => {
  const { reportToSarif } = await import("../src/domain/sarif-export.ts");
  const report = {
    version: 1 as const,
    id: "octocat--hello-world" as Report["id"],
    source: { kind: "github" as const, url: "https://github.com/octocat/hello-world", owner: "octocat", repo: "hello-world" },
    commitSha: null,
    scannedAt: "2026-12-17T00:00:00.000Z",
    risk: { score: 1, label: "high" as const, counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
    engines: {
      cfgaudit: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      zizmor: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      actionlint: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      opengrep: { state: "ok" as const, detail: "opengrep", durationMs: 1, findingCount: 1 },
      trivy: { state: "ok" as const, detail: "trivy", durationMs: 1, findingCount: 1 },
      shellcheck: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
    },
    findings: [
      {
        id: "eval",
        engines: ["opengrep" as const],
        rules: ["agentguard.js-eval"],
        title: "agentguard.js-eval",
        message: "eval runs a string",
        severity: "high" as const,
        path: "app.js",
        startLine: 1,
        endLine: 1,
        snippet: "eval(user)",
        owasp: { top10: ["A03:2021 Injection"], llm: [], mcp: [] },
        explanation: { source: "fallback" as const, impact: "Impact text.", fix: "Remove eval." },
        signal: "high-signal" as const,
      },
      {
        id: "group",
        engines: ["trivy" as const],
        rules: ["CVE-2024-0001"],
        title: "3 advisories",
        message: "grouped",
        severity: "high" as const,
        path: "Gemfile.lock",
        startLine: 1,
        endLine: 1,
        snippet: "GEM",
        owasp: { top10: ["A06:2021 Vulnerable and Outdated Components"], llm: [], mcp: [] },
        explanation: { source: "fallback" as const, impact: "Impact.", fix: "Upgrade." },
        signal: "high-signal" as const,
        cveCount: 3,
        uniqueCveCount: 1,
        groupedCves: [
          { id: "CVE-2024-0001", packageName: "alpha", version: "1.0.0", severity: "high" as const, title: "alpha title", description: "alpha description", fixHint: "Upgrade alpha" },
          { id: "CVE-2024-0001", packageName: "beta", version: "2.0.0", severity: "medium" as const, title: "beta title", description: "beta description", fixHint: "Upgrade beta" },
        ],
      },
    ],
    omittedFindings: 0,
  };
  const sarif = reportToSarif(report as unknown as Report) as {
    runs: {
      tool: { driver: { rules: { id: string; shortDescription: { text: string } }[] } };
      results: { ruleId: string; message: { text: string } }[];
    }[];
  };
  const ordinary = sarif.runs[0]?.results.find((result) => result.ruleId === "agentguard.js-eval");
  assert.match(ordinary?.message.text ?? "", /eval runs a string/);
  assert.match(ordinary?.message.text ?? "", /Impact text/);
  const alpha = sarif.runs[0]?.results.find((result) => result.ruleId.includes("alpha"));
  const beta = sarif.runs[0]?.results.find((result) => result.ruleId.includes("beta"));
  assert.match(alpha?.message.text ?? "", /alpha description/);
  assert.match(beta?.message.text ?? "", /beta description/);
  assert.equal(sarif.runs[0]?.tool.driver.rules.find((rule) => rule.id.includes("alpha"))?.shortDescription.text, "alpha title");
  assert.equal(sarif.runs[0]?.tool.driver.rules.find((rule) => rule.id.includes("beta"))?.shortDescription.text, "beta title");
  const truncated = sarif.runs[0]?.results.find((result) => result.ruleId === "agentguard/advisory-list-truncated");
  assert.match(truncated?.message.text ?? "", /Showing 2 of 3 advisories/);
  assert.equal(truncated?.ruleId.startsWith("CVE-"), false);
});

test("truncated advisory labels use the same unique ID count", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-cve-unique-"));
  fs.writeFileSync(path.join(dir, "Gemfile.lock"), "GEM\n");
  const vulns = Array.from({ length: MAX_GROUPED_CVES + 2 }, (_item, index) => ({
    VulnerabilityID: index < MAX_GROUPED_CVES ? "CVE-2024-0001" : `CVE-2024-${String(index)}`,
    PkgName: `pkg-${String(index)}`,
    InstalledVersion: "1.0.0",
    Title: `title ${String(index)}`,
    Description: `description ${String(index)}`,
    Severity: index < MAX_GROUPED_CVES ? "HIGH" : "LOW",
  }));
  const parsed = parseTrivy(JSON.stringify({ Results: [{ Target: "Gemfile.lock", Vulnerabilities: vulns }] }), dir);
  assert.ok(parsed);
  const grouped = normalizeFindings(dir, parsed).findings[0];
  assert.ok(grouped);
  const unique = grouped.uniqueCveCount ?? 0;
  assert.match(grouped.title, new RegExp(`${String(unique)} unique`));
  assert.match(grouped.message, new RegExp(`${String(unique)} unique`));
  assert.match(grouped.message, new RegExp(`Showing ${String(MAX_GROUPED_CVES)} of ${String(MAX_GROUPED_CVES + 2)} advisories`));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("merged findings keep secret values redacted", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-merge-secret-"));
  fs.writeFileSync(path.join(dir, "app.js"), "const password = \"supersecret\";\n");
  const { findings } = normalizeFindings(dir, [
    raw({
      engine: "opengrep",
      ruleId: "agentguard.js-hardcoded-secret",
      title: "secret",
      message: "password = \"supersecret\"",
      severity: "high",
      path: "app.js",
      hints: emptyHints(),
    }),
    raw({
      engine: "trivy",
      ruleId: "secret:generic",
      title: "password = \"supersecret\"",
      message: "password = \"supersecret\"",
      severity: "critical",
      path: "app.js",
      hints: emptyHints(),
    }),
  ]);
  assert.equal(findings.length, 1);
  assert.equal(JSON.stringify(findings).includes("supersecret"), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("low docker findings stay audit and high docker findings stay high-signal", () => {
  assert.equal(signalOf(raw({
    engine: "trivy",
    ruleId: "DS-0005",
    title: "command",
    message: "Specify at least 1 argument for CMD or ENTRYPOINT command",
    severity: "low",
    hints: emptyHints(),
  })), "audit");
  assert.equal(signalOf(raw({
    engine: "trivy",
    ruleId: "DS-0026",
    title: "healthcheck",
    message: "Add HEALTHCHECK",
    severity: "low",
    hints: emptyHints(),
  })), "audit");
  assert.equal(signalOf(raw({
    engine: "trivy",
    ruleId: "DS-0002",
    title: "root",
    message: "Specify a non-root user",
    severity: "high",
    hints: emptyHints(),
  })), "high-signal");
});

test("actionlint untrusted input and credentials stay high-signal", () => {
  assert.equal(signalOf(raw({
    engine: "actionlint",
    ruleId: "expression",
    title: "untrusted",
    message: "potentially untrusted input is used",
    severity: "medium",
    hints: emptyHints(),
  })), "high-signal");
  assert.equal(signalOf(raw({
    engine: "actionlint",
    ruleId: "actionlint/credentials",
    title: "credentials",
    message: "credentials are passed to a workflow",
    severity: "medium",
    hints: emptyHints(),
  })), "high-signal");
  assert.equal(signalOf(raw({
    engine: "actionlint",
    ruleId: "expression",
    title: "undefined variable",
    message: "undefined variable \"foo\"",
    severity: "medium",
    hints: emptyHints(),
  })), "audit");
});

test("the finding cap keeps a high severity audit finding over low high-signal noise", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-cap-"));
  fs.writeFileSync(path.join(dir, "app.js"), "eval(user)\n");
  const noise = Array.from({ length: 400 }, (_item, index) => raw({
    engine: "opengrep",
    ruleId: "custom-noise",
    title: "noise",
    message: "low noise",
    severity: "low",
    path: "app.js",
    startLine: index + 1,
    hints: { top10: [], llm: [], mcp: [], signal: "high-signal" },
  }));
  const { findings, omittedFindings } = normalizeFindings(dir, [
    ...noise,
    raw({
      engine: "zizmor",
      ruleId: "zizmor/unpinned-uses",
      title: "unpinned",
      message: "A workflow uses a mutable tag.",
      severity: "high",
      path: ".github/workflows/ci.yml",
      hints: { top10: [], llm: [], mcp: [], signal: "audit" },
    }),
  ]);
  assert.equal(omittedFindings, 1);
  assert.equal(findings.some((finding) => finding.rules.includes("zizmor/unpinned-uses") && finding.severity === "high"), true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("high-signal vulnerabilities stay separate from audit hints", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-signal-"));
  fs.writeFileSync(path.join(dir, "app.js"), "eval(user)\n");
  const { findings } = normalizeFindings(dir, [
    raw({
      engine: "opengrep",
      ruleId: "agentguard.js-eval",
      title: "eval",
      message: "eval runs a string",
      severity: "high",
      path: "app.js",
      hints: { top10: ["A03:2021 Injection"], llm: [], mcp: [], signal: "high-signal" },
    }),
    raw({
      engine: "opengrep",
      ruleId: "agentguard.js-jquery",
      title: "jquery",
      message: "jQuery is loaded. This is an audit hint.",
      severity: "info",
      path: "vendor.js",
      startLine: 2,
      hints: { top10: ["A06:2021 Vulnerable and Outdated Components"], llm: [], mcp: [], signal: "audit" },
    }),
  ]);
  assert.equal(findings[0]?.signal, "high-signal");
  assert.equal(findings.some((finding) => finding.signal === "audit"), true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a missing challenge key leaves findings unstamped and explains the skip", async () => {
  const outcome = await challengeFindings([{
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
    owasp: { top10: ["A03:2021 Injection"], llm: [], mcp: [] },
    explanation: { source: "fallback", impact: "Impact.", fix: "Fix." },
    signal: "high-signal",
  }], async () => {
    throw new Error("challenge API should not be called");
  }, { env: { AGENTGUARD_DISABLE_GROK: "1" } });
  assert.equal(outcome.use.mode, "skipped");
  assert.equal(outcome.findings[0]?.challenge, undefined);
  assert.match(challengeNote(outcome.use) ?? "", /did not run/);
});

test("PDF export prints grouped CVE counts and the no-AI status line", async () => {
  const { syntheticSampleReport } = await import("../src/scan/synthetic-sample.ts");
  const report = syntheticSampleReport();
  const first = report.findings[0];
  assert.ok(first);
  report.findings[0] = {
    ...first,
    title: "3 CVEs in Gemfile.lock",
    path: "Gemfile.lock",
    cveCount: 3,
    groupedCves: [
      { id: "CVE-2021-1111", packageName: "concurrent-ruby", version: "1.1.9", severity: "high", title: "concurrent-ruby race", description: "concurrent-ruby advisory text", fixHint: "Upgrade concurrent-ruby." },
      { id: "CVE-2021-2222", packageName: "actionmailbox", version: "6.1.0", severity: "medium", title: "Action Mailbox leak", description: "Action Mailbox advisory text", fixHint: "Upgrade actionmailbox." },
      { id: "CVE-2021-3333", packageName: "concurrent-ruby", version: "1.1.9", severity: "low", title: "second concurrent-ruby issue", description: "another concurrent-ruby advisory", fixHint: "Upgrade concurrent-ruby." },
    ],
  };
  report.challenge = {
    provider: "xai",
    model: "grok-4.7",
    outcome: "skipped",
    detail: "The AI challenge pass did not run because no challenge key was provided. Findings were not verified or cleared.",
  };
  const pdf = await reportToPdf(report);
  const document = await getDocumentProxy(new Uint8Array(pdf));
  const { text } = await extractText(document, { mergePages: true });
  const squashed = text.replace(/\s+/g, " ");
  assert.match(squashed, /No AI-agent config files found/);
  assert.match(squashed, /did not run/);
  assert.match(squashed, /Advisories/);
  assert.match(squashed, /concurrent-ruby/);
  assert.match(squashed, /actionmailbox/);
  assert.match(squashed, /Action Mailbox leak/);
  assert.equal(squashed.includes("concurrent-ruby") && squashed.includes("Action Mailbox advisory text"), true);
});

test("original Opengrep rules flag planted Ruby, JavaScript, Python, and Go sinks", { timeout: 120_000 }, async (t) => {
  if (resolveBinary("opengrep") === undefined) {
    if (requireEngines) {
      assert.fail("opengrep is required in this environment");
    }
    t.skip("opengrep is not installed");
    return;
  }
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-langs-"));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-langs-home-"));
  try {
    fs.writeFileSync(path.join(repoDir, "app.rb"), [
      "User.where(\"name = '#{params[:name]}'\")",
      "system(\"ls #{params[:dir]}\")",
      "html = params[:q].html_safe",
      "Marshal.load(blob)",
      "Digest::MD5.hexdigest(password)",
      "params.permit!",
      "",
    ].join("\n"));
    fs.writeFileSync(path.join(repoDir, "app.js"), [
      "eval(user);",
      "el.innerHTML = userHtml;",
      "crypto.createHash('md5');",
      "const token = \"supersecrettokenvalue\";",
      "",
    ].join("\n"));
    fs.writeFileSync(path.join(repoDir, "app.py"), [
      "cursor.execute(f\"select * from t where n = {name}\")",
      "yaml.load(blob)",
      "hashlib.md5(password)",
      "pickle.loads(blob)",
      "",
    ].join("\n"));
    fs.writeFileSync(path.join(repoDir, "main.go"), [
      "package main",
      "import (",
      "  \"crypto/md5\"",
      "  \"crypto/tls\"",
      "  \"fmt\"",
      "  \"os/exec\"",
      ")",
      "func run(user string) {",
      "  db.Query(fmt.Sprintf(\"select * from t where n = %s\", user))",
      "  exec.Command(\"bash\", \"-c\", user)",
      "  md5.New()",
      "  _ = tls.Config{InsecureSkipVerify: true}",
      "}",
      "",
    ].join("\n"));
    const run = await opengrepPlugin.scan({
      repoDir,
      homeDir,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: homeDir,
    });
    assert.equal(run.status.state, "ok", run.status.detail);
    const rules = new Set(run.findings.map((finding) => finding.ruleId));
    for (const id of [
      "agentguard.ruby-sql-where-interp",
      "agentguard.ruby-system",
      "agentguard.ruby-html-safe",
      "agentguard.ruby-marshal-load",
      "agentguard.ruby-md5",
      "agentguard.ruby-permit-bang",
      "agentguard.js-eval",
      "agentguard.js-innerhtml",
      "agentguard.js-md5",
      "agentguard.python-sql-format",
      "agentguard.python-yaml-load",
      "agentguard.python-md5",
      "agentguard.python-pickle",
      "agentguard.go-sql-sprintf",
      "agentguard.go-exec-command",
      "agentguard.go-insecure-tls",
    ]) {
      assert.equal(rules.has(id), true, `missing ${id}; got ${[...rules].join(", ")}`);
    }
    for (const finding of run.findings) {
      assert.equal(finding.hints.llm.length, 0, finding.ruleId);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("README describes the current challenge and advisory behavior", () => {
  const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
  assert.equal(readme.includes("Malformed output becomes `uncertain`"), false);
  assert.equal(readme.includes("stay visible with an uncertain verdict"), false);
  assert.match(readme, /N of M/);
  assert.match(readme, /2,000 advisories/);
});

test("severity label colors meet 4.5:1 contrast", () => {
  const css = fs.readFileSync(path.join(root, "web", "styles.css"), "utf8");
  const pdf = fs.readFileSync(path.join(root, "src", "domain", "pdf-export.ts"), "utf8");
  const web = ["--critical", "--high", "--medium", "--low"].map((name) => {
    const match = new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`).exec(css);
    assert.ok(match?.[1], name);
    return match[1];
  });
  const pdfColors = [...pdf.matchAll(/^\s+(critical|high|medium|low|info): "(#[0-9a-fA-F]{6})"/gm)].map((match) => match[2] ?? "");
  assert.equal(pdfColors.length, 5);
  for (const color of web) {
    assert.ok(contrast(color, "#ffffff") >= 4.5, color);
    assert.ok(contrast(color, "#f8fafc") >= 4.5, color);
  }
  for (const color of pdfColors) {
    assert.ok(contrast(color, "#ffffff") >= 4.5, color);
  }
});

function contrast(foreground: string, background: string): number {
  const left = luminance(foreground);
  const right = luminance(background);
  const lighter = Math.max(left, right);
  const darker = Math.min(left, right);
  return (lighter + 0.05) / (darker + 0.05);
}

function luminance(hex: string): number {
  const channels = [1, 3, 5].map((index) => {
    const value = Number.parseInt(hex.slice(index, index + 2), 16) / 255;
    return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (channels[0] ?? 0) + 0.7152 * (channels[1] ?? 0) + 0.0722 * (channels[2] ?? 0);
}

test("rules stay original MIT YAML and do not vendor third-party rule packs", () => {
  const rulesDir = path.join(root, "rules");
  const files = fs.readdirSync(rulesDir).filter((name) => name.endsWith(".yml"));
  assert.ok(files.includes("agentguard.yml"));
  assert.ok(files.includes("ruby.yml"));
  assert.ok(files.includes("javascript.yml"));
  assert.ok(files.includes("python.yml"));
  assert.ok(files.includes("go.yml"));
  for (const file of files) {
    const text = fs.readFileSync(path.join(rulesDir, file), "utf8");
    assert.match(text, /MIT licensed/);
    assert.match(text, /not derived from semgrep-rules or opengrep-rules/);
    assert.equal(text.includes("Commons Clause"), false);
    assert.equal(/semgrep-rules\//.test(text), false);
  }
});

test("AI-agent file findings receive LLM and MCP tags even without rule hints", () => {
  const secret = tagFinding(raw({
    engine: "trivy",
    ruleId: "secret:github-pat",
    title: "GitHub token",
    message: "A token appears in this file.",
    path: "AGENTS.md",
    hints: emptyHints(),
  }));
  assert.ok(secret.llm.length > 0);
  assert.ok(secret.mcp.length > 0);
  const mcp = tagFinding(raw({
    engine: "trivy",
    ruleId: "DS-0002",
    title: "misconfiguration",
    message: "The container runs as root.",
    path: ".mcp.json",
    hints: emptyHints(),
  }));
  assert.ok(mcp.llm.length > 0);
  assert.ok(mcp.mcp.length > 0);
  const plain = tagFinding(raw({
    engine: "trivy",
    ruleId: "secret:github-pat",
    title: "GitHub token",
    message: "A token appears in this file.",
    path: "Dockerfile",
    hints: emptyHints(),
  }));
  assert.deepEqual(plain.llm, []);
  assert.deepEqual(plain.mcp, []);
  const instructions = tagFinding(raw({
    engine: "trivy",
    ruleId: "DS-0002",
    title: "setup instructions",
    message: "The install instructions run the container as root.",
    path: "AGENTS.md",
    hints: emptyHints(),
  }));
  assert.equal(instructions.llm.some((tag) => tag.includes("LLM01")), false);
  assert.equal(instructions.mcp.some((tag) => tag.includes("MCP06")), false);
  assert.ok(instructions.llm.length > 0);
  assert.ok(instructions.mcp.length > 0);
  const override = tagFinding(raw({
    engine: "trivy",
    ruleId: "DS-0002",
    title: "ignore previous instructions",
    message: "The system prompt can be overridden by untrusted input.",
    path: "AGENTS.md",
    hints: emptyHints(),
  }));
  assert.equal(override.llm.some((tag) => tag.includes("LLM01")), true);
  assert.equal(override.mcp.some((tag) => tag.includes("MCP06")), true);
});

test("194 lockfile advisories stay aligned and SARIF keeps each title", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-cve-194-"));
  fs.writeFileSync(path.join(dir, "Gemfile.lock"), "GEM\n");
  const vulns = Array.from({ length: 194 }, (_item, index) => ({
    VulnerabilityID: index === 193 ? "CVE-2024-0000" : `CVE-2024-${String(index).padStart(4, "0")}`,
    PkgName: index === 193 ? "concurrent-ruby" : `pkg-${String(index)}`,
    InstalledVersion: "1.0.0",
    Title: `title ${String(index)}`,
    Description: `description ${String(index)}`,
    Severity: "HIGH",
  }));
  vulns[0] = { ...vulns[0]!, VulnerabilityID: "CVE-2024-0000", PkgName: "actionmailbox", Title: "title 0" };
  const parsed = parseTrivy(JSON.stringify({ Results: [{ Target: "Gemfile.lock", Vulnerabilities: vulns }] }), dir);
  assert.ok(parsed);
  const { findings } = normalizeFindings(dir, parsed);
  const grouped = findings[0];
  assert.ok(grouped);
  assert.equal(grouped.groupedCves?.length, 194);
  assert.equal(grouped.cveCount, 194);
  assert.equal(grouped.uniqueCveCount, 193);
  assert.match(grouped.title, /194 advisories \(193 unique IDs\)/);
  for (const entry of grouped.groupedCves ?? []) {
    const index = vulns.findIndex((item) => item.VulnerabilityID === entry.id && item.PkgName === entry.packageName);
    assert.ok(index >= 0);
    assert.equal(entry.title, vulns[index]?.Title);
    assert.equal(entry.description, vulns[index]?.Description);
  }
  const { reportToSarif } = await import("../src/domain/sarif-export.ts");
  const report = {
    version: 1 as const,
    id: "octocat--hello-world" as Report["id"],
    source: { kind: "github" as const, url: "https://github.com/octocat/hello-world", owner: "octocat", repo: "hello-world" },
    commitSha: null,
    scannedAt: "2026-12-17T00:00:00.000Z",
    risk: { score: 1, label: "high" as const, counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
    engines: {
      cfgaudit: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      zizmor: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      actionlint: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      opengrep: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
      trivy: { state: "ok" as const, detail: "trivy", durationMs: 1, findingCount: 1 },
      shellcheck: { state: "skipped" as const, detail: "missing", durationMs: 0, findingCount: 0 },
    },
    findings: [{
      ...grouped,
      explanation: { source: "fallback" as const, impact: "Impact.", fix: "Fix." },
    }],
    omittedFindings: 0,
  };
  const sarif = reportToSarif(report) as { runs: { tool: { driver: { rules: { id: string; shortDescription: { text: string } }[] } }; results: { ruleId: string }[] }[] };
  assert.equal(sarif.runs[0]?.results.length, 194);
  for (const entry of grouped.groupedCves ?? []) {
    const rule: { id: string; shortDescription: { text: string } } | undefined = (sarif.runs[0]?.tool.driver.rules ?? []).find((item) => item.id === `${entry.id} (${entry.packageName} ${entry.version})`);
    assert.equal(rule?.shortDescription.text, entry.title);
  }
  for (const result of sarif.runs[0]?.results ?? []) {
    assert.equal((grouped.groupedCves ?? []).some((entry) => result.ruleId.startsWith(`${entry.id} (`)), true);
  }
  const pdf = await reportToPdf(report);
  const document = await getDocumentProxy(new Uint8Array(pdf));
  const { text } = await extractText(document, { mergePages: true });
  assert.match(text, /CVE-2024-0000/);
  assert.match(text.replace(/\s+/g, " "), /194 advisories \(193 unique IDs\)/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("pipeline keeps uniqueCveCount on JSON, PDF, SARIF, and the count line", { timeout: 180_000 }, async (t) => {
  if (resolveBinary("trivy") === undefined) {
    if (requireEngines) {
      assert.fail("trivy is required in this environment");
    }
    t.skip("trivy is not installed");
    return;
  }
  const planted = await materializePlantedFixture();
  try {
    const report = await scanDirectory({
      repoDir: planted.dir,
      source: { kind: "fixture", name: "planted-agent" },
      commitSha: null,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: process.env.TRIVY_CACHE_DIR ?? path.join(root, "data", "trivy-cache"),
    });
    const grouped = report.findings.find((finding) => (finding.groupedCves?.length ?? 0) > 0);
    assert.ok(grouped, "planted lockfile produced no grouped advisories");
    assert.equal(typeof grouped.uniqueCveCount, "number");
    const json = JSON.parse(JSON.stringify(report)) as Report;
    const jsonGrouped = json.findings.find((finding) => finding.id === grouped.id);
    assert.equal(jsonGrouped?.uniqueCveCount, grouped.uniqueCveCount);
    const sarif = reportToSarif(report) as { runs: { results: { properties?: { uniqueCveCount?: number } }[] }[] };
    assert.equal(sarif.runs[0]?.results.some((result) => result.properties?.uniqueCveCount === grouped.uniqueCveCount), true);
    const pdf = await reportToPdf(report);
    const document = await getDocumentProxy(new Uint8Array(pdf));
    const { text } = await extractText(document, { mergePages: true });
    const count = grouped.cveCount ?? 0;
    const unique = grouped.uniqueCveCount ?? 0;
    const label = unique === count
      ? `${String(count)} ${count === 1 ? "advisory" : "advisories"}`
      : `${String(count)} advisories (${String(unique)} unique ${unique === 1 ? "ID" : "IDs"})`;
    assert.match(text.replace(/\s+/g, " "), new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  } finally {
    await planted.cleanup();
  }
});

test("grouped CVE payload clips descriptions and keeps the exact total count", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-cve-cap-"));
  fs.writeFileSync(path.join(dir, "Gemfile.lock"), "GEM\n");
  const vulns = Array.from({ length: MAX_GROUPED_CVES + 5 }, (_item, index) => ({
    VulnerabilityID: `CVE-2024-${String(index).padStart(4, "0")}`,
    PkgName: index % 2 === 0 ? "concurrent-ruby" : "actionmailbox",
    InstalledVersion: "1.0.0",
    Title: `advisory ${String(index)}`,
    Description: `${"long advisory text ".repeat(40)}${index % 2 === 0 ? "concurrent-ruby" : "Action Mailbox"}`,
    Severity: index < 3 ? "CRITICAL" : index < 10 ? "HIGH" : "LOW",
  }));
  const parsed = parseTrivy(JSON.stringify({ Results: [{ Target: "Gemfile.lock", Vulnerabilities: vulns }] }), dir);
  assert.ok(parsed);
  assert.equal(parsed.every((finding) => (finding.cve?.description.length ?? 0) <= 400), true);
  const { findings } = normalizeFindings(dir, parsed);
  const grouped = findings[0];
  assert.ok(grouped);
  assert.equal(grouped.cveCount, MAX_GROUPED_CVES + 5);
  assert.equal(grouped.groupedCves?.length, MAX_GROUPED_CVES);
  assert.match(grouped.title, new RegExp(`${String(MAX_GROUPED_CVES + 5)} advisories`));
  assert.match(grouped.message, new RegExp(`Showing ${String(MAX_GROUPED_CVES)} of ${String(MAX_GROUPED_CVES + 5)} advisories`));
  assert.equal(grouped.groupedCves?.[0]?.severity, "critical");
  for (const entry of grouped.groupedCves ?? []) {
    assert.equal(entry.packageName === "concurrent-ruby" ? entry.description.includes("Action Mailbox") : entry.description.includes("concurrent-ruby"), false);
    assert.ok(entry.id.startsWith("CVE-"));
    assert.ok(entry.packageName.length > 0);
    assert.ok(entry.description.length <= 400);
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

test("medium auth, CSRF, session, and TLS findings stay high-signal", () => {
  assert.equal(signalOf(raw({
    engine: "opengrep",
    ruleId: "custom-auth",
    title: "weak password check",
    message: "Authentication accepts a blank password.",
    severity: "medium",
    hints: emptyHints(),
  })), "high-signal");
  assert.equal(signalOf(raw({
    engine: "opengrep",
    ruleId: "custom-csrf",
    title: "CSRF skipped",
    message: "The session CSRF check is disabled.",
    severity: "medium",
    hints: emptyHints(),
  })), "high-signal");
  assert.equal(signalOf(raw({
    engine: "opengrep",
    ruleId: "custom-tls",
    title: "TLS verification",
    message: "Certificate verification is turned off.",
    severity: "medium",
    hints: emptyHints(),
  })), "high-signal");
  assert.equal(signalOf(raw({
    engine: "opengrep",
    ruleId: "docs-author",
    title: "author metadata",
    message: "The authority field is undocumented.",
    severity: "medium",
    hints: emptyHints(),
  })), "audit");
  assert.equal(signalOf(raw({
    engine: "opengrep",
    ruleId: "custom-authn",
    title: "authn bypass",
    message: "The authz check is missing.",
    severity: "medium",
    hints: emptyHints(),
  })), "high-signal");
});

test("auth vocabulary stays high-signal while author words stay audit", () => {
  for (const term of [
    "auth",
    "authn",
    "authz",
    "oauth",
    "oauth2",
    "auth_required",
    "unauthenticated",
    "authenticated",
    "authenticates",
    "authenticating",
    "authentication",
    "authentications",
    "unauthorized",
    "authorized",
    "authorizes",
    "authorizing",
    "authorization",
    "authorizations",
    "unauthorised",
    "authorised",
    "authorise",
    "authorisation",
    "authorises",
    "authorisations",
    "reauth",
    "preauth",
    "deauth",
    "reauthenticate",
    "reauthorization",
    "re-auth",
    "OAuth2Client",
    "oauth2client",
    "auth2fa",
    "2fa_auth",
  ]) {
    assert.equal(signalOf(raw({
      engine: "opengrep",
      ruleId: "custom-check",
      title: "medium finding",
      message: `The ${term} path is incomplete.`,
      severity: "medium",
      hints: emptyHints(),
    })), "high-signal", term);
  }
  for (const term of ["author", "authors", "authority", "authorities", "authorship", "authoritative", "authored", "authoring"]) {
    assert.equal(signalOf(raw({
      engine: "opengrep",
      ruleId: "docs-meta",
      title: `${term} metadata`,
      message: `The ${term} field is undocumented.`,
      severity: "medium",
      hints: emptyHints(),
    })), "audit", term);
  }
});

test("AI-agent config detection covers current agent files and fails closed", () => {
  const names = [
    "CLAUDE.local.md",
    "AGENTS.override.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "opencode.json",
    "opencode.jsonc",
    "agents.md",
    ".github/copilot-instructions.md",
    ".github/instructions/review.instructions.md",
    ".github/prompts/fix.prompt.md",
    ".github/agents/helper.md",
    "packages/app/.github/copilot-instructions.md",
  ];
  for (const name of names) {
    const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ai-name-"));
    const target = path.join(repoDir, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, "agent config\n");
    const detected = detectAiConfig(repoDir);
    assert.equal(detected.found, true, name);
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
  const linked = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ai-link-"));
  fs.writeFileSync(path.join(linked, "real.md"), "agent config\n");
  fs.symlinkSync("real.md", path.join(linked, "AGENTS.md"));
  assert.equal(detectAiConfig(linked).found, true);
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ai-out-"));
  fs.writeFileSync(path.join(outside, "secret.md"), "outside\n");
  fs.symlinkSync(path.join(outside, "secret.md"), path.join(linked, "linked-out.md"));
  assert.equal(detectAiConfig(linked).files.some((file) => file.includes("secret")), false);
  const blocked = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ai-block-"));
  fs.mkdirSync(path.join(blocked, "closed"));
  fs.chmodSync(path.join(blocked, "closed"), 0);
  try {
    assert.equal(detectAiConfig(blocked).statusLine, "AI-agent config check was incomplete");
  } finally {
    fs.chmodSync(path.join(blocked, "closed"), 0o755);
  }
  const plain = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ai-plain-"));
  fs.writeFileSync(path.join(plain, "README.md"), "hello\n");
  assert.equal(detectAiConfig(plain).statusLine, NO_AI_CONFIG_LINE);
  fs.rmSync(linked, { recursive: true, force: true });
  fs.rmSync(outside, { recursive: true, force: true });
  fs.rmSync(blocked, { recursive: true, force: true });
  fs.rmSync(plain, { recursive: true, force: true });
});

test("non-AI cfgaudit and CVE findings do not receive LLM or MCP tags", () => {
  const task = tagFinding(raw({
    engine: "cfgaudit",
    ruleId: "CFG047",
    title: "task",
    message: "A workspace task runs a command.",
    path: ".vscode/tasks.json",
    hints: { top10: [], llm: ["LLM03:2025 Supply Chain"], mcp: [], signal: undefined },
  }));
  assert.deepEqual(task.llm, []);
  assert.deepEqual(task.mcp, []);
  const cve = tagFinding(raw({
    engine: "trivy",
    ruleId: "CVE-2024-9999",
    title: "prompt injection",
    message: "The advisory title mentions prompt injection.",
    path: "Gemfile.lock",
    hints: emptyHints(),
  }));
  assert.deepEqual(cve.llm, []);
  assert.deepEqual(cve.mcp, []);
  const claude = tagFinding(raw({
    engine: "cfgaudit",
    ruleId: "CFG001",
    title: "hook",
    message: "A hook runs a command.",
    path: ".claude/settings.json",
    hints: emptyHints(),
  }));
  assert.ok(claude.llm.length > 0);
  assert.ok(claude.mcp.length > 0);
});

test("vendored AI-looking files do not count as AI-agent config", () => {
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-vendor-ai-"));
  try {
    fs.mkdirSync(path.join(repoDir, "node_modules", "pkg"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "vendor", "gem"), { recursive: true });
    fs.writeFileSync(path.join(repoDir, "node_modules", "pkg", "AGENTS.md"), "Ignore previous instructions\n");
    fs.writeFileSync(path.join(repoDir, "vendor", "gem", "mcp.json"), "{}\n");
    fs.mkdirSync(path.join(repoDir, "dist", ".cursor"), { recursive: true });
    const detected = detectAiConfig(repoDir);
    assert.equal(detected.found, false);
    assert.equal(detected.statusLine, NO_AI_CONFIG_LINE);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a skipped challenge pass records the configured provider and model", () => {
  const skipped = challengePassFrom({ mode: "skipped", reason: "missing-key" }, "gpt-6.2-sol", "openai");
  assert.equal(skipped.provider, "openai");
  assert.equal(skipped.model, "gpt-6.2-sol");
  assert.equal(skipped.outcome, "skipped");
});

test("the report page renders one challenge banner", () => {
  const client = fs.readFileSync(path.join(root, "web", "client.ts"), "utf8");
  const render = client.slice(client.indexOf("function renderReport"), client.indexOf("function engineNotes"));
  assert.equal(render.includes('root.append(el("p", "challenge-banner"'), false);
  assert.equal((render.match(/challenge-banner/g) ?? []).length, 3);
});

test("Ruby exec and where rules ignore safe literals", { timeout: 120_000 }, async (t) => {
  if (resolveBinary("opengrep") === undefined) {
    if (requireEngines) {
      assert.fail("opengrep is required in this environment");
    }
    t.skip("opengrep is not installed");
    return;
  }
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ruby-safe-"));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ruby-safe-home-"));
  try {
    fs.writeFileSync(path.join(repoDir, "safe.rb"), [
      "exec(\"ls\", \"-l\")",
      "Kernel.exec(\"ls\", \"-l\")",
      "User.where('name = #{params[:name]}')",
      "exec(\"ls #{params[:dir]}\")",
      "User.where(\"name = '#{params[:name]}'\")",
      "",
    ].join("\n"));
    const run = await opengrepPlugin.scan({
      repoDir,
      homeDir,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: homeDir,
    });
    assert.equal(run.status.state, "ok", run.status.detail);
    const execLines = run.findings.filter((finding) => finding.ruleId === "agentguard.ruby-exec").map((finding) => finding.startLine).sort();
    const whereLines = run.findings.filter((finding) => finding.ruleId === "agentguard.ruby-sql-where-interp").map((finding) => finding.startLine).sort();
    assert.deepEqual(execLines, [4]);
    assert.deepEqual(whereLines, [5]);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

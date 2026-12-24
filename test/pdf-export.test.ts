import assert from "node:assert/strict";
import test from "node:test";
import { extractText, getDocumentProxy } from "unpdf";
import { SAMPLE_NOTICE } from "../src/domain/fix-prompt.ts";
import { reportIdFor, type EngineId, type EngineStatus, type Finding, type Report } from "../src/domain/model.ts";
import { pdfDownloadFilename, reportToPdf } from "../src/domain/pdf-export.ts";
import { syntheticSampleReport } from "../src/scan/synthetic-sample.ts";

const SAFE_FILENAME = /^[A-Za-z0-9._-]+\.pdf$/;

function engines(overrides: Partial<Record<EngineId, EngineStatus>> = {}): Record<EngineId, EngineStatus> {
  const ok = (detail: string): EngineStatus => ({ state: "ok", detail, durationMs: 5, findingCount: 0 });
  return {
    cfgaudit: ok("cfgaudit 1.24.0"),
    zizmor: ok("zizmor 1.33.1"),
    actionlint: ok("actionlint 1.7.12"),
    opengrep: ok("opengrep 2.1.0"),
    trivy: ok("trivy 0.77.0"),
    shellcheck: ok("shellcheck 0.10.0"),
    ...overrides,
  };
}

function finding(overrides: Partial<Finding> & Pick<Finding, "id" | "title" | "severity">): Finding {
  return {
    engines: ["opengrep"],
    rules: ["agentguard.python-eval"],
    message: "eval runs a string built from request input.",
    path: "src/handler.py",
    startLine: 4,
    endLine: 4,
    snippet: "eval(user_code)",
    owasp: {
      top10: ["A03:2021 Injection"],
      llm: ["LLM05:2025 Improper Output Handling"],
      mcp: ["MCP05:2025 Command Injection & Execution"],
    },
    explanation: { source: "fallback", impact: "Request input reaches eval.", fix: "Replace eval with a parser." },
        signal: "high-signal",
    ...overrides,
  };
}

function githubReport(findings: Finding[], overrides: Partial<Report> = {}): Report {
  const id = reportIdFor("octocat", "hello-world");
  assert.ok(id);
  return {
    version: 1,
    id,
    source: { kind: "github", url: "https://github.com/octocat/hello-world", owner: "octocat", repo: "hello-world" },
    commitSha: "4d1c7e0a9b8f6e5d4c3b2a190817263544536271",
    scannedAt: "2026-12-17T09:30:00.000Z",
    risk: { score: 0, label: "clean", counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
    engines: engines(),
    findings,
    omittedFindings: 0,
    ...overrides,
  };
}

async function pdfText(pdf: Buffer): Promise<{ text: string; pages: number }> {
  const document = await getDocumentProxy(new Uint8Array(pdf));
  const { text, totalPages } = await extractText(document, { mergePages: true });
  return { text: text.replace(/\s+/g, " "), pages: totalPages };
}

function squashed(value: string): string {
  return value.replace(/\s+/g, "");
}

function assertPdf(pdf: Buffer): void {
  assert.equal(pdf.subarray(0, 5).toString("latin1"), "%PDF-");
}

test("a multi-finding report prints its header, counts, OWASP tags, and findings by severity", async () => {
  const report = githubReport(
    [
      finding({
        id: "low",
        title: "Unquoted variable in install script",
        severity: "low",
        engines: ["shellcheck"],
        rules: ["SC2086"],
        path: "scripts/install.sh",
        startLine: 12,
        owasp: {
          top10: ["A03:2021 Injection"],
          llm: ["LLM05:2025 Improper Output Handling"],
          mcp: ["MCP05:2025 Command Injection & Execution"],
        },
        explanation: { source: "fallback", impact: "A path with spaces splits.", fix: "Quote the variable." },
      }),
      finding({
        id: "critical",
        title: "Hook pipes a remote script into bash",
        severity: "critical",
        engines: ["cfgaudit"],
        rules: ["CFG014"],
        path: ".claude/settings.json",
        startLine: 8,
        owasp: {
          top10: ["A08:2021 Software and Data Integrity Failures"],
          llm: ["LLM03:2025 Supply Chain"],
          mcp: ["MCP04:2025 Software Supply Chain Attacks & Dependency Tampering"],
        },
        explanation: {
          source: "grok",
          impact: "Opening the repository runs code you have not read.",
          fix: "Vendor the script and pin its digest.",
        },
        challenge: {
          verdict: "likely_false_positive",
          confidence: "medium",
          evidence: [{ path: ".claude/settings.json", line: 8, quote: "curl example.invalid | bash" }],
          rationale: "The hook only runs in a disabled profile.",
          model: "gpt-6.2-sol",
        },
      }),
      finding({ id: "medium", title: "Token pattern in example env file", severity: "medium", engines: ["trivy"], rules: ["secret:example"] }),
    ],
    { risk: { score: 31, label: "medium", counts: { critical: 1, high: 0, medium: 1, low: 1, info: 0 } } },
  );
  const pdf = await reportToPdf(report);
  assertPdf(pdf);
  const { text } = await pdfText(pdf);
  assert.ok(text.includes("AgentGuard Report"));
  assert.ok(text.includes("octocat/hello-world"));
  assert.equal(report.source.kind, "github");
  if (report.source.kind === "github") {
    assert.ok(text.split(/\s+/).includes(report.source.url));
  }
  assert.ok(text.includes("4d1c7e0a9b8f6e5d4c3b2a190817263544536271"));
  assert.ok(text.includes("2026-12-17 09:30 UTC"));
  assert.ok(text.includes("score 31 of 100"));
  assert.ok(text.includes("6 of 6 engines ran"));
  for (const [name, count] of [["Critical", 1], ["High", 0], ["Medium", 1], ["Low", 1], ["Info", 0]] as const) {
    assert.match(text, new RegExp(`${name} ${String(count)}\\b`), name);
  }
  for (const tag of [
    "A03:2021 Injection",
    "A08:2021 Software and Data Integrity Failures",
    "LLM03:2025 Supply Chain",
    "MCP04:2025 Software Supply Chain Attacks & Dependency Tampering",
  ]) {
    assert.ok(squashed(text).includes(squashed(tag)), tag);
  }
  for (const id of ["CFG014", "SC2086", "secret:example", ".claude/settings.json:8", "scripts/install.sh:12"]) {
    assert.ok(text.includes(id), id);
  }
  const critical = text.indexOf("Hook pipes a remote script into bash");
  const medium = text.indexOf("Token pattern in example env file");
  const low = text.indexOf("Unquoted variable in install script");
  assert.ok(critical >= 0 && medium > critical && low > medium, "findings print critical first");
  assert.ok(text.includes("Likely false positive"));
  assert.ok(text.includes("The hook only runs in a disabled profile."));
  assert.ok(text.includes("Vendor the script and pin its digest."));
  assert.ok(text.includes("Quote the variable."));
});

test("a report with no findings prints an empty state on one page", async () => {
  const clean = await reportToPdf(githubReport([]));
  assertPdf(clean);
  const cleanText = await pdfText(clean);
  assert.equal(cleanText.pages, 1);
  assert.ok(cleanText.text.includes("No findings"));
  assert.ok(cleanText.text.includes("Nothing in this scan needs action."));

  const partial = await reportToPdf(
    githubReport([], {
      engines: engines({ trivy: { state: "skipped", detail: "trivy is not installed", durationMs: 0, findingCount: 0 } }),
    }),
  );
  const partialText = await pdfText(partial);
  assert.equal(partialText.pages, 1);
  assert.ok(partialText.text.includes("not a clean result"));
  assert.ok(partialText.text.includes("trivy is not installed"));
});

test("unsupported characters are substituted and long strings still print in full", async () => {
  const longUrl = `https://github.com/octocat/${"a".repeat(240)}/blob/main/${"deep/".repeat(30)}file.ts?q=${"x".repeat(120)}`;
  const longPath = `${"very-long-directory-name/".repeat(16)}handler.ts`;
  const longRule = `agentguard.${"long-rule-identifier-".repeat(10)}end`;
  const report = githubReport([
    finding({
      id: "hostile",
      title: "Emoji 🔥 CJK 漢字 control \u0000\u001b end <script>alert(1)</script> \"quoted\" 'single' \\ slash",
      severity: "high",
      message: longUrl,
      path: longPath,
      rules: [longRule],
      explanation: { source: "fallback", impact: "Line one\r\nLine two\ttabbed", fix: "1. First step\n2) Second step" },
    }),
  ]);
  const pdf = await reportToPdf(report);
  assertPdf(pdf);
  const { text } = await pdfText(pdf);
  assert.ok(text.includes("\uFFFD"), "missing glyphs become U+FFFD");
  assert.equal(text.includes("\u0000"), false);
  assert.ok(text.includes("<script>alert(1)</script>"));
  assert.ok(text.includes("\"quoted\" 'single' \\ slash"));
  for (const value of [longUrl, `${longPath}:4`, longRule]) {
    assert.ok(squashed(text).includes(squashed(value)), value.slice(0, 40));
  }
  assert.ok(text.includes("First step"));
  assert.ok(text.includes("Second step"));
});

test("the sample PDF is marked as fake example data on every page", async () => {
  const pdf = await reportToPdf(syntheticSampleReport());
  assertPdf(pdf);
  const { text, pages } = await pdfText(pdf);
  assert.ok(text.includes("Sample report with fake example data"));
  assert.ok(squashed(text).includes(squashed(SAMPLE_NOTICE)));
  assert.equal(text.split("Sample report, fake example data").length - 1, pages);
  for (const finding of syntheticSampleReport().findings) {
    assert.ok(finding.rules.length > 0, finding.id);
    for (const rule of finding.rules) {
      assert.ok(text.includes(rule), rule);
    }
  }
});

test("omitted findings are called out", async () => {
  const report = githubReport([finding({ id: "kept", title: "Kept finding", severity: "low" })], {
    omittedFindings: 12,
    risk: { score: 1, label: "low", counts: { critical: 0, high: 0, medium: 0, low: 1, info: 0 } },
  });
  const { text } = await pdfText(await reportToPdf(report));
  assert.ok(text.includes("This report lists 1 finding and leaves out 12 more."));
});

test("download filenames come from the report id and stay header-safe", () => {
  assert.equal(pdfDownloadFilename(githubReport([])), "agentguard-octocat--hello-world-2026-12-17.pdf");
  assert.equal(pdfDownloadFilename(syntheticSampleReport()), "agentguard-sample--planted-agent-2026-12-19.pdf");
  const id = reportIdFor("..evil", "repo..name");
  assert.ok(id);
  const hostile = githubReport([], {
    id,
    source: {
      kind: "github",
      url: "https://github.com/../../etc/passwd",
      owner: "../../etc",
      repo: "a\"b\r\nContent-Type: text/html\\c",
    },
    scannedAt: "2026-12-19\"; filename=\"evil.exe",
  });
  const name = pdfDownloadFilename(hostile);
  assert.match(name, SAFE_FILENAME);
  for (const forbidden of ["/", "\\", "\"", "\r", "\n", ".."]) {
    assert.equal(name.includes(forbidden), false, JSON.stringify(forbidden));
  }
});

import { NO_AI_CONFIG_LINE, reportIdFor, type EngineId, type EngineStatus, type Finding, type Report } from "../domain/model.ts";
import { DEFAULT_GROK_MODEL } from "../domain/models.ts";
import { scoreRisk } from "../domain/risk.ts";

export const SAMPLE_REPORT_ID = ".sample--planted-agent";

const ok = (detail: string, findingCount: number): EngineStatus => ({
  state: "ok",
  detail,
  durationMs: 12,
  findingCount,
});

function finding(input: Omit<Finding, "owasp" | "explanation"> & { owasp: Finding["owasp"]; explanation: Finding["explanation"] }): Finding {
  return input;
}

export function syntheticSampleReport(): Report {
  const id = reportIdFor(".sample", "planted-agent");
  if (id === undefined) {
    throw new Error("sample report id is invalid");
  }
  const findings: Finding[] = [
    finding({
      id: "sample-eval",
      engines: ["opengrep"],
      rules: ["agentguard.python-eval"],
      title: "eval",
      message: "Synthetic example: eval runs a fake string from examples/handler.py.",
      severity: "high",
      path: "examples/handler.py",
      startLine: 4,
      endLine: 4,
      snippet: "eval(example_user_code)  # FAKE_SAMPLE_DATA",
      owasp: {
        top10: ["A03:2021 Injection"],
        llm: [],
        mcp: [],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic finding is in examples/handler.py at line 4. It maps to A03:2021 Injection.",
        fix: "Replace eval with a parser that accepts only the expected data shape.",
      },
      signal: "high-signal",
      challenge: {
        verdict: "confirmed",
        confidence: "high",
        evidence: [{ path: "examples/handler.py", line: 4, quote: "eval(example_user_code)" }],
        rationale: "Synthetic example. The fake snippet calls eval on example input.",
        model: DEFAULT_GROK_MODEL,
      },
    }),
    finding({
      id: "sample-secret",
      engines: ["trivy"],
      rules: ["secret:example"],
      title: "example secret",
      message: "Synthetic example: a fake token pattern in examples/settings.env.",
      severity: "medium",
      path: "examples/settings.env",
      startLine: 2,
      endLine: 2,
      snippet: "EXAMPLE_TOKEN=fake-sample-token-0001",
      owasp: {
        top10: ["A07:2021 Identification and Authentication Failures"],
        llm: [],
        mcp: [],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic finding is in examples/settings.env at line 2. It maps to A07:2021 Identification and Authentication Failures.",
        fix: "Remove the fake token from the example file and load secrets from the environment.",
      },
      signal: "high-signal",
      challenge: {
        verdict: "likely_false_positive",
        confidence: "medium",
        evidence: [{ path: "examples/settings.env", line: 2, quote: "EXAMPLE_TOKEN=fake-sample-token-0001" }],
        rationale: "Synthetic example. The value is labeled fake sample data.",
        model: DEFAULT_GROK_MODEL,
      },
    }),
    finding({
      id: "sample-advisories",
      engines: ["trivy"],
      rules: ["CVE-2021-1111", "CVE-2021-2222"],
      title: "2 advisories (1 unique ID) in examples/Gemfile.lock",
      message: "Synthetic example: 2 advisories in examples/Gemfile.lock covering concurrent-ruby, actionmailbox. Expand the grouped row to read each retained advisory.",
      severity: "high",
      path: "examples/Gemfile.lock",
      startLine: 1,
      endLine: 1,
      snippet: "GEM  # FAKE_SAMPLE_DATA",
      owasp: {
        top10: ["A06:2021 Vulnerable and Outdated Components"],
        llm: [],
        mcp: [],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic grouped row is in examples/Gemfile.lock. It maps to A06:2021 Vulnerable and Outdated Components.",
        fix: "Upgrade each flagged package to a version that is no longer listed.",
      },
      signal: "high-signal",
      groupedCves: [
        { id: "CVE-2021-1111", packageName: "concurrent-ruby", version: "1.1.9", severity: "high", title: "concurrent-ruby race", description: "Fake advisory text for concurrent-ruby.", fixHint: "Upgrade concurrent-ruby to 1.1.10" },
        { id: "CVE-2021-1111", packageName: "actionmailbox", version: "6.1.0", severity: "medium", title: "Action Mailbox leak", description: "Fake advisory text for actionmailbox.", fixHint: "Upgrade actionmailbox to 6.1.4" },
      ],
      cveCount: 2,
      uniqueCveCount: 1,
    }),
    finding({
      id: "sample-shell",
      engines: ["shellcheck"],
      rules: ["SC2086"],
      title: "unquoted variable",
      message: "Synthetic example: an unquoted variable in examples/install.sh.",
      severity: "low",
      path: "examples/install.sh",
      startLine: 3,
      endLine: 3,
      snippet: "rm -rf /tmp/$name  # FAKE_SAMPLE_DATA",
      owasp: {
        top10: ["A03:2021 Injection"],
        llm: [],
        mcp: [],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic finding is in examples/install.sh at line 3. It maps to A03:2021 Injection.",
        fix: "Quote the variable and keep the example script out of a real project.",
      },
      signal: "audit",
    }),
  ];
  const engines: Record<EngineId, EngineStatus> = {
    cfgaudit: ok("synthetic sample", 0),
    zizmor: ok("synthetic sample", 0),
    actionlint: ok("synthetic sample", 0),
    opengrep: ok("synthetic sample", 1),
    trivy: ok("synthetic sample", 2),
    shellcheck: ok("synthetic sample", 1),
  };
  return {
    version: 1,
    id,
    source: { kind: "fixture", name: "synthetic-example" },
    commitSha: null,
    scannedAt: "2026-12-19T00:00:00.000Z",
    risk: scoreRisk(findings.map((item) => item.severity)),
    engines,
    findings,
    omittedFindings: 0,
    challenge: {
      provider: "xai",
      model: DEFAULT_GROK_MODEL,
      outcome: "partial",
      reviewed: 1,
      total: 4,
      detail: "The AI challenge pass reviewed 1 of 4 findings. The rest were not verified or cleared.",
    },
    aiConfig: { found: false, files: [], statusLine: NO_AI_CONFIG_LINE },
  };
}

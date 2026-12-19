import { reportIdFor, type EngineId, type EngineStatus, type Finding, type Report } from "../domain/model.ts";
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
        llm: ["LLM05:2025 Improper Output Handling"],
        mcp: ["MCP05:2025 Command Injection & Execution"],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic finding is in examples/handler.py at line 4. It maps to A03:2021 Injection, LLM05:2025 Improper Output Handling, and MCP05:2025 Command Injection & Execution.",
        fix: "Replace eval with a parser that accepts only the expected data shape.",
      },
      challenge: {
        verdict: "confirmed",
        confidence: "high",
        evidence: [{ path: "examples/handler.py", line: 4, quote: "eval(example_user_code)" }],
        rationale: "Synthetic example. The fake snippet calls eval on example input.",
        model: "grok-4-fast",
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
        llm: ["LLM02:2025 Sensitive Information Disclosure"],
        mcp: ["MCP01:2025 Token Mismanagement & Secret Exposure"],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic finding is in examples/settings.env at line 2. It maps to A07:2021 Identification and Authentication Failures, LLM02:2025 Sensitive Information Disclosure, and MCP01:2025 Token Mismanagement & Secret Exposure.",
        fix: "Remove the fake token from the example file and load secrets from the environment.",
      },
      challenge: {
        verdict: "likely_false_positive",
        confidence: "medium",
        evidence: [{ path: "examples/settings.env", line: 2, quote: "EXAMPLE_TOKEN=fake-sample-token-0001" }],
        rationale: "Synthetic example. The value is labeled fake sample data.",
        model: "grok-4-fast",
      },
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
        llm: ["LLM05:2025 Improper Output Handling"],
        mcp: ["MCP05:2025 Command Injection & Execution"],
      },
      explanation: {
        source: "fallback",
        impact: "This synthetic finding is in examples/install.sh at line 3. It maps to A03:2021 Injection, LLM05:2025 Improper Output Handling, and MCP05:2025 Command Injection & Execution.",
        fix: "Quote the variable and keep the example script out of a real project.",
      },
    }),
  ];
  const engines: Record<EngineId, EngineStatus> = {
    cfgaudit: ok("synthetic sample", 0),
    zizmor: ok("synthetic sample", 0),
    actionlint: ok("synthetic sample", 0),
    opengrep: ok("synthetic sample", 1),
    trivy: ok("synthetic sample", 1),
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
    challenge: { provider: "xai", model: "grok-4-fast", outcome: "ok" },
  };
}

declare const reportIdBrand: unique symbol;

export type ReportId = string & { readonly [reportIdBrand]: "ReportId" };

const REPORT_ID =
  /^[a-z0-9._][a-z0-9._-]{0,99}--[a-z0-9._][a-z0-9._-]{0,99}$/;

export function isReportId(value: string): value is ReportId {
  return REPORT_ID.test(value);
}

export function reportIdFor(owner: string, repo: string): ReportId | undefined {
  const left = owner.toLowerCase();
  const right = repo.toLowerCase();
  if (left === "." || left === ".." || right === "." || right === "..") {
    return undefined;
  }
  const id = `${left}--${right}`;
  return isReportId(id) ? id : undefined;
}

export const ENGINE_IDS = [
  "cfgaudit",
  "zizmor",
  "actionlint",
  "opengrep",
  "trivy",
  "shellcheck",
] as const;

export type EngineId = (typeof ENGINE_IDS)[number];

export function isEngineId(value: string): value is EngineId {
  return (ENGINE_IDS as readonly string[]).includes(value);
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export type Severity = (typeof SEVERITIES)[number];

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type EngineStatus = {
  state: "ok" | "skipped" | "failed" | "timeout";
  detail: string;
  durationMs: number;
  findingCount: number;
};

export type OwaspTags = {
  top10: [string, ...string[]];
  llm: string[];
  mcp: string[];
};

export const SIGNAL_TIERS = ["high-signal", "audit"] as const;
export type SignalTier = (typeof SIGNAL_TIERS)[number];

export function isSignalTier(value: string): value is SignalTier {
  return (SIGNAL_TIERS as readonly string[]).includes(value);
}

export type ReportSource =
  | { kind: "github"; url: string; owner: string; repo: string }
  | { kind: "fixture"; name: string };

export type Explanation = {
  source: "grok" | "fallback";
  impact: string;
  fix: string;
};

export type ChallengeEvidence = {
  path: string;
  line: number;
  quote: string;
};

export type ChallengeVerdict = {
  verdict: "confirmed" | "likely_false_positive" | "uncertain";
  confidence: "high" | "medium" | "low";
  evidence: ChallengeEvidence[];
  rationale: string;
  model: string;
};

export type CandidatePatch = {
  patch: string;
  rationale: string;
  model: string;
};

export type DependencyRef = {
  name: string;
  version: string;
};

export type GroupedCve = {
  id: string;
  packageName: string;
  version: string;
  severity: Severity;
  title: string;
  description: string;
  fixHint: string;
};

export type Finding = {
  id: string;
  engines: EngineId[];
  rules: string[];
  title: string;
  message: string;
  severity: Severity;
  path: string;
  startLine: number;
  endLine: number;
  snippet: string;
  owasp: OwaspTags;
  explanation: Explanation;
  signal: SignalTier;
  dependencyRefs?: DependencyRef[];
  groupedCves?: GroupedCve[];
  cveCount?: number;
  uniqueCveCount?: number;
  challenge?: ChallengeVerdict;
  candidatePatch?: CandidatePatch;
};

export type ChallengePass = {
  provider: "openai" | "gemini" | "xai";
  model: string;
  outcome: "ok" | "rejected" | "rate-limited" | "unavailable" | "capped" | "partial" | "skipped";
  detail: string;
  reviewed?: number;
  total?: number;
};

export type AiConfigStatus = {
  found: boolean;
  files: string[];
  statusLine: string;
};

export type RiskLabel = "critical" | "high" | "medium" | "low" | "clean";

export type Risk = {
  score: number;
  label: RiskLabel;
  counts: Record<Severity, number>;
};

export type Report = {
  version: 1;
  id: ReportId;
  source: ReportSource;
  commitSha: string | null;
  scannedAt: string;
  risk: Risk;
  engines: Record<EngineId, EngineStatus>;
  findings: Finding[];
  omittedFindings: number;
  challenge?: ChallengePass;
  aiConfig?: AiConfigStatus;
  remediationTarget?: "claude-opus-5-5" | "codex";
};

export type RawFinding = {
  engine: EngineId;
  ruleId: string;
  title: string;
  message: string;
  severity: Severity;
  path: string;
  startLine: number;
  endLine: number;
  fixHint: string;
  hints: {
    top10: string[];
    llm: string[];
    mcp: string[];
    signal?: SignalTier;
  };
  cve?: GroupedCve;
};

export function emptyHints(): RawFinding["hints"] {
  return { top10: [], llm: [], mcp: [] };
}

export const NO_AI_CONFIG_LINE = "No AI-agent config files found";

export function higherSeverity(left: Severity, right: Severity): Severity {
  return SEVERITY_RANK[left] >= SEVERITY_RANK[right] ? left : right;
}

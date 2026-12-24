import type { EngineId, OwaspTags, RawFinding } from "./model.ts";
import { pathLooksLikeAiConfig } from "../scan/ai-surface.ts";

export const TOP10 = {
  A01: "A01:2021 Broken Access Control",
  A02: "A02:2021 Cryptographic Failures",
  A03: "A03:2021 Injection",
  A04: "A04:2021 Insecure Design",
  A05: "A05:2021 Security Misconfiguration",
  A06: "A06:2021 Vulnerable and Outdated Components",
  A07: "A07:2021 Identification and Authentication Failures",
  A08: "A08:2021 Software and Data Integrity Failures",
  A09: "A09:2021 Security Logging and Monitoring Failures",
  A10: "A10:2021 Server-Side Request Forgery",
} as const;

export const LLM = {
  LLM01: "LLM01:2025 Prompt Injection",
  LLM02: "LLM02:2025 Sensitive Information Disclosure",
  LLM03: "LLM03:2025 Supply Chain",
  LLM04: "LLM04:2025 Data and Model Poisoning",
  LLM05: "LLM05:2025 Improper Output Handling",
  LLM06: "LLM06:2025 Excessive Agency",
  LLM07: "LLM07:2025 System Prompt Leakage",
  LLM08: "LLM08:2025 Vector and Embedding Weaknesses",
  LLM09: "LLM09:2025 Misinformation",
  LLM10: "LLM10:2025 Unbounded Consumption",
} as const;

export const MCP = {
  MCP01: "MCP01:2025 Token Mismanagement & Secret Exposure",
  MCP02: "MCP02:2025 Privilege Escalation via Scope Creep",
  MCP03: "MCP03:2025 Tool Poisoning",
  MCP04: "MCP04:2025 Software Supply Chain Attacks & Dependency Tampering",
  MCP05: "MCP05:2025 Command Injection & Execution",
  MCP06: "MCP06:2025 Prompt Injection via Contextual Payloads",
  MCP07: "MCP07:2025 Insufficient Authentication & Authorization",
  MCP08: "MCP08:2025 Lack of Audit and Telemetry",
  MCP09: "MCP09:2025 Shadow MCP Servers",
  MCP10: "MCP10:2025 Context Injection & Over-Sharing",
} as const;

function tags(top10: string, llm?: string, mcp?: string): OwaspTags {
  return {
    top10: [top10],
    llm: llm === undefined ? [] : [llm],
    mcp: mcp === undefined ? [] : [mcp],
  };
}

const ENGINE_DEFAULTS: Record<EngineId, OwaspTags> = {
  cfgaudit: tags(TOP10.A08, LLM.LLM06, MCP.MCP03),
  zizmor: tags(TOP10.A08),
  actionlint: tags(TOP10.A05),
  opengrep: tags(TOP10.A03),
  trivy: tags(TOP10.A06),
  shellcheck: tags(TOP10.A03),
};

const RULE_TAGS: Record<string, OwaspTags> = {
  CFG001: tags(TOP10.A01, LLM.LLM06, MCP.MCP02),
  CFG006: tags(TOP10.A05, LLM.LLM06, MCP.MCP02),
  CFG014: tags(TOP10.A08, LLM.LLM03, MCP.MCP04),
  CFG019: tags(TOP10.A03, LLM.LLM06, MCP.MCP05),
  CFG026: tags(TOP10.A04, LLM.LLM01, MCP.MCP06),
  CFG050: tags(TOP10.A02, LLM.LLM02, MCP.MCP01),
  CFG067: tags(TOP10.A08, LLM.LLM06, MCP.MCP03),
  CFG120: tags(TOP10.A04, LLM.LLM02, MCP.MCP10),
  CFG149: tags(TOP10.A08, LLM.LLM06, MCP.MCP03),
  "zizmor/excessive-permissions": tags(TOP10.A01),
  "zizmor/artipacked": tags(TOP10.A08),
  "zizmor/dangerous-triggers": tags(TOP10.A08),
  "zizmor/template-injection": tags(TOP10.A03),
  "zizmor/unpinned-uses": tags(TOP10.A08),
  "secret:github-pat": tags(TOP10.A02),
  "secret:aws-access-key-id": tags(TOP10.A02),
  "AWS-0107": tags(TOP10.A01),
  "agentguard.js-llm-to-shell": tags(TOP10.A03, LLM.LLM05, MCP.MCP05),
  "agentguard.js-prompt-concat": tags(TOP10.A04, LLM.LLM01, MCP.MCP06),
  "agentguard.instruction-override": tags(TOP10.A04, LLM.LLM01, MCP.MCP06),
};

const INJECTION_SHELLCHECK = new Set([2086, 2046, 2068, 2029, 2154, 2164]);

const KEYWORDS: Array<{ pattern: RegExp; tags: OwaspTags }> = [
  { pattern: /prompt[- ]injection|ignore previous|instruction override/i, tags: tags(TOP10.A04, LLM.LLM01, MCP.MCP06) },
  { pattern: /secret|token|api key|private key|credential/i, tags: tags(TOP10.A02) },
  { pattern: /ssrf|server-side request|unrestricted url/i, tags: tags(TOP10.A10) },
  { pattern: /curl|wget|\bunpinned\b|supply chain|integrity/i, tags: tags(TOP10.A08) },
  { pattern: /\beval\b|\bexec\b|shell|injection|command/i, tags: tags(TOP10.A03) },
  { pattern: /cve-|ghsa-|vulnerable|prototype pollution/i, tags: tags(TOP10.A06) },
  { pattern: /privilege|permissive|0\.0\.0\.0|root user|misconfig/i, tags: tags(TOP10.A05) },
  { pattern: /auth|password|login/i, tags: tags(TOP10.A07) },
];

const AI_RULES = new Set([
  "agentguard.js-llm-to-shell",
  "agentguard.js-prompt-concat",
  "agentguard.instruction-override",
]);

function canonical(value: string, table: Record<string, string>, prefix: RegExp): string | undefined {
  const match = prefix.exec(value.trim());
  if (!match) {
    return undefined;
  }
  const key = match[1];
  if (key === undefined) {
    return undefined;
  }
  return table[key];
}

function canonicalList(
  values: string[],
  table: Record<string, string>,
  prefix: RegExp,
): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    const next = canonical(value, table, prefix);
    if (next !== undefined && !seen.has(next)) {
      seen.add(next);
      result.push(next);
    }
  }
  return result;
}

function nonEmpty(values: string[], fallback: [string, ...string[]]): [string, ...string[]] {
  const first = values[0];
  if (first === undefined) {
    return fallback;
  }
  return [first, ...values.slice(1)];
}

function shellcheckTags(ruleId: string): OwaspTags | undefined {
  const match = /^SC(\d+)$/.exec(ruleId);
  if (!match) {
    return undefined;
  }
  const code = Number(match[1]);
  if (INJECTION_SHELLCHECK.has(code)) {
    return tags(TOP10.A03);
  }
  return tags(TOP10.A05);
}

function lookup(raw: RawFinding): OwaspTags | undefined {
  const direct = RULE_TAGS[raw.ruleId];
  if (direct) {
    return direct;
  }
  if (raw.ruleId.startsWith("secret:")) {
    return tags(TOP10.A02);
  }
  if (raw.ruleId.startsWith("CVE-") || raw.ruleId.startsWith("GHSA-")) {
    return tags(TOP10.A06);
  }
  if (raw.engine === "trivy" && /^(DS-|KSV-|AWS-|AVD-)/.test(raw.ruleId)) {
    return tags(TOP10.A05);
  }
  if (raw.engine === "shellcheck") {
    return shellcheckTags(raw.ruleId);
  }
  return undefined;
}

function keywordTags(raw: RawFinding): OwaspTags | undefined {
  const haystack = `${raw.ruleId}\n${raw.title}\n${raw.message}`;
  for (const entry of KEYWORDS) {
    if (entry.pattern.test(haystack)) {
      return entry.tags;
    }
  }
  return undefined;
}

export function findingInvolvesAi(raw: RawFinding): boolean {
  if (raw.ruleId.startsWith("CVE-") || raw.ruleId.startsWith("GHSA-")) {
    return false;
  }
  if (AI_RULES.has(raw.ruleId)) {
    return true;
  }
  if (pathLooksLikeAiConfig(raw.path)) {
    return true;
  }
  if (raw.engine !== "cfgaudit" && !raw.ruleId.startsWith("CFG")) {
    const haystack = `${raw.ruleId}\n${raw.title}\n${raw.message}`;
    return /prompt[- ]injection|mcp server|llm output|system prompt|agentguard\.(js-llm|js-prompt|instruction)/i.test(haystack);
  }
  const haystack = `${raw.ruleId}\n${raw.title}\n${raw.message}`;
  return /prompt[- ]injection|mcp server|llm output|system prompt|agentguard\.(js-llm|js-prompt|instruction)/i.test(haystack);
}

function aiFallbackTags(raw: RawFinding): OwaspTags {
  const haystack = `${raw.ruleId}\n${raw.title}\n${raw.message}`;
  if (/secret|token|api key|private key|credential/i.test(haystack) || raw.ruleId.startsWith("secret:")) {
    return tags(TOP10.A02, LLM.LLM02, MCP.MCP01);
  }
  if (/prompt[- ]injection|system prompt|override instructions?|instruction override|ignore previous(?: instructions)?/i.test(haystack)) {
    return tags(TOP10.A04, LLM.LLM01, MCP.MCP06);
  }
  if (/\beval\b|\bexec\b|shell|injection|command/i.test(haystack)) {
    return tags(TOP10.A03, LLM.LLM05, MCP.MCP05);
  }
  return tags(TOP10.A04, LLM.LLM06, MCP.MCP03);
}

export function tagFinding(raw: RawFinding): OwaspTags {
  const hintedTop = canonicalList(raw.hints.top10, TOP10, /^(A\d{2})/);
  const hintedLlm = canonicalList(raw.hints.llm, LLM, /^(LLM\d{2})/);
  const hintedMcp = canonicalList(raw.hints.mcp, MCP, /^(MCP\d{2})/);
  const base = lookup(raw) ?? keywordTags(raw) ?? ENGINE_DEFAULTS[raw.engine];
  const ai = findingInvolvesAi(raw);
  const aiTags = aiFallbackTags(raw);
  return {
    top10: nonEmpty(hintedTop, base.top10),
    llm: ai ? (hintedLlm.length > 0 ? hintedLlm : (base.llm.length > 0 ? base.llm : aiTags.llm)) : [],
    mcp: ai ? (hintedMcp.length > 0 ? hintedMcp : (base.mcp.length > 0 ? base.mcp : aiTags.mcp)) : [],
  };
}

export function primaryCluster(path: string, startLine: number, tags: OwaspTags): string {
  return `${path}:${String(startLine)}:${tags.top10[0]}:${tags.llm[0] ?? "none"}`;
}

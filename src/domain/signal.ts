import type { RawFinding, SignalTier } from "./model.ts";

const AUDIT_RULES = new Set([
  "zizmor/unpinned-uses",
  "zizmor/artipacked",
  "agentguard.js-jquery",
  "agentguard.ruby-logger-debug",
]);

const HIGH_SIGNAL_RULES = new Set([
  "CFG001",
  "CFG014",
  "CFG019",
  "CFG026",
  "CFG050",
  "zizmor/template-injection",
  "zizmor/dangerous-triggers",
  "zizmor/excessive-permissions",
  "agentguard.curl-pipe-shell",
  "agentguard.bash-eval",
  "agentguard.python-eval",
  "agentguard.python-exec",
  "agentguard.js-eval",
  "agentguard.js-llm-to-shell",
  "agentguard.instruction-override",
  "agentguard.dockerfile-pipe-shell",
  "agentguard.workflow-pipe-shell",
  "agentguard.ruby-skip-csrf",
  "agentguard.go-insecure-tls",
]);

const HIGH_SIGNAL_PATTERN =
  /inject|eval|exec|deserial|pickle|marshal|yaml\.load|md5|sha1|secret|ssrf|path.?trav|xss|html_safe|innerhtml|prototype|permit!|open.?redirect|command|shell=True|InsecureSkipVerify|cve-|ghsa-|sqli|\bsql\b|password|csrf|\btls\b|session|login/i;

const AUTH_PREFIXES = ["multi", "auto", "over", "post", "non", "pre", "sub", "un", "re", "de", "co", "o"];

const AUTH_CORE =
  /^(?:auth(?:n|z)?|authenticat(?:ions|ion|ing|ed|es|e|ors|or)?|authori[zs](?:ations|ation|ing|ed|es|e)?)$/;

function isAuthToken(token: string): boolean {
  if (AUTH_CORE.test(token)) {
    return true;
  }
  return AUTH_PREFIXES.some((prefix) => token.startsWith(prefix) && AUTH_CORE.test(token.slice(prefix.length)));
}

function hasAuthSignal(haystack: string): boolean {
  return haystack.toLowerCase().split(/[^a-z]+/).some((token) => token.length > 0 && isAuthToken(token));
}

export function signalOf(raw: RawFinding): SignalTier {
  if (raw.hints.signal === "high-signal" || raw.hints.signal === "audit") {
    return raw.hints.signal;
  }
  if (raw.ruleId.startsWith("CVE-") || raw.ruleId.startsWith("GHSA-") || raw.ruleId.startsWith("secret:")) {
    return "high-signal";
  }
  if (HIGH_SIGNAL_RULES.has(raw.ruleId)) {
    return "high-signal";
  }
  if (AUDIT_RULES.has(raw.ruleId)) return "audit";
  if (raw.engine === "actionlint") {
    return raw.ruleId === "actionlint/credentials" || /potentially untrusted/i.test(raw.message)
      ? "high-signal" : "audit";
  }
  if (raw.severity === "critical" || raw.severity === "high") return "high-signal";
  if (raw.severity === "low" || raw.severity === "info") return "audit";
  const text = `${raw.ruleId}\n${raw.title}\n${raw.message}`;
  return HIGH_SIGNAL_PATTERN.test(text) || hasAuthSignal(text) ? "high-signal" : "audit";
}

export function higherSignal(left: SignalTier, right: SignalTier): SignalTier {
  return left === "high-signal" || right === "high-signal" ? "high-signal" : "audit";
}

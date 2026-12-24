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

const AUTH_SIGNAL_PATTERN =
  /(?<![a-z])(?:oauth2?|(?:un)?auth(?:enticat(?:e|ed|ion|ing)|oriz(?:e|ed|ation|ing)|n|z)?)(?![a-z])/i;

const AUDIT_PATTERN =
  /jquery|unsafe-|unpinned|hardening|style|chmod|latest tag|debug.?log|audit hint|best practice/i;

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
  if (AUDIT_RULES.has(raw.ruleId) || raw.engine === "actionlint") {
    return "audit";
  }
  const haystack = `${raw.ruleId}\n${raw.title}\n${raw.message}`;
  if (AUDIT_PATTERN.test(haystack) && !HIGH_SIGNAL_PATTERN.test(haystack) && !AUTH_SIGNAL_PATTERN.test(haystack)) {
    return "audit";
  }
  if (HIGH_SIGNAL_PATTERN.test(haystack) || AUTH_SIGNAL_PATTERN.test(haystack) || raw.severity === "critical" || raw.severity === "high") {
    return "high-signal";
  }
  if (raw.engine === "shellcheck" && (raw.severity === "low" || raw.severity === "info" || raw.severity === "medium")) {
    return "audit";
  }
  return raw.severity === "medium" ? "audit" : "high-signal";
}

export function higherSignal(left: SignalTier, right: SignalTier): SignalTier {
  return left === "high-signal" || right === "high-signal" ? "high-signal" : "audit";
}

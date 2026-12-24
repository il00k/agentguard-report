import { PATCH_REVIEW_NOTE, type RemediationTarget } from "./challenge-copy.ts";
import { SEVERITY_RANK, type Severity } from "./model.ts";

export type PromptFinding = {
  title: string;
  message: string;
  path: string;
  startLine: number;
  endLine: number;
  severity: Severity;
  rules: string[];
  engines: string[];
  owasp: { top10: string[]; llm: string[]; mcp: string[] };
  explanation: { impact: string; fix: string };
  snippet: string;
  groupedCves?: { id: string; packageName: string; version: string; fixHint: string; title?: string; description?: string; severity?: string }[];
};

const RULE_TITLE =
  /^(CFG\d+|SC\d+|CVE-|GHSA-|agentguard\.|zizmor\/|actionlint\/|secret:|DS-|KSV-|AWS-|AVD-)/;

export const SAMPLE_NOTICE =
  "This sample uses fake synthetic example data for demonstration. It is not a scan of a real repository.";

export function compareFindings(
  left: Pick<PromptFinding, "severity" | "path" | "startLine">,
  right: Pick<PromptFinding, "severity" | "path" | "startLine">,
): number {
  const bySeverity = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
  if (bySeverity !== 0) {
    return bySeverity;
  }
  if (left.path !== right.path) {
    return left.path < right.path ? -1 : 1;
  }
  return left.startLine - right.startLine;
}

export function actionSentence(input: { critical: number; high: number; findings: number; incomplete: boolean }): string {
  if (input.critical + input.high === 0) {
    if (input.findings === 0 && input.incomplete) {
      return "This scan did not cover the whole repository, so an empty list is not a clean result.";
    }
    return input.findings === 0
      ? "Nothing in this scan needs action."
      : "No critical or high issues. Review the remaining findings when you have time.";
  }
  const parts = [];
  if (input.critical > 0) {
    parts.push(`${String(input.critical)} critical`);
  }
  if (input.high > 0) {
    parts.push(`${String(input.high)} high`);
  }
  return `${parts.join(" and ")} need action first.`;
}

export function plainTitle(finding: { title: string; message: string }): string {
  const title = finding.title.trim();
  if (!RULE_TITLE.test(title)) {
    return title;
  }
  const sentence = finding.message.split(/(?<=\.)\s/)[0]?.trim() ?? finding.message.trim();
  return sentence.length > 160 ? `${sentence.slice(0, 157)}…` : sentence;
}

export function fixSteps(fix: string): string[] {
  const lines = fix
    .split(/\n+/)
    .map((line) => line.replace(/^\d+[.)]\s*/, "").trim())
    .filter((line) => line.length > 0);
  const steps = lines.length > 1 ? lines : [fix.trim()];
  if (!steps.some((step) => /regression test/i.test(step))) {
    steps.push("Verify the change and add a regression test that fails if this issue returns.");
  }
  return steps;
}

export function whyItMatters(impact: string): string {
  const sentence = impact.split(/(?<=\.)\s/)[0]?.trim() ?? impact.trim();
  return sentence;
}

export function remediationLabel(target: RemediationTarget | undefined): string | undefined {
  if (target === "claude-opus-5-5") {
    return "Claude Opus 5.5";
  }
  if (target === "codex") {
    return "Codex";
  }
  return undefined;
}

export function findingFixPrompt(input: {
  repoLabel: string;
  finding: PromptFinding;
  remediationTarget?: RemediationTarget;
}): string {
  const finding = input.finding;
  const steps = fixSteps(finding.explanation.fix)
    .map((step, index) => `${String(index + 1)}. ${step}`)
    .join("\n");
  const categories = [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp].filter((tag) => tag.length > 0);
  const target = remediationLabel(input.remediationTarget);
  return [
    `Fix a security finding in ${input.repoLabel}.`,
    target ? `Write the candidate patch for ${target}.` : "",
    PATCH_REVIEW_NOTE,
    "",
    `File: ${finding.path}`,
    `Lines: ${String(finding.startLine)}-${String(finding.endLine)}`,
    `Severity: ${finding.severity}`,
    `Issue: ${plainTitle(finding)}`,
    "",
    `Why it is risky: ${whyItMatters(finding.explanation.impact)}`,
    `OWASP: ${categories.join("; ")}.`,
    "",
    ...(finding.groupedCves ?? []).map((cve) => `${cve.packageName} ${cve.version}: ${cve.fixHint}`),
    "Current code:",
    finding.snippet.length > 0 ? finding.snippet : "(no snippet)",
    "",
    "Do this:",
    steps,
    "",
    "Change only what this finding requires. Do not weaken the check that found it.",
    PATCH_REVIEW_NOTE,
  ].filter((part, index, parts) => part.length > 0 || parts[index - 1] !== "").join("\n");
}

export type EngineNote = {
  name: string;
  state: string;
  detail: string;
};

function coverageIsPartial(engine: EngineNote): boolean {
  if (engine.state === "failed" || engine.state === "timeout") {
    return true;
  }
  if (engine.state === "skipped" && /not installed/i.test(engine.detail)) {
    return true;
  }
  return /were not scanned|CVE checks skipped/i.test(engine.detail);
}

export function incompleteScanners(engines: EngineNote[]): EngineNote[] {
  return engines.filter(coverageIsPartial);
}

export function omissionSentence(shown: number, omitted: number): string | null {
  if (omitted <= 0) {
    return null;
  }
  return `${String(shown)} findings are shown. ${String(omitted)} more were left out of this page and the copied prompt.`;
}

export function reportFixPrompt(input: {
  repoLabel: string;
  findings: PromptFinding[];
  filtered: boolean;
  omitted?: number;
  gaps?: EngineNote[];
  remediationTarget?: RemediationTarget;
}): string {
  const ordered = [...input.findings].sort(compareFindings);
  const scope = input.filtered
    ? "This brief includes only the findings that match the current report filters."
    : "This brief includes the findings kept in the report, highest severity first.";
  const omitted = input.omitted ?? 0;
  const note = omitted > 0
    ? `${scope} ${String(omitted)} additional findings were left out of the report and are not in this brief.`
    : scope;
  const gapLines = (input.gaps ?? []).map((engine) => `- ${engine.name} (${engine.state}): ${engine.detail}`);
  const gapNote = gapLines.length > 0
    ? ["This scan did not cover the whole repository:", ...gapLines].join("\n")
    : "";
  const sections = ordered.map((finding, index) => {
    const steps = fixSteps(finding.explanation.fix)
      .map((step, stepIndex) => `${String(stepIndex + 1)}. ${step}`)
      .join("\n");
    return [
      `## ${String(index + 1)}. ${finding.severity}: ${plainTitle(finding)}`,
      `${finding.path}:${String(finding.startLine)}`,
      ...(finding.groupedCves ?? []).map((cve) => `${cve.packageName} ${cve.version}: ${cve.fixHint}`),
      whyItMatters(finding.explanation.impact),
      steps,
    ].join("\n");
  });
  const target = remediationLabel(input.remediationTarget);
  return [
    `Remediate the security findings in ${input.repoLabel}.`,
    target ? `Write the candidate patches for ${target}.` : "",
    PATCH_REVIEW_NOTE,
    note,
    gapNote,
    "Work from Critical to Low. After each fix, verify it and add a regression test.",
    PATCH_REVIEW_NOTE,
    "",
    sections.join("\n\n"),
  ].filter((part) => part.length > 0).join("\n\n");
}

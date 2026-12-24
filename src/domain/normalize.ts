import { createHash } from "node:crypto";
import { redactText } from "../boundary/redact.ts";
import { readSnippet } from "../boundary/snippet.ts";
import {
  ENGINE_IDS,
  SEVERITY_RANK,
  higherSeverity,
  type DependencyRef,
  type EngineId,
  type Finding,
  type GroupedCve,
  type OwaspTags,
  type RawFinding,
  type Severity,
  type SignalTier,
} from "./model.ts";
import { primaryCluster, tagFinding } from "./owasp.ts";
import { higherSignal, signalOf } from "./signal.ts";

const CRITICAL_RULES = new Set([
  "CFG001",
  "CFG014",
  "CFG019",
  "CFG050",
  "zizmor/template-injection",
  "zizmor/dangerous-triggers",
  "agentguard.curl-pipe-shell",
  "agentguard.bash-eval",
  "agentguard.python-eval",
  "agentguard.python-exec",
  "agentguard.js-eval",
  "agentguard.js-llm-to-shell",
  "agentguard.instruction-override",
  "agentguard.dockerfile-pipe-shell",
  "agentguard.workflow-pipe-shell",
]);

const MAX_FINDINGS = 400;
export const MAX_GROUPED_CVES = 2000;
const MAX_CVE_DESCRIPTION = 400;

type Draft = {
  id: string;
  engines: EngineId[];
  rules: string[];
  title: string;
  message: string;
  severity: Severity;
  path: string;
  startLine: number;
  endLine: number;
  fixHint: string;
  owasp: OwaspTags;
  signal: SignalTier;
  dependencyRefs: DependencyRef[];
  groupedCves: GroupedCve[];
};

function isCveFinding(raw: RawFinding): boolean {
  return raw.engine === "trivy" && (raw.ruleId.startsWith("CVE-") || raw.ruleId.startsWith("GHSA-") || raw.cve !== undefined);
}

function clipCve(entry: GroupedCve): GroupedCve {
  return {
    ...entry,
    title: clip(entry.title, 180),
    description: clip(entry.description, MAX_CVE_DESCRIPTION),
  };
}

function cveFrom(raw: RawFinding): GroupedCve {
  if (raw.cve) {
    return clipCve(raw.cve);
  }
  const match = /^(\S+) (\S+) is flagged as (\S+)\. (.*)$/.exec(raw.message);
  return clipCve({
    id: raw.ruleId,
    packageName: match?.[1] ?? "dependency",
    version: match?.[2] ?? "",
    severity: raw.severity,
    title: raw.title,
    description: match?.[4] ?? raw.message,
    fixHint: raw.fixHint,
  });
}

function retainedCves(entries: GroupedCve[]): GroupedCve[] {
  return [...entries]
    .sort((left, right) => SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity] || (left.id < right.id ? -1 : 1))
    .slice(0, MAX_GROUPED_CVES);
}

function dependencyRefFrom(raw: RawFinding): DependencyRef | undefined {
  if (raw.cve) {
    return { name: raw.cve.packageName, version: raw.cve.version };
  }
  const match = /^(\S+) (\S+) is flagged as /.exec(raw.message);
  if (match?.[1] === undefined || match[2] === undefined) {
    return undefined;
  }
  return { name: match[1], version: match[2] };
}

function rememberRef(refs: DependencyRef[], ref: DependencyRef | undefined): void {
  if (ref === undefined) {
    return;
  }
  if (refs.some((item) => item.name === ref.name && item.version === ref.version)) {
    return;
  }
  refs.push(ref);
}

function rememberCve(entries: GroupedCve[], entry: GroupedCve): void {
  if (entries.some((item) => item.id === entry.id && item.packageName === entry.packageName && item.version === entry.version)) {
    return;
  }
  entries.push(entry);
}

function severityOf(raw: RawFinding): Severity {
  if (raw.severity === "critical" || CRITICAL_RULES.has(raw.ruleId)) {
    return "critical";
  }
  if (raw.ruleId.startsWith("secret:") && raw.severity === "high") {
    return "critical";
  }
  return raw.severity;
}

function unionTags(left: OwaspTags, right: OwaspTags): OwaspTags {
  return {
    top10: mergeNonEmpty(left.top10, right.top10),
    llm: mergeList(left.llm, right.llm),
    mcp: mergeList(left.mcp, right.mcp),
  };
}

function mergeList(left: string[], right: string[]): string[] {
  const seen = new Set<string>();
  const values: string[] = [];
  for (const value of [...left, ...right]) {
    if (!seen.has(value)) {
      seen.add(value);
      values.push(value);
    }
  }
  return values;
}

function mergeNonEmpty(left: [string, ...string[]], right: [string, ...string[]]): [string, ...string[]] {
  const values = mergeList(left, right);
  const first = values[0] ?? left[0];
  return [first, ...values.slice(1)];
}

function clip(value: string, max: number): string {
  const trimmed = value.replace(/\s+/g, " ").trim();
  return trimmed.length > max ? `${trimmed.slice(0, max - 1)}…` : trimmed;
}

export function advisoryCountLabel(count: number, unique: number): string {
  const noun = count === 1 ? "advisory" : "advisories";
  if (unique === count) {
    return `${String(count)} ${noun}`;
  }
  return `${String(count)} ${noun} (${String(unique)} unique ${unique === 1 ? "ID" : "IDs"})`;
}

function uniqueIds(entries: GroupedCve[]): number {
  return new Set(entries.map((entry) => entry.id)).size;
}

function groupedCveTitle(path: string, entries: GroupedCve[], total: number): string {
  return `${advisoryCountLabel(total, uniqueIds(entries))} in ${path}`;
}

function groupedCveMessage(path: string, entries: GroupedCve[], total = entries.length, unique = uniqueIds(entries)): string {
  const packages = [...new Set(entries.map((entry) => entry.packageName))];
  const preview = packages.slice(0, 4).join(", ");
  const extra = packages.length > 4 ? `, and ${String(packages.length - 4)} more` : "";
  const truncated = total > entries.length
    ? ` Showing ${String(entries.length)} of ${String(total)} advisories.`
    : "";
  return `${advisoryCountLabel(total, unique)} in ${path} covering ${preview}${extra}. Expand the grouped row to read each retained advisory with its own package, version, severity, title, description, and fix.${truncated}`;
}

export type PendingFinding = Omit<Finding, "explanation"> & { fixHint: string };

function draftFrom(raw: RawFinding, key: string, owasp: OwaspTags, severity: Severity): Draft {
  const draft: Draft = {
    id: createHash("sha256").update(key).digest("hex").slice(0, 16),
    engines: [raw.engine],
    rules: [raw.ruleId],
    title: clip(redactText(raw.title), 180),
    message: clip(redactText(raw.message), 700),
    severity,
    path: raw.path,
    startLine: raw.startLine,
    endLine: raw.endLine,
    fixHint: raw.fixHint,
    owasp,
    signal: signalOf(raw),
    dependencyRefs: [],
    groupedCves: [],
  };
  rememberRef(draft.dependencyRefs, dependencyRefFrom(raw));
  return draft;
}

export function normalizeFindings(repoDir: string, rawFindings: RawFinding[]): {
  findings: PendingFinding[];
  omittedFindings: number;
} {
  const groups = new Map<string, Draft>();
  for (const raw of rawFindings) {
    const path = raw.path;
    if (path.length === 0) {
      continue;
    }
    const severity = severityOf(raw);
    const owasp = tagFinding(raw);
    if (isCveFinding(raw)) {
      const key = `cve-group:${path}`;
      const entry = cveFrom({ ...raw, severity });
      const existing = groups.get(key);
      if (!existing) {
        const draft = draftFrom(raw, key, owasp, severity);
        rememberCve(draft.groupedCves, entry);
        draft.title = groupedCveTitle(path, draft.groupedCves, draft.groupedCves.length);
        draft.message = groupedCveMessage(path, draft.groupedCves);
        groups.set(key, draft);
        continue;
      }
      rememberCve(existing.groupedCves, entry);
      if (!existing.rules.includes(raw.ruleId)) {
        existing.rules.push(raw.ruleId);
      }
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = severity;
      }
      existing.signal = higherSignal(existing.signal, signalOf(raw));
      existing.owasp = unionTags(existing.owasp, owasp);
      rememberRef(existing.dependencyRefs, dependencyRefFrom(raw));
      existing.title = groupedCveTitle(path, existing.groupedCves, existing.groupedCves.length);
      existing.message = groupedCveMessage(path, existing.groupedCves);
      existing.fixHint = `Upgrade each flagged package to a version that is no longer listed. ${advisoryCountLabel(existing.groupedCves.length, uniqueIds(existing.groupedCves))} are grouped on this lockfile.`;
      continue;
    }
    const key = primaryCluster(path, raw.startLine, owasp);
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, draftFrom(raw, key, owasp, severity));
      continue;
    }
    if (!existing.engines.includes(raw.engine)) {
      existing.engines.push(raw.engine);
    }
    if (!existing.rules.includes(raw.ruleId)) {
      existing.rules.push(raw.ruleId);
    }
    if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity]) {
      existing.severity = severity;
      existing.title = clip(redactText(raw.title), 180);
      existing.fixHint = raw.fixHint || existing.fixHint;
    }
    const nextMessage = clip(redactText(raw.message), 700);
    if (!existing.message.includes(nextMessage) && existing.message.length < 900) {
      existing.message = clip(`${existing.message} ${nextMessage}`, 900);
    }
    existing.endLine = Math.max(existing.endLine, raw.endLine);
    existing.owasp = unionTags(existing.owasp, owasp);
    existing.signal = higherSignal(existing.signal, signalOf(raw));
    rememberRef(existing.dependencyRefs, dependencyRefFrom(raw));
  }

  const drafts = [...groups.values()].sort((left, right) => {
    const bySeverity = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
    if (bySeverity !== 0) {
      return bySeverity;
    }
    if (left.signal !== right.signal) {
      return left.signal === "high-signal" ? -1 : 1;
    }
    if (left.path !== right.path) {
      return left.path < right.path ? -1 : 1;
    }
    return left.startLine - right.startLine;
  });
  const omittedFindings = Math.max(0, drafts.length - MAX_FINDINGS);
  const kept = drafts.slice(0, MAX_FINDINGS).sort((left, right) => {
    if (left.signal !== right.signal) {
      return left.signal === "high-signal" ? -1 : 1;
    }
    const bySeverity = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
    if (bySeverity !== 0) {
      return bySeverity;
    }
    if (left.path !== right.path) {
      return left.path < right.path ? -1 : 1;
    }
    return left.startLine - right.startLine;
  });
  const findings = kept.map((draft) => {
    const engines = ENGINE_IDS.filter((id) => draft.engines.includes(id));
    const totalCves = draft.groupedCves.length;
    const grouped = retainedCves(draft.groupedCves);
    return {
      id: draft.id,
      engines: engines.length > 0 ? engines : draft.engines,
      rules: draft.rules,
      title: totalCves > 0 ? groupedCveTitle(draft.path, draft.groupedCves, totalCves) : draft.title,
      message: totalCves > 0 ? groupedCveMessage(draft.path, grouped, totalCves, uniqueIds(draft.groupedCves)) : draft.message,
      severity: draft.severity,
      path: draft.path,
      startLine: draft.startLine,
      endLine: draft.endLine,
      snippet: readSnippet(repoDir, draft.path, draft.startLine, draft.endLine),
      owasp: draft.owasp,
      signal: draft.signal,
      fixHint: draft.fixHint,
      ...(draft.dependencyRefs.length > 0 ? { dependencyRefs: draft.dependencyRefs } : {}),
      ...(totalCves > 0 ? { groupedCves: grouped, cveCount: totalCves, uniqueCveCount: uniqueIds(draft.groupedCves) } : {}),
    };
  });
  return { findings, omittedFindings };
}

export function higherOf(left: Severity, right: Severity): Severity {
  return higherSeverity(left, right);
}

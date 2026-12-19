import { createHash } from "node:crypto";
import { readSnippet } from "../boundary/snippet.ts";
import {
  ENGINE_IDS,
  SEVERITY_RANK,
  higherSeverity,
  type DependencyRef,
  type EngineId,
  type Finding,
  type OwaspTags,
  type RawFinding,
  type Severity,
} from "./model.ts";
import { primaryCluster, tagFinding } from "./owasp.ts";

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
  dependencyRefs: DependencyRef[];
};

function dependencyRefFrom(message: string): DependencyRef | undefined {
  const match = /^(\S+) (\S+) is flagged as /.exec(message);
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
    top10: mergeList(left.top10, right.top10),
    llm: mergeList(left.llm, right.llm),
    mcp: mergeList(left.mcp, right.mcp),
  };
}

function mergeList(left: [string, ...string[]], right: [string, ...string[]]): [string, ...string[]] {
  const seen = new Set<string>();
  const values: string[] = [];
  for (const value of [...left, ...right]) {
    if (!seen.has(value)) {
      seen.add(value);
      values.push(value);
    }
  }
  const first = values[0] ?? left[0];
  return [first, ...values.slice(1)];
}

function clip(value: string, max: number): string {
  const trimmed = value.replace(/\s+/g, " ").trim();
  return trimmed.length > max ? `${trimmed.slice(0, max - 1)}…` : trimmed;
}

export type PendingFinding = Omit<Finding, "explanation"> & { fixHint: string };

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
    const key = primaryCluster(path, raw.startLine, owasp);
    const existing = groups.get(key);
    if (!existing) {
      const draft: Draft = {
        id: createHash("sha256").update(key).digest("hex").slice(0, 16),
        engines: [raw.engine],
        rules: [raw.ruleId],
        title: clip(raw.title, 180),
        message: clip(raw.message, 700),
        severity,
        path,
        startLine: raw.startLine,
        endLine: raw.endLine,
        fixHint: raw.fixHint,
        owasp,
        dependencyRefs: [],
      };
      rememberRef(draft.dependencyRefs, dependencyRefFrom(raw.message));
      groups.set(key, draft);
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
      existing.title = clip(raw.title, 180);
      existing.fixHint = raw.fixHint || existing.fixHint;
    }
    if (!existing.message.includes(clip(raw.message, 700)) && existing.message.length < 900) {
      existing.message = clip(`${existing.message} ${raw.message}`, 900);
    }
    existing.endLine = Math.max(existing.endLine, raw.endLine);
    existing.owasp = unionTags(existing.owasp, owasp);
    rememberRef(existing.dependencyRefs, dependencyRefFrom(raw.message));
  }

  const drafts = [...groups.values()].sort((left, right) => {
    const bySeverity = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
    if (bySeverity !== 0) {
      return bySeverity;
    }
    if (left.path !== right.path) {
      return left.path < right.path ? -1 : 1;
    }
    return left.startLine - right.startLine;
  });
  const omittedFindings = Math.max(0, drafts.length - MAX_FINDINGS);
  const kept = drafts.slice(0, MAX_FINDINGS);
  const findings = kept.map((draft) => {
    const engines = ENGINE_IDS.filter((id) => draft.engines.includes(id));
    return {
      id: draft.id,
      engines: engines.length > 0 ? engines : draft.engines,
      rules: draft.rules,
      title: draft.title,
      message: draft.message,
      severity: draft.severity,
      path: draft.path,
      startLine: draft.startLine,
      endLine: draft.endLine,
      snippet: readSnippet(repoDir, draft.path, draft.startLine, draft.endLine),
      owasp: draft.owasp,
      fixHint: draft.fixHint,
      ...(draft.dependencyRefs.length > 0 ? { dependencyRefs: draft.dependencyRefs } : {}),
    };
  });
  return { findings, omittedFindings };
}

export function higherOf(left: Severity, right: Severity): Severity {
  return higherSeverity(left, right);
}

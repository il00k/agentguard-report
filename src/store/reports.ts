import crypto from "node:crypto";
import { isRecord, readString } from "../boundary/json.ts";
import {
  ENGINE_IDS,
  SEVERITIES,
  isEngineId,
  isReportId,
  isSeverity,
  isSignalTier,
  type AiConfigStatus,
  type CandidatePatch,
  type ChallengeEvidence,
  type ChallengePass,
  type ChallengeVerdict,
  type DependencyRef,
  type EngineId,
  type EngineStatus,
  type Finding,
  type GroupedCve,
  type Report,
  type ReportId,
  type ReportSource,
  type Risk,
  type Severity,
} from "../domain/model.ts";
import {
  isChallengeConfidence,
  isChallengeProvider,
  isChallengeVerdictKind,
  isRemediationTarget,
} from "../domain/challenge.ts";

export const SESSION_IDLE_MS = 30 * 60 * 1000;
export const MAX_SESSIONS = 64;
const TOKEN_BYTES = 32;
const TOKEN_HEX = /^[0-9a-f]{64}$/;
const SWEEP_MS = 60_000;
const DUMMY_TOKEN = Buffer.alloc(TOKEN_BYTES);

type SessionRecord = {
  token: Buffer;
  report: Report;
  lastAccessMs: number;
};

export type ReportStore = {
  saveSession: (report: Report) => { tokenHex: string };
  readSession: (tokenHex: string | undefined, id: ReportId) => Report | undefined;
  deleteSession: (tokenHex: string | undefined, id: ReportId) => boolean;
  forgetSession: (tokenHex: string | undefined) => void;
  saveSample: (report: Report) => void;
  readSample: (id: ReportId) => Report | undefined;
  close: () => void;
};

function isNonEmptyStrings(value: unknown): value is [string, ...string[]] {
  return Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === "string" && item.length > 0);
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function parseSource(value: unknown): ReportSource | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  if (value.kind === "github") {
    const url = readString(value, "url");
    const owner = readString(value, "owner");
    const repo = readString(value, "repo");
    if (url === undefined || owner === undefined || repo === undefined) {
      return undefined;
    }
    return { kind: "github", url, owner, repo };
  }
  if (value.kind === "fixture") {
    const name = readString(value, "name");
    return name === undefined ? undefined : { kind: "fixture", name };
  }
  return undefined;
}

function parseStatus(value: unknown): EngineStatus | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const state = value.state;
  const detail = readString(value, "detail");
  const durationMs = value.durationMs;
  const findingCount = value.findingCount;
  if (
    (state !== "ok" && state !== "skipped" && state !== "failed" && state !== "timeout") ||
    detail === undefined ||
    typeof durationMs !== "number" ||
    typeof findingCount !== "number"
  ) {
    return undefined;
  }
  return { state, detail, durationMs, findingCount };
}

function parseFinding(value: unknown): Finding | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const id = readString(value, "id");
  const title = readString(value, "title");
  const message = readString(value, "message");
  const severity = readString(value, "severity");
  const filePath = readString(value, "path");
  const snippet = readString(value, "snippet");
  if (
    id === undefined ||
    title === undefined ||
    message === undefined ||
    severity === undefined ||
    !isSeverity(severity) ||
    filePath === undefined ||
    snippet === undefined ||
    typeof value.startLine !== "number" ||
    typeof value.endLine !== "number" ||
    !Array.isArray(value.engines) ||
    !Array.isArray(value.rules) ||
    !value.engines.every((engine) => typeof engine === "string" && isEngineId(engine)) ||
    !value.rules.every((rule) => typeof rule === "string")
  ) {
    return undefined;
  }
  const owasp = value.owasp;
  const explanation = value.explanation;
  if (!isRecord(owasp) || !isRecord(explanation)) {
    return undefined;
  }
  if (!isNonEmptyStrings(owasp.top10) || !isStringList(owasp.llm) || !isStringList(owasp.mcp)) {
    return undefined;
  }
  const signal = typeof value.signal === "string" && isSignalTier(value.signal) ? value.signal : "high-signal";
  const source = explanation.source;
  const impact = readString(explanation, "impact");
  const fix = readString(explanation, "fix");
  if ((source !== "grok" && source !== "fallback") || impact === undefined || fix === undefined) {
    return undefined;
  }
  const engines = value.engines.filter((engine): engine is EngineId => typeof engine === "string" && isEngineId(engine));
  const rules = value.rules.filter((rule): rule is string => typeof rule === "string");
  const firstEngine = engines[0];
  const firstRule = rules[0];
  if (firstEngine === undefined || firstRule === undefined) {
    return undefined;
  }
  return {
    id,
    engines: [firstEngine, ...engines.slice(1)],
    rules: [firstRule, ...rules.slice(1)],
    title,
    message,
    severity,
    path: filePath,
    startLine: value.startLine,
    endLine: value.endLine,
    snippet,
    owasp: { top10: owasp.top10, llm: owasp.llm, mcp: owasp.mcp },
    explanation: { source, impact, fix },
    signal,
    ...optionalDependencyRefs(value.dependencyRefs),
    ...optionalGroupedCves(value.groupedCves, value.cveCount, value.uniqueCveCount),
    ...optionalChallenge(value.challenge),
    ...optionalPatch(value.candidatePatch),
  };
}

function parseDependencyRef(value: unknown): DependencyRef | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const name = readString(value, "name");
  const version = readString(value, "version");
  if (name === undefined || version === undefined) {
    return undefined;
  }
  return { name, version };
}

function optionalDependencyRefs(value: unknown): { dependencyRefs?: DependencyRef[] } {
  if (!Array.isArray(value)) {
    return {};
  }
  const refs: DependencyRef[] = [];
  for (const item of value) {
    const parsed = parseDependencyRef(item);
    if (parsed) {
      refs.push(parsed);
    }
  }
  return refs.length > 0 ? { dependencyRefs: refs } : {};
}

function parseGroupedCve(value: unknown): GroupedCve | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const id = readString(value, "id");
  const packageName = readString(value, "packageName");
  const version = readString(value, "version");
  const severity = readString(value, "severity");
  const title = readString(value, "title");
  const description = readString(value, "description");
  const fixHint = readString(value, "fixHint") ?? "";
  if (
    id === undefined ||
    packageName === undefined ||
    version === undefined ||
    severity === undefined ||
    !isSeverity(severity) ||
    title === undefined ||
    description === undefined
  ) {
    return undefined;
  }
  return { id, packageName, version, severity, title, description, fixHint };
}

function optionalGroupedCves(value: unknown, count: unknown, unique: unknown): { groupedCves?: GroupedCve[]; cveCount?: number; uniqueCveCount?: number } {
  if (!Array.isArray(value)) {
    return {};
  }
  const grouped: GroupedCve[] = [];
  for (const item of value) {
    const parsed = parseGroupedCve(item);
    if (parsed) {
      grouped.push(parsed);
    }
  }
  if (grouped.length === 0) {
    return {};
  }
  return {
    groupedCves: grouped,
    cveCount: typeof count === "number" ? count : grouped.length,
    ...(typeof unique === "number" ? { uniqueCveCount: unique } : {}),
  };
}

function parseEvidence(value: unknown): ChallengeEvidence[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const evidence: ChallengeEvidence[] = [];
  for (const item of value) {
    if (!isRecord(item)) {
      return undefined;
    }
    const path = readString(item, "path");
    const quote = readString(item, "quote");
    if (path === undefined || quote === undefined || typeof item.line !== "number" || !Number.isInteger(item.line) || item.line < 1) {
      return undefined;
    }
    evidence.push({ path, line: item.line, quote });
  }
  return evidence;
}

function parseChallenge(value: unknown): ChallengeVerdict | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const verdict = readString(value, "verdict");
  const confidence = readString(value, "confidence");
  const rationale = readString(value, "rationale");
  const model = readString(value, "model");
  const evidence = parseEvidence(value.evidence);
  if (
    verdict === undefined ||
    !isChallengeVerdictKind(verdict) ||
    confidence === undefined ||
    !isChallengeConfidence(confidence) ||
    rationale === undefined ||
    model === undefined ||
    evidence === undefined
  ) {
    return undefined;
  }
  return { verdict, confidence, evidence, rationale, model };
}

function optionalChallenge(value: unknown): { challenge?: ChallengeVerdict } {
  if (value === undefined) {
    return {};
  }
  const challenge = parseChallenge(value);
  return challenge ? { challenge } : {};
}

function parsePatch(value: unknown): CandidatePatch | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const patch = readString(value, "patch");
  const rationale = readString(value, "rationale");
  const model = readString(value, "model");
  if (patch === undefined || rationale === undefined || model === undefined) {
    return undefined;
  }
  return { patch, rationale, model };
}

function optionalPatch(value: unknown): { candidatePatch?: CandidatePatch } {
  if (value === undefined) {
    return {};
  }
  const candidatePatch = parsePatch(value);
  return candidatePatch ? { candidatePatch } : {};
}

function parseChallengePass(value: unknown): ChallengePass | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const provider = readString(value, "provider");
  const model = readString(value, "model");
  const outcome = readString(value, "outcome");
  if (
    provider === undefined ||
    !isChallengeProvider(provider) ||
    model === undefined ||
    (outcome !== "ok" && outcome !== "rejected" && outcome !== "rate-limited" && outcome !== "unavailable" && outcome !== "capped" && outcome !== "partial" && outcome !== "skipped")
  ) {
    return undefined;
  }
  const detail = readString(value, "detail") ?? (outcome === "ok"
    ? `${model} (${outcome})`
    : `${model} (${outcome}). Findings were not verified or cleared.`);
  const reviewed = typeof value.reviewed === "number" ? value.reviewed : undefined;
  const total = typeof value.total === "number" ? value.total : undefined;
  return {
    provider,
    model,
    outcome,
    detail,
    ...(reviewed === undefined ? {} : { reviewed }),
    ...(total === undefined ? {} : { total }),
  };
}

function parseAiConfig(value: unknown): AiConfigStatus | undefined {
  if (!isRecord(value) || typeof value.found !== "boolean" || !Array.isArray(value.files)) {
    return undefined;
  }
  const files = value.files.filter((item): item is string => typeof item === "string");
  const statusLine = readString(value, "statusLine");
  if (statusLine === undefined) {
    return undefined;
  }
  return { found: value.found, files, statusLine };
}

function emptyCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function parseRisk(value: unknown): Risk | undefined {
  if (!isRecord(value) || typeof value.score !== "number" || typeof value.label !== "string") {
    return undefined;
  }
  if (!isRiskLabel(value.label)) {
    return undefined;
  }
  const counts = emptyCounts();
  if (!isRecord(value.counts)) {
    return undefined;
  }
  for (const severity of SEVERITIES) {
    const count = value.counts[severity];
    counts[severity] = typeof count === "number" ? count : 0;
  }
  return {
    score: value.score,
    label: value.label,
    counts,
  };
}

function isRiskLabel(value: string): value is Risk["label"] {
  return value === "critical" || value === "high" || value === "medium" || value === "low" || value === "clean";
}

export function parseReport(value: unknown): Report | undefined {
  if (!isRecord(value) || value.version !== 1) {
    return undefined;
  }
  const id = readString(value, "id");
  const scannedAt = readString(value, "scannedAt");
  const source = parseSource(value.source);
  const risk = parseRisk(value.risk);
  if (id === undefined || !isReportId(id) || scannedAt === undefined || source === undefined || risk === undefined) {
    return undefined;
  }
  if (!isRecord(value.engines) || !Array.isArray(value.findings)) {
    return undefined;
  }
  const engines = {} as Record<EngineId, EngineStatus>;
  for (const engineId of ENGINE_IDS) {
    const status = parseStatus(value.engines[engineId]);
    if (status === undefined) {
      return undefined;
    }
    engines[engineId] = status;
  }
  const findings: Finding[] = [];
  for (const finding of value.findings) {
    const parsed = parseFinding(finding);
    if (parsed === undefined) {
      return undefined;
    }
    findings.push(parsed);
  }
  const commitSha = value.commitSha === null ? null : readString(value, "commitSha") ?? null;
  const report: Report = {
    version: 1,
    id,
    source,
    commitSha,
    scannedAt,
    risk,
    engines,
    findings,
    omittedFindings: typeof value.omittedFindings === "number" ? value.omittedFindings : 0,
  };
  const challenge = parseChallengePass(value.challenge);
  if (challenge) {
    report.challenge = challenge;
  }
  const aiConfig = parseAiConfig(value.aiConfig);
  if (aiConfig) {
    report.aiConfig = aiConfig;
  }
  const remediationTarget = readString(value, "remediationTarget");
  if (remediationTarget !== undefined && isRemediationTarget(remediationTarget)) {
    report.remediationTarget = remediationTarget;
  }
  return report;
}

function tokenBuffer(tokenHex: string | undefined): Buffer | undefined {
  if (tokenHex === undefined) {
    return undefined;
  }
  const normalized = tokenHex.trim().toLowerCase();
  if (!TOKEN_HEX.test(normalized)) {
    return undefined;
  }
  const token = Buffer.from(normalized, "hex");
  return token.length === TOKEN_BYTES ? token : undefined;
}

function tokensEqual(left: Buffer, right: Buffer): boolean {
  if (left.length !== TOKEN_BYTES || right.length !== TOKEN_BYTES) {
    return false;
  }
  return crypto.timingSafeEqual(left, right);
}

export function openStore(now: () => number = Date.now): ReportStore {
  const sessions = new Map<string, SessionRecord>();
  let sample: Report | undefined;

  const expired = (record: SessionRecord, at: number): boolean => at - record.lastAccessMs > SESSION_IDLE_MS;

  const sweep = (): void => {
    const at = now();
    for (const [key, record] of sessions) {
      if (expired(record, at)) {
        sessions.delete(key);
      }
    }
  };

  const evictOldest = (): void => {
    let oldestKey: string | undefined;
    let oldestAccess = Number.POSITIVE_INFINITY;
    for (const [key, record] of sessions) {
      if (record.lastAccessMs < oldestAccess) {
        oldestAccess = record.lastAccessMs;
        oldestKey = key;
      }
    }
    if (oldestKey !== undefined) {
      sessions.delete(oldestKey);
    }
  };

  const timer = setInterval(sweep, SWEEP_MS);
  timer.unref();

  const live = (tokenHex: string | undefined): SessionRecord | undefined => {
    const provided = tokenBuffer(tokenHex);
    if (provided === undefined) {
      return undefined;
    }
    sweep();
    const key = provided.toString("hex");
    const record = sessions.get(key);
    const expected = record?.token ?? DUMMY_TOKEN;
    const matched = tokensEqual(expected, provided);
    if (!record || !matched || expired(record, now())) {
      if (record && expired(record, now())) {
        sessions.delete(key);
      }
      return undefined;
    }
    return record;
  };

  return {
    saveSession(report) {
      sweep();
      while (sessions.size >= MAX_SESSIONS) {
        evictOldest();
      }
      const token = crypto.randomBytes(TOKEN_BYTES);
      const tokenHex = token.toString("hex");
      sessions.set(tokenHex, { token, report, lastAccessMs: now() });
      return { tokenHex };
    },
    readSession(tokenHex, id) {
      const record = live(tokenHex);
      if (!record || record.report.id !== id) {
        return undefined;
      }
      record.lastAccessMs = now();
      return record.report;
    },
    deleteSession(tokenHex, id) {
      const record = live(tokenHex);
      if (!record || record.report.id !== id) {
        return false;
      }
      sessions.delete(record.token.toString("hex"));
      return true;
    },
    forgetSession(tokenHex) {
      const record = live(tokenHex);
      if (record) {
        sessions.delete(record.token.toString("hex"));
      }
    },
    saveSample(report) {
      sample = report;
    },
    readSample(id) {
      return sample !== undefined && sample.id === id ? sample : undefined;
    },
    close() {
      clearInterval(timer);
      sessions.clear();
      sample = undefined;
    },
  };
}

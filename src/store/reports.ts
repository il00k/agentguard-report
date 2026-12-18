import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { isRecord, readString } from "../boundary/json.ts";
import {
  ENGINE_IDS,
  SEVERITIES,
  isEngineId,
  isReportId,
  isSeverity,
  type EngineId,
  type EngineStatus,
  type Finding,
  type Report,
  type ReportId,
  type ReportSource,
  type ReportSummary,
  type Risk,
  type Severity,
} from "../domain/model.ts";

export type ReportStore = {
  save: (report: Report) => void;
  get: (id: ReportId) => Report | undefined;
  list: () => ReportSummary[];
  close: () => void;
};

function isNonEmptyStrings(value: unknown): value is [string, ...string[]] {
  return Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === "string" && item.length > 0);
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
  if (!isNonEmptyStrings(owasp.top10) || !isNonEmptyStrings(owasp.llm) || !isNonEmptyStrings(owasp.mcp)) {
    return undefined;
  }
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
  };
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
  return {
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
}

export function summarize(report: Report): ReportSummary {
  return {
    id: report.id,
    source: report.source,
    scannedAt: report.scannedAt,
    risk: report.risk,
    findingCount: report.findings.length,
  };
}

export function openStore(dbPath: string): ReportStore {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      sample INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      payload TEXT NOT NULL
    )
  `);
  const saveStatement = db.prepare(
    "INSERT INTO reports (id, sample, updated_at, payload) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET sample = excluded.sample, updated_at = excluded.updated_at, payload = excluded.payload",
  );
  const getStatement = db.prepare("SELECT payload FROM reports WHERE id = ?");
  const listStatement = db.prepare("SELECT payload FROM reports ORDER BY sample DESC, updated_at DESC");
  return {
    save(report) {
      const sample = report.source.kind === "fixture" ? 1 : 0;
      saveStatement.run(report.id, sample, report.scannedAt, JSON.stringify(report));
    },
    get(id) {
      const row = getStatement.get(id);
      if (!isRecord(row) || typeof row.payload !== "string") {
        return undefined;
      }
      try {
        const payload: unknown = JSON.parse(row.payload);
        return parseReport(payload);
      } catch {
        return undefined;
      }
    },
    list() {
      const rows = listStatement.all();
      const summaries: ReportSummary[] = [];
      for (const row of rows) {
        if (!isRecord(row) || typeof row.payload !== "string") {
          continue;
        }
        try {
          const payload: unknown = JSON.parse(row.payload);
          const report = parseReport(payload);
          if (report) {
            summaries.push(summarize(report));
          }
        } catch {
          continue;
        }
      }
      return summaries;
    },
    close() {
      db.close();
    },
  };
}

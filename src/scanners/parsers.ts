import { toRepoPath } from "../boundary/snippet.ts";
import { isRecord, parseJsonText, readNumber, readString } from "../boundary/json.ts";
import { emptyHints, isSignalTier, type EngineId, type GroupedCve, type RawFinding, type Severity } from "../domain/model.ts";

function lineOf(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value) || value < 1) {
    return 1;
  }
  return Math.floor(value);
}

function clip(value: string, max: number): string {
  const trimmed = value.replace(/\s+/g, " ").trim();
  return trimmed.length > max ? `${trimmed.slice(0, max - 1)}…` : trimmed;
}

function severityFrom(value: string | undefined, table: Record<string, Severity>, fallback: Severity): Severity {
  if (value === undefined) {
    return fallback;
  }
  return table[value.toLowerCase()] ?? fallback;
}

const TEXT_SEVERITY: Record<string, Severity> = {
  critical: "critical",
  error: "high",
  high: "high",
  warning: "medium",
  warn: "medium",
  medium: "medium",
  low: "low",
  note: "info",
  info: "info",
  style: "info",
  unknown: "info",
};

function baseFinding(input: {
  engine: EngineId;
  ruleId: string;
  title: string;
  message: string;
  severity: Severity;
  path: string;
  startLine: number;
  endLine: number;
  fixHint?: string;
  hints?: RawFinding["hints"];
  cve?: GroupedCve;
}): RawFinding {
  return {
    engine: input.engine,
    ruleId: input.ruleId,
    title: clip(input.title, 180),
    message: clip(input.message, 700),
    severity: input.severity,
    path: input.path,
    startLine: input.startLine,
    endLine: Math.max(input.startLine, input.endLine),
    fixHint: input.fixHint ?? "",
    hints: input.hints ?? emptyHints(),
    ...(input.cve === undefined ? {} : { cve: input.cve }),
  };
}

export function parseCfgaudit(stdout: string, repoDir: string): RawFinding[] | undefined {
  const parsed = parseJsonText(stdout);
  if (!Array.isArray(parsed)) {
    return undefined;
  }
  const findings: RawFinding[] = [];
  for (const item of parsed) {
    if (!isRecord(item)) {
      continue;
    }
    const file = readString(item, "File");
    const ruleId = readString(item, "RuleID");
    const message = readString(item, "Message");
    if (file === undefined || ruleId === undefined || message === undefined) {
      continue;
    }
    const repoPath = toRepoPath(repoDir, file);
    if (repoPath === undefined) {
      continue;
    }
    const owasp = readString(item, "OWASP");
    const line = lineOf(readNumber(item, "Line"));
    findings.push(
      baseFinding({
        engine: "cfgaudit",
        ruleId,
        title: ruleId,
        message,
        severity: severityFrom(readString(item, "Severity"), TEXT_SEVERITY, "medium"),
        path: repoPath,
        startLine: line,
        endLine: line,
        hints: { top10: [], llm: owasp ? [owasp] : [], mcp: [] },
      }),
    );
  }
  return findings;
}

export function parseSarif(stdout: string, repoDir: string, engine: EngineId): RawFinding[] | undefined {
  const parsed = parseJsonText(stdout);
  if (!isRecord(parsed) || !Array.isArray(parsed.runs)) {
    return undefined;
  }
  const findings: RawFinding[] = [];
  for (const run of parsed.runs) {
    if (!isRecord(run) || !Array.isArray(run.results)) {
      continue;
    }
    for (const result of run.results) {
      if (!isRecord(result)) {
        continue;
      }
      const locations = result.locations;
      const location = Array.isArray(locations) ? locations[0] : undefined;
      if (!isRecord(location)) {
        continue;
      }
      const physical = location.physicalLocation;
      if (!isRecord(physical)) {
        continue;
      }
      const artifact = physical.artifactLocation;
      const region = physical.region;
      const uri = isRecord(artifact) ? readString(artifact, "uri") : undefined;
      if (uri === undefined) {
        continue;
      }
      const repoPath = toRepoPath(repoDir, uri);
      if (repoPath === undefined) {
        continue;
      }
      const start = isRecord(region) ? lineOf(readNumber(region, "startLine")) : 1;
      const end = isRecord(region) ? lineOf(readNumber(region, "endLine") ?? start) : start;
      const messageRecord = result.message;
      const message = isRecord(messageRecord) ? readString(messageRecord, "text") ?? "Finding" : "Finding";
      const ruleId = readString(result, "ruleId") ?? `${engine}/unknown`;
      findings.push(
        baseFinding({
          engine,
          ruleId,
          title: ruleId,
          message,
          severity: severityFrom(readString(result, "level"), TEXT_SEVERITY, "medium"),
          path: repoPath,
          startLine: start,
          endLine: end,
        }),
      );
    }
  }
  return findings;
}

export function parseActionlint(stdout: string, repoDir: string): RawFinding[] | undefined {
  if (stdout.trim().length === 0) {
    return [];
  }
  const parsed = parseJsonText(stdout);
  if (!Array.isArray(parsed)) {
    return undefined;
  }
  const findings: RawFinding[] = [];
  for (const item of parsed) {
    if (!isRecord(item)) {
      continue;
    }
    const file = readString(item, "filepath");
    const message = readString(item, "message");
    if (file === undefined || message === undefined) {
      continue;
    }
    const repoPath = toRepoPath(repoDir, file);
    if (repoPath === undefined) {
      continue;
    }
    const line = lineOf(readNumber(item, "line"));
    const kind = readString(item, "kind") ?? "workflow";
    findings.push(
      baseFinding({
        engine: "actionlint",
        ruleId: `actionlint/${kind}`,
        title: kind,
        message,
        severity: "medium",
        path: repoPath,
        startLine: line,
        endLine: line,
      }),
    );
  }
  return findings;
}

export function parseShellcheck(stdout: string, repoDir: string): RawFinding[] | undefined {
  if (stdout.trim().length === 0) {
    return [];
  }
  const parsed = parseJsonText(stdout);
  if (!Array.isArray(parsed)) {
    return undefined;
  }
  const findings: RawFinding[] = [];
  for (const item of parsed) {
    if (!isRecord(item)) {
      continue;
    }
    const file = readString(item, "file");
    const message = readString(item, "message");
    const code = readNumber(item, "code");
    if (file === undefined || message === undefined || code === undefined) {
      continue;
    }
    const repoPath = toRepoPath(repoDir, file);
    if (repoPath === undefined) {
      continue;
    }
    const level = readString(item, "level");
    findings.push(
      baseFinding({
        engine: "shellcheck",
        ruleId: `SC${String(code)}`,
        title: `SC${String(code)}`,
        message,
        severity: severityFrom(level, { error: "high", warning: "medium", info: "low", style: "info" }, "low"),
        path: repoPath,
        startLine: lineOf(readNumber(item, "line")),
        endLine: lineOf(readNumber(item, "endLine") ?? readNumber(item, "line")),
      }),
    );
  }
  return findings;
}

function metaStrings(metadata: unknown, key: string): string[] {
  if (!isRecord(metadata)) {
    return [];
  }
  const value = metadata[key];
  return typeof value === "string" && value.length > 0 ? [value] : [];
}

function metaSignal(metadata: unknown): RawFinding["hints"]["signal"] {
  if (!isRecord(metadata)) {
    return undefined;
  }
  const value = metadata.signal ?? metadata["agentguard-signal"];
  return typeof value === "string" && isSignalTier(value) ? value : undefined;
}

export function parseOpengrep(stdout: string, repoDir: string): RawFinding[] | undefined {
  const parsed = parseJsonText(stdout);
  if (!isRecord(parsed) || !Array.isArray(parsed.results)) {
    return undefined;
  }
  const findings: RawFinding[] = [];
  for (const result of parsed.results) {
    if (!isRecord(result)) {
      continue;
    }
    const file = readString(result, "path");
    const checkId = readString(result, "check_id");
    const extra = result.extra;
    if (file === undefined || checkId === undefined || !isRecord(extra)) {
      continue;
    }
    const repoPath = toRepoPath(repoDir, file);
    if (repoPath === undefined) {
      continue;
    }
    const marker = checkId.lastIndexOf("agentguard.");
    const ruleId = marker >= 0 ? checkId.slice(marker) : checkId;
    const start = result.start;
    const end = result.end;
    const metadata = extra.metadata;
    const fix = isRecord(metadata) ? readString(metadata, "fix") ?? "" : "";
    findings.push(
      baseFinding({
        engine: "opengrep",
        ruleId,
        title: ruleId,
        message: readString(extra, "message") ?? ruleId,
        severity: severityFrom(readString(extra, "severity"), { error: "high", warning: "medium", info: "info" }, "medium"),
        path: repoPath,
        startLine: isRecord(start) ? lineOf(readNumber(start, "line")) : 1,
        endLine: isRecord(end) ? lineOf(readNumber(end, "line")) : 1,
        fixHint: fix,
        hints: {
          top10: metaStrings(metadata, "agentguard-top10"),
          llm: metaStrings(metadata, "agentguard-llm"),
          mcp: metaStrings(metadata, "agentguard-mcp"),
          signal: metaSignal(metadata),
        },
      }),
    );
  }
  return findings;
}

export function parseTrivy(stdout: string, repoDir: string): RawFinding[] | undefined {
  const parsed = parseJsonText(stdout);
  if (!isRecord(parsed)) {
    return undefined;
  }
  if (!Array.isArray(parsed.Results)) {
    return [];
  }
  const findings: RawFinding[] = [];
  for (const result of parsed.Results) {
    if (!isRecord(result)) {
      continue;
    }
    const target = readString(result, "Target") ?? "";
    const repoPath = toRepoPath(repoDir, target === "" ? "." : target);
    if (repoPath === undefined) {
      continue;
    }
    pushVulns(findings, result.Vulnerabilities, repoPath);
    pushMisconfig(findings, result.Misconfigurations, repoPath);
    pushSecrets(findings, result.Secrets, repoPath);
  }
  return findings;
}

function pushVulns(findings: RawFinding[], value: unknown, repoPath: string): void {
  if (!Array.isArray(value)) {
    return;
  }
  for (const item of value) {
    if (!isRecord(item)) {
      continue;
    }
    const id = readString(item, "VulnerabilityID");
    if (id === undefined) {
      continue;
    }
    const pkg = readString(item, "PkgName") ?? "dependency";
    const installed = readString(item, "InstalledVersion") ?? "";
    const fixed = readString(item, "FixedVersion");
    const title = readString(item, "Title") ?? id;
    const description = clip(readString(item, "Description") ?? title, 400);
    const severity = severityFrom(readString(item, "Severity"), TEXT_SEVERITY, "medium");
    const fixHint = fixed ? `Upgrade ${pkg} to ${fixed}.` : `Upgrade ${pkg} to a version that fixes ${id}.`;
    findings.push(
      baseFinding({
        engine: "trivy",
        ruleId: id,
        title,
        message: `${pkg} ${installed} is flagged as ${id}. ${title}`,
        severity,
        path: repoPath,
        startLine: 1,
        endLine: 1,
        fixHint,
        hints: { top10: [], llm: [], mcp: [], signal: "high-signal" },
        cve: {
          id,
          packageName: pkg,
          version: installed,
          severity,
          title,
          description,
          fixHint,
        },
      }),
    );
  }
}

function pushMisconfig(findings: RawFinding[], value: unknown, repoPath: string): void {
  if (!Array.isArray(value)) {
    return;
  }
  for (const item of value) {
    if (!isRecord(item)) {
      continue;
    }
    const id = readString(item, "ID");
    const title = readString(item, "Title") ?? id ?? "misconfiguration";
    if (id === undefined) {
      continue;
    }
    const cause = item.CauseMetadata;
    const start = isRecord(cause) ? lineOf(readNumber(cause, "StartLine")) : 1;
    const end = isRecord(cause) ? lineOf(readNumber(cause, "EndLine") ?? start) : start;
    const description = readString(item, "Description") ?? title;
    const resolution = readString(item, "Resolution") ?? "";
    findings.push(
      baseFinding({
        engine: "trivy",
        ruleId: id,
        title,
        message: description,
        severity: severityFrom(readString(item, "Severity"), TEXT_SEVERITY, "medium"),
        path: repoPath,
        startLine: start,
        endLine: end,
        fixHint: resolution,
      }),
    );
  }
}

function pushSecrets(findings: RawFinding[], value: unknown, repoPath: string): void {
  if (!Array.isArray(value)) {
    return;
  }
  for (const item of value) {
    if (!isRecord(item)) {
      continue;
    }
    const rule = readString(item, "RuleID") ?? "secret";
    const title = readString(item, "Title") ?? "Secret";
    const start = lineOf(readNumber(item, "StartLine"));
    const end = lineOf(readNumber(item, "EndLine") ?? start);
    findings.push(
      baseFinding({
        engine: "trivy",
        ruleId: `secret:${rule}`,
        title,
        message: `${title} appears in this file. The matched text is omitted from the report.`,
        severity: severityFrom(readString(item, "Severity"), TEXT_SEVERITY, "high"),
        path: repoPath,
        startLine: start,
        endLine: end,
        fixHint: "Remove the secret from the repository, rotate it, and load it from outside the checkout.",
      }),
    );
  }
}

import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { explainFindings, type ExplainInput } from "../domain/explain.ts";
import { ENGINE_IDS, reportIdFor, type EngineId, type EngineStatus, type Finding, type Report, type ReportSource } from "../domain/model.ts";
import { normalizeFindings } from "../domain/normalize.ts";
import { scoreRisk } from "../domain/risk.ts";
import { failed, type ScanContext } from "../scanners/plugin.ts";
import { scannerPlugins } from "../scanners/registry.ts";

const emptyStatus = (detail: string): EngineStatus => ({
  state: "skipped",
  detail,
  durationMs: 0,
  findingCount: 0,
});

function blankEngines(): Record<EngineId, EngineStatus> {
  return {
    cfgaudit: emptyStatus("not run"),
    zizmor: emptyStatus("not run"),
    actionlint: emptyStatus("not run"),
    opengrep: emptyStatus("not run"),
    trivy: emptyStatus("not run"),
    shellcheck: emptyStatus("not run"),
  };
}

export async function scanDirectory(input: {
  repoDir: string;
  source: ReportSource;
  commitSha: string | null;
  rulesDir: string;
  trivyCacheDir: string;
  now?: Date;
  explain?: (findings: ExplainInput[]) => Promise<Map<string, { source: "grok" | "fallback"; impact: string; fix: string }>>;
}): Promise<Report> {
  const owner = input.source.kind === "github" ? input.source.owner : ".sample";
  const repo = input.source.kind === "github" ? input.source.repo : input.source.name;
  const id = reportIdFor(owner, repo);
  if (id === undefined) {
    throw new Error("repository name cannot be used as a report id");
  }
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-home-"));
  try {
    const context: ScanContext = {
      repoDir: input.repoDir,
      homeDir,
      rulesDir: input.rulesDir,
      trivyCacheDir: input.trivyCacheDir,
    };
    const runs = await Promise.all(
      scannerPlugins().map(async (plugin) => {
        try {
          return [plugin.id, await plugin.scan(context)] as const;
        } catch (error) {
          const detail = error instanceof Error ? error.message : "engine failed";
          return [plugin.id, failed(detail, 0)] as const;
        }
      }),
    );
    const engines = blankEngines();
    const raw = [];
    for (const [engineId, run] of runs) {
      engines[engineId] = run.status;
      raw.push(...run.findings);
    }
    for (const engineId of ENGINE_IDS) {
      if (engines[engineId].detail === "not run") {
        engines[engineId] = emptyStatus("engine missing from registry");
      }
    }
    const normalized = normalizeFindings(input.repoDir, raw);
    const explainInputs: ExplainInput[] = normalized.findings.map((finding) => ({
      id: finding.id,
      title: finding.title,
      message: finding.message,
      path: finding.path,
      startLine: finding.startLine,
      severity: finding.severity,
      rules: finding.rules,
      owasp: finding.owasp,
      fixHint: finding.fixHint,
      snippet: finding.snippet,
    }));
    const explanations = input.explain
      ? await input.explain(explainInputs)
      : await explainFindings(explainInputs);
    const findings: Finding[] = normalized.findings.map((finding) => {
      const explanation = explanations.get(finding.id) ?? {
        source: "fallback" as const,
        impact: finding.message,
        fix: finding.fixHint || "Review the flagged line and remove the unsafe pattern.",
      };
      return {
        id: finding.id,
        engines: finding.engines,
        rules: finding.rules,
        title: finding.title,
        message: finding.message,
        severity: finding.severity,
        path: finding.path,
        startLine: finding.startLine,
        endLine: finding.endLine,
        snippet: finding.snippet,
        owasp: finding.owasp,
        explanation,
      };
    });
    const report: Report = {
      version: 1,
      id,
      source: input.source,
      commitSha: input.commitSha,
      scannedAt: (input.now ?? new Date()).toISOString(),
      risk: scoreRisk(findings.map((finding) => finding.severity)),
      engines,
      findings,
      omittedFindings: normalized.omittedFindings,
    };
    return report;
  } finally {
    await fs.rm(homeDir, { recursive: true, force: true });
  }
}

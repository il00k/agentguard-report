import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { BYOK_CAPS, ByokRunCanceled, type GrokUse, type KeyLease } from "../domain/byok.ts";
import {
  CHALLENGE_CAPS,
  CHALLENGE_MODELS,
  challengeFindings,
  challengePassFrom,
  challengeProviderFrom,
  generateCandidatePatches,
  remediationTargetFrom,
  type ChallengeProvider,
  type ChallengeUse,
  type FixUse,
  type RemediationTarget,
} from "../domain/challenge.ts";
import { explainFindings, type ExplainInput } from "../domain/explain.ts";
import { ENGINE_IDS, reportIdFor, type EngineId, type EngineStatus, type Finding, type Report, type ReportSource } from "../domain/model.ts";
import { DEFAULT_GROK_MODEL } from "../domain/models.ts";
import { normalizeFindings } from "../domain/normalize.ts";
import { detectAiConfig } from "./ai-surface.ts";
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
  byok?: KeyLease;
  challengeKey?: KeyLease;
  fixKey?: KeyLease;
  challengeProvider?: ChallengeProvider;
  challengeModel?: string;
  grokModel?: string;
  fixModel?: string;
  remediationTarget?: RemediationTarget;
  signal?: AbortSignal;
  onGrok?: (use: GrokUse) => void;
  onChallenge?: (use: ChallengeUse) => void;
  onFix?: (use: FixUse) => void;
  fetchImpl?: typeof fetch;
}): Promise<Report> {
  const owner = input.source.kind === "github" ? input.source.owner : ".sample";
  const repo = input.source.kind === "github" ? input.source.repo : input.source.name;
  const id = reportIdFor(owner, repo);
  if (id === undefined) {
    throw new Error("repository name cannot be used as a report id");
  }
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-home-"));
  try {
    if (input.signal?.aborted) {
      throw new ByokRunCanceled();
    }
    const context: ScanContext = {
      repoDir: input.repoDir,
      homeDir,
      rulesDir: input.rulesDir,
      trivyCacheDir: input.trivyCacheDir,
      signal: input.signal,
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
    if (input.signal?.aborted) {
      throw new ByokRunCanceled();
    }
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
    const byok = input.byok !== undefined;
    const apiKey = input.byok?.read();
    let explanations: Map<string, { source: "grok" | "fallback"; impact: string; fix: string }>;
    if (input.explain) {
      explanations = await input.explain(explainInputs);
      input.onGrok?.({ mode: "fallback" });
    } else {
      const explained = await explainFindings(explainInputs, process.env, input.fetchImpl ?? fetch, {
        byok,
        apiKey,
        maxFindings: byok ? BYOK_CAPS.maxFindings : undefined,
        timeoutMs: byok ? BYOK_CAPS.llmTimeoutMs : undefined,
        maxCalls: byok ? BYOK_CAPS.maxLlmCalls : undefined,
        signal: input.signal,
        model: input.grokModel,
      });
      explanations = explained.byId;
      input.onGrok?.(explained.use);
    }
    if (input.signal?.aborted) {
      throw new ByokRunCanceled();
    }
    let findings: Finding[] = normalized.findings.map((finding) => {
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
        signal: finding.signal,
        ...(finding.dependencyRefs === undefined ? {} : { dependencyRefs: finding.dependencyRefs }),
        ...(finding.groupedCves === undefined ? {} : { groupedCves: finding.groupedCves, cveCount: finding.cveCount, uniqueCveCount: finding.uniqueCveCount }),
      };
    });
    const challengeSecret = input.challengeKey?.read();
    const challenged = await challengeFindings(findings, input.fetchImpl ?? fetch, {
      apiKey: challengeSecret,
      provider: input.challengeProvider === undefined && challengeSecret === undefined
        ? undefined
        : challengeProviderFrom(input.challengeProvider),
      model: input.challengeModel,
      timeoutMs: CHALLENGE_CAPS.timeoutMs,
      maxFindings: CHALLENGE_CAPS.maxFindings,
      maxCalls: CHALLENGE_CAPS.maxCalls,
      signal: input.signal,
      repoDir: input.repoDir,
    });
    findings = challenged.findings;
    input.onChallenge?.(challenged.use);
    const remediationTarget = remediationTargetFrom(input.remediationTarget);
    const patched = await generateCandidatePatches(findings, input.fetchImpl ?? fetch, {
      apiKey: input.fixKey?.read(),
      target: remediationTarget,
      timeoutMs: CHALLENGE_CAPS.timeoutMs,
      maxFindings: CHALLENGE_CAPS.maxFindings,
      signal: input.signal,
      repoDir: input.repoDir,
      model: input.fixModel,
    });
    findings = patched.findings;
    input.onFix?.(patched.use);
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
    const challengeProvider = input.challengeProvider ?? "xai";
    report.challenge = challengePassFrom(
      challenged.use,
      input.challengeModel ?? (challengeProvider === "xai" ? DEFAULT_GROK_MODEL : CHALLENGE_MODELS[challengeProvider]),
      challengeProvider,
    );
    report.aiConfig = detectAiConfig(input.repoDir);
    if (remediationTarget) {
      report.remediationTarget = remediationTarget;
    }
    return report;
  } finally {
    await fs.rm(homeDir, { recursive: true, force: true });
  }
}

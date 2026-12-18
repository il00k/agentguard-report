import type { EngineId, EngineStatus, RawFinding } from "../domain/model.ts";

export type ScanContext = {
  repoDir: string;
  homeDir: string;
  rulesDir: string;
  trivyCacheDir: string;
  signal?: AbortSignal;
};

export type EngineRun = {
  status: EngineStatus;
  findings: RawFinding[];
};

export type ScannerPlugin = {
  id: EngineId;
  scan: (context: ScanContext) => Promise<EngineRun>;
};

export function skipped(detail: string): EngineRun {
  return { status: { state: "skipped", detail, durationMs: 0, findingCount: 0 }, findings: [] };
}

export function failed(detail: string, durationMs: number): EngineRun {
  return {
    status: { state: "failed", detail: detail.slice(0, 400), durationMs, findingCount: 0 },
    findings: [],
  };
}

export function timedOut(durationMs: number): EngineRun {
  return { status: { state: "timeout", detail: "engine exceeded its time limit", durationMs, findingCount: 0 }, findings: [] };
}

export function succeeded(detail: string, durationMs: number, findings: RawFinding[]): EngineRun {
  return {
    status: { state: "ok", detail, durationMs, findingCount: findings.length },
    findings,
  };
}

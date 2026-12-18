import os from "node:os";
import { runIsolated } from "../process/run-isolated.ts";
import { resolveBinary } from "../process/which.ts";
import type { RawFinding } from "../domain/model.ts";
import { failed, skipped, succeeded, timedOut, type EngineRun, type ScanContext } from "./plugin.ts";

const versions = new Map<string, Promise<string>>();

async function toolVersion(binary: string, args: string[]): Promise<string> {
  const cached = versions.get(binary);
  if (cached) {
    return cached;
  }
  const homeDir = os.tmpdir();
  const pending = runIsolated({
    command: binary,
    args,
    cwd: homeDir,
    homeDir,
    timeoutMs: 8_000,
    maxOutputBytes: 20_000,
  }).then((result) => {
    const forget = () => {
      versions.delete(binary);
      return "unknown";
    };
    if (!result.ok || result.exitCode !== 0) {
      return forget();
    }
    const line = `${result.stdout}\n${result.stderr}`
      .split("\n")
      .map((part) => part.trim())
      .find((part) => part.length > 0);
    if (line === undefined || line.length >= 120) {
      return forget();
    }
    return line;
  });
  versions.set(binary, pending);
  return pending;
}

function waitOrAbort<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T | undefined> {
  if (signal === undefined) {
    return work;
  }
  if (signal.aborted) {
    return Promise.resolve(undefined);
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      signal.removeEventListener("abort", onAbort);
      resolve(undefined);
    };
    signal.addEventListener("abort", onAbort);
    work.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

export async function runEngine(options: {
  binaryName: string;
  versionArgs: string[];
  scanArgs: string[];
  context: ScanContext;
  cwd?: string;
  timeoutMs: number;
  extraEnv?: Record<string, string>;
  acceptExit: (code: number) => boolean;
  parse: (stdout: string) => RawFinding[] | undefined;
}): Promise<EngineRun> {
  const binary = resolveBinary(options.binaryName);
  if (binary === undefined) {
    return skipped(`${options.binaryName} is not installed`);
  }
  const started = Date.now();
  const version = await waitOrAbort(
    toolVersion(binary, options.versionArgs),
    options.context.signal,
  );
  if (version === undefined || options.context.signal?.aborted) {
    return timedOut(Date.now() - started);
  }
  const result = await runIsolated(
    {
      command: binary,
      args: options.scanArgs,
      cwd: options.cwd ?? options.context.repoDir,
      homeDir: options.context.homeDir,
      timeoutMs: options.timeoutMs,
      maxOutputBytes: 8_000_000,
      extraEnv: options.extraEnv,
      signal: options.context.signal,
    },
    options.context.repoDir,
  );
  const durationMs = Date.now() - started;
  if (!result.ok) {
    return result.reason === "timeout" || result.reason === "aborted" ? timedOut(durationMs) : failed(result.detail, durationMs);
  }
  if (!options.acceptExit(result.exitCode)) {
    const lines = result.stderr
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("goroutine") && !line.includes("fp=0x"));
    const detail = lines.find((line) => /error|fatal|no inputs|failed/i.test(line)) ?? lines[0];
    return failed(detail ?? `${options.binaryName} exited ${String(result.exitCode)}`, durationMs);
  }
  let findings: RawFinding[] | undefined;
  try {
    findings = options.parse(result.stdout);
  } catch {
    findings = undefined;
  }
  if (findings === undefined) {
    return failed(`${options.binaryName} output was not readable`, durationMs);
  }
  return succeeded(version, durationMs, findings);
}

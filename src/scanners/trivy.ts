import { parseTrivy } from "./parsers.ts";
import { failed, skipped, succeeded, timedOut, type EngineRun, type ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";
import { runIsolated } from "../process/run-isolated.ts";
import { resolveBinary } from "../process/which.ts";

export function trivyFailureNeedsDbRetry(detail: string): boolean {
  return /database|vuln db|vulnerability db/i.test(detail);
}

function trivyArgs(context: { repoDir: string; trivyCacheDir: string }, scanners: string): string[] {
  return [
    "fs",
    "--quiet",
    "--format",
    "json",
    "--scanners",
    scanners,
    "--skip-db-update",
    "--skip-java-db-update",
    "--offline-scan",
    "--skip-version-check",
    "--skip-dirs",
    ".git",
    "--ignorefile=",
    "--secret-config=",
    "--cache-dir",
    context.trivyCacheDir,
    context.repoDir,
  ];
}

export const trivyPlugin: ScannerPlugin = {
  id: "trivy",
  async scan(context) {
    const binary = resolveBinary("trivy");
    if (binary === undefined) {
      return skipped("trivy is not installed");
    }
    const full = await runEngine({
      binaryName: "trivy",
      versionArgs: ["--version"],
      scanArgs: trivyArgs(context, "vuln,misconfig,secret"),
      context,
      timeoutMs: 90_000,
      extraEnv: { TRIVY_CACHE_DIR: context.trivyCacheDir },
      acceptExit: (code) => code === 0,
      parse: (stdout) => parseTrivy(stdout, context.repoDir),
    });
    if (full.status.state === "ok" || full.status.state === "timeout" || !trivyFailureNeedsDbRetry(full.status.detail)) {
      return full;
    }
    const retry = await runIsolated(
      {
        command: binary,
        args: trivyArgs(context, "misconfig,secret"),
        cwd: context.repoDir,
        homeDir: context.homeDir,
        timeoutMs: 60_000,
        maxOutputBytes: 8_000_000,
        extraEnv: { TRIVY_CACHE_DIR: context.trivyCacheDir },
        signal: context.signal,
      },
      context.repoDir,
    );
    if (!retry.ok) {
      return retry.reason === "timeout" || retry.reason === "aborted" ? timedOut(retry.durationMs) : failed(retry.detail, retry.durationMs);
    }
    if (retry.exitCode !== 0) {
      return failed("trivy could not scan this repository", retry.durationMs);
    }
    const findings = parseTrivy(retry.stdout, context.repoDir);
    if (findings === undefined) {
      return failed("trivy output was not readable", retry.durationMs);
    }
    const run: EngineRun = succeeded(
      `${full.status.detail}; vulnerability database unavailable, CVE checks skipped`,
      full.status.durationMs + retry.durationMs,
      findings,
    );
    return run;
  },
};

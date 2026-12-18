import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { runIsolated } from "../process/run-isolated.ts";
import { resolveBinary } from "../process/which.ts";
import { log } from "../log.ts";

const DAY_MS = 24 * 60 * 60 * 1000;

export async function refreshTrivyDb(cacheDir: string): Promise<void> {
  const binary = resolveBinary("trivy");
  if (binary === undefined) {
    log("trivy-db", { state: "skipped", detail: "trivy is not installed" });
    return;
  }
  await fs.mkdir(cacheDir, { recursive: true });
  const metadata = path.join(cacheDir, "db", "metadata.json");
  try {
    const stat = await fs.stat(metadata);
    if (Date.now() - stat.mtimeMs < DAY_MS) {
      log("trivy-db", { state: "fresh" });
      return;
    }
  } catch {
    // A missing database is the stale case.
  }
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-trivy-"));
  try {
    const result = await runIsolated({
      command: binary,
      args: ["fs", "--download-db-only", "--cache-dir", cacheDir],
      cwd: homeDir,
      homeDir,
      timeoutMs: 180_000,
      maxOutputBytes: 2_000_000,
      extraEnv: { TRIVY_CACHE_DIR: cacheDir },
    });
    log("trivy-db", {
      state: result.ok && result.exitCode === 0 ? "refreshed" : "failed",
      durationMs: result.durationMs,
    });
  } finally {
    await fs.rm(homeDir, { recursive: true, force: true });
  }
}

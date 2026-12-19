import fs from "node:fs/promises";
import path from "node:path";
import { grokCliBlockedWarning } from "./domain/deployment.ts";
import { log } from "./log.ts";
import { trustsRailwayProxy } from "./http/client-ip.ts";
import { createApp } from "./http/server.ts";
import { initSentry } from "./observability/sentry.ts";
import { packageRoot } from "./paths.ts";
import { syntheticSampleReport } from "./scan/synthetic-sample.ts";
import { refreshTrivyDb } from "./scan/trivy-db.ts";
import { stopTrackedChildren } from "./process/run-isolated.ts";
import { openStore, type ReportStore } from "./store/reports.ts";

const root = packageRoot();
const dataDir = process.env.AGENTGUARD_DATA ?? path.join(root, "data");
const trivyCacheDir = process.env.TRIVY_CACHE_DIR ?? path.join(dataDir, "trivy-cache");
const port = Number(process.env.PORT ?? "8080");
const host = process.env.HOST ?? "0.0.0.0";
const demoEnabled = true;

let store: ReportStore | undefined;

async function unlinkLegacyReports(dir: string): Promise<void> {
  for (const name of ["reports.db", "reports.db-wal", "reports.db-shm", "reports.db-journal"]) {
    try {
      await fs.unlink(path.join(dir, name));
    } catch (error) {
      const code = error && typeof error === "object" && "code" in error ? error.code : undefined;
      if (code !== "ENOENT") {
        log("legacy-db-unlink", { name, state: "failed" });
      }
    }
  }
}

function seedSample(target: ReportStore): void {
  const report = syntheticSampleReport();
  target.saveSample(report);
  log("sample", { id: report.id, findings: report.findings.length });
}

async function main(): Promise<void> {
  await fs.mkdir(dataDir, { recursive: true });
  await unlinkLegacyReports(dataDir);
  const grokCliWarning = grokCliBlockedWarning();
  if (grokCliWarning) {
    log("grok-cli-disabled", { reason: grokCliWarning });
  }
  await initSentry();
  await refreshTrivyDb(trivyCacheDir);
  store = openStore();
  seedSample(store);
  const server = createApp({
    store,
    rulesDir: path.join(root, "rules"),
    trivyCacheDir,
    webDir: path.join(root, "web"),
    trustRailwayProxy: trustsRailwayProxy(),
    demoEnabled,
  });
  server.listen(port, host, () => {
    log("listen", { host, port });
  });
}

function shutdown(code: number): void {
  store?.close();
  stopTrackedChildren();
  process.exit(code);
}

process.once("SIGINT", () => shutdown(130));
process.once("SIGTERM", () => shutdown(143));

main().catch((error: unknown) => {
  log("startup-failed", { name: error instanceof Error ? error.name : "error" });
  process.exitCode = 1;
});

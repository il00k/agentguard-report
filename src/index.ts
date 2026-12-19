import fs from "node:fs/promises";
import path from "node:path";
import { log } from "./log.ts";
import { trustsRailwayProxy } from "./http/client-ip.ts";
import { createApp } from "./http/server.ts";
import { initSentry } from "./observability/sentry.ts";
import { packageRoot } from "./paths.ts";
import { materializePlantedFixture } from "./scan/fixture.ts";
import { scanDirectory } from "./scan/pipeline.ts";
import { refreshTrivyDb } from "./scan/trivy-db.ts";
import { stopTrackedChildren } from "./process/run-isolated.ts";
import { openStore, type ReportStore } from "./store/reports.ts";

const root = packageRoot();
const dataDir = process.env.AGENTGUARD_DATA ?? path.join(root, "data");
const trivyCacheDir = process.env.TRIVY_CACHE_DIR ?? path.join(dataDir, "trivy-cache");
const port = Number(process.env.PORT ?? "8080");
const host = process.env.HOST ?? "0.0.0.0";
const demoEnabled = process.env.AGENTGUARD_ENABLE_DEMO === "1";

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

async function seedSample(target: ReportStore): Promise<void> {
  const planted = await materializePlantedFixture();
  try {
    const report = await scanDirectory({
      repoDir: planted.dir,
      source: { kind: "fixture", name: "planted-agent" },
      commitSha: null,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir,
    });
    target.saveSample(report);
    log("sample", { id: report.id, findings: report.findings.length });
  } finally {
    await planted.cleanup();
  }
}

async function main(): Promise<void> {
  await fs.mkdir(dataDir, { recursive: true });
  await unlinkLegacyReports(dataDir);
  await initSentry();
  await refreshTrivyDb(trivyCacheDir);
  store = openStore();
  if (demoEnabled) {
    await seedSample(store);
  }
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

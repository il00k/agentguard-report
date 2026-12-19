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
import { isReportId } from "./domain/model.ts";
import { stopTrackedChildren } from "./process/run-isolated.ts";
import { sampleNeedsRescan } from "./scan/sample.ts";
import { openStore } from "./store/reports.ts";

const root = packageRoot();
const dataDir = process.env.AGENTGUARD_DATA ?? path.join(root, "data");
const trivyCacheDir = process.env.TRIVY_CACHE_DIR ?? path.join(dataDir, "trivy-cache");
const port = Number(process.env.PORT ?? "8080");
const host = process.env.HOST ?? "0.0.0.0";

async function seedSample(store: ReturnType<typeof openStore>): Promise<void> {
  const id = ".sample--planted-agent";
  if (!isReportId(id)) {
    return;
  }
  const existing = store.get(id);
  const forced = process.env.AGENTGUARD_RESCAN_SAMPLES === "1";
  if (existing && !forced && !sampleNeedsRescan(existing)) {
    return;
  }
  const planted = await materializePlantedFixture(root);
  try {
    const report = await scanDirectory({
      repoDir: planted.dir,
      source: { kind: "fixture", name: "planted-agent" },
      commitSha: null,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir,
    });
    store.save(report);
    log("sample", { id: report.id, findings: report.findings.length });
  } finally {
    await planted.cleanup();
  }
}

async function main(): Promise<void> {
  await fs.mkdir(dataDir, { recursive: true });
  await initSentry();
  await refreshTrivyDb(trivyCacheDir);
  const store = openStore(path.join(dataDir, "reports.db"));
  await seedSample(store);
  const server = createApp({
    store,
    rulesDir: path.join(root, "rules"),
    trivyCacheDir,
    webDir: path.join(root, "web"),
    trustRailwayProxy: trustsRailwayProxy(),
  });
  server.listen(port, host, () => {
    log("listen", { host, port });
  });
}

function shutdown(code: number): void {
  stopTrackedChildren();
  process.exit(code);
}

process.once("SIGINT", () => shutdown(130));
process.once("SIGTERM", () => shutdown(143));

main().catch((error: unknown) => {
  log("startup-failed", { name: error instanceof Error ? error.name : "error" });
  process.exitCode = 1;
});

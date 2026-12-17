import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { parsePublicGitHubRepo } from "../boundary/github-url.ts";
import { isRecord } from "../boundary/json.ts";
import { reportToSarif } from "../domain/sarif-export.ts";
import { ENGINE_IDS, isReportId, reportIdFor, type Report, type ReportId } from "../domain/model.ts";
import { resolveBinary } from "../process/which.ts";
import { log } from "../log.ts";
import { captureServerError } from "../observability/sentry.ts";
import { FetchError, fetchPublicRepo } from "../scan/fetch-repo.ts";

export class ScanBusy extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanBusy";
  }
}

export const DEFAULT_SCAN_LIMIT = 2;
import { scanDirectory } from "../scan/pipeline.ts";
import type { ReportStore } from "../store/reports.ts";

export type AppDeps = {
  store: ReportStore;
  rulesDir: string;
  trivyCacheDir: string;
  webDir: string;
  maxConcurrentScans?: number;
};

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
};

const inflight = new Map<string, Promise<Report>>();

function send(res: http.ServerResponse, status: number, body: string, type: string): void {
  res.writeHead(status, { "content-type": type, ...SECURITY_HEADERS });
  res.end(body);
}

function sendJson(res: http.ServerResponse, status: number, value: unknown): void {
  send(res, status, JSON.stringify(value), "application/json; charset=utf-8");
}

function sendFile(res: http.ServerResponse, filePath: string, type: string): void {
  fs.readFile(filePath, (error, data) => {
    if (error) {
      send(res, 404, "Not found", "text/plain; charset=utf-8");
      return;
    }
    res.writeHead(200, { "content-type": type, ...SECURITY_HEADERS });
    res.end(data);
  });
}

async function readBody(req: http.IncomingMessage, limit: number): Promise<string | undefined> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > limit) {
      return undefined;
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function scanUrl(url: string, deps: AppDeps): Promise<Report> {
  const parsed = parsePublicGitHubRepo(url);
  if (!parsed.ok) {
    throw new FetchError(parsed.error);
  }
  const id = reportIdFor(parsed.repo.owner, parsed.repo.repo);
  if (id === undefined) {
    throw new FetchError("That repository name is not accepted.");
  }
  const existing = inflight.get(id);
  if (existing) {
    return existing;
  }
  const limit = deps.maxConcurrentScans ?? DEFAULT_SCAN_LIMIT;
  if (inflight.size >= limit) {
    throw new ScanBusy("Too many scans are already running. Try this repository again in a moment.");
  }
  const pending = scanOne(parsed.repo, id, deps).finally(() => {
    inflight.delete(id);
  });
  inflight.set(id, pending);
  return pending;
}

async function scanOne(
  repo: { owner: string; repo: string; htmlUrl: string; cloneUrl: string },
  id: ReportId,
  deps: AppDeps,
): Promise<Report> {
  const fetched = await fetchPublicRepo(repo);
  try {
    const report = await scanDirectory({
      repoDir: fetched.repoDir,
      source: { kind: "github", url: repo.htmlUrl, owner: repo.owner, repo: repo.repo },
      commitSha: fetched.commitSha,
      rulesDir: deps.rulesDir,
      trivyCacheDir: deps.trivyCacheDir,
    });
    if (report.id !== id) {
      throw new Error("report id did not match the repository");
    }
    deps.store.save(report);
    log("scan", { id, findings: report.findings.length, risk: report.risk.label });
    return report;
  } finally {
    await fetched.cleanup();
  }
}

function assetPath(deps: AppDeps, name: string): { file: string; type: string } | undefined {
  if (name === "client.js") {
    return { file: path.join(deps.webDir, "dist", "client.js"), type: "text/javascript; charset=utf-8" };
  }
  if (name === "styles.css") {
    return { file: path.join(deps.webDir, "styles.css"), type: "text/css; charset=utf-8" };
  }
  if (name === "favicon.svg") {
    return { file: path.join(deps.webDir, "favicon.svg"), type: "image/svg+xml" };
  }
  if (name.startsWith("fonts/") && /^fonts\/[a-z0-9.-]+$/i.test(name)) {
    const file = path.resolve(deps.webDir, name);
    const root = path.resolve(deps.webDir, "fonts");
    if (!file.startsWith(`${root}${path.sep}`)) {
      return undefined;
    }
    const type = name.endsWith(".woff2") ? "font/woff2" : "text/plain; charset=utf-8";
    return { file, type };
  }
  return undefined;
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse, deps: AppDeps): Promise<void> {
  const method = req.method ?? "GET";
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  if (method === "GET" && url.pathname === "/api/health") {
    const engines: Record<string, boolean> = {};
    for (const id of ENGINE_IDS) {
      engines[id] = resolveBinary(id) !== undefined;
    }
    sendJson(res, 200, { ok: true, engines });
    return;
  }
  if (method === "GET" && url.pathname === "/api/reports") {
    sendJson(res, 200, deps.store.list());
    return;
  }
  const exportMatch = /^\/api\/reports\/([^/]+)\/export\.(json|sarif)$/.exec(url.pathname);
  if (method === "GET" && exportMatch) {
    const id = decodeURIComponent(exportMatch[1] ?? "");
    const kind = exportMatch[2];
    if (!isReportId(id)) {
      sendJson(res, 404, { error: "Report not found." });
      return;
    }
    const report = deps.store.get(id);
    if (!report) {
      sendJson(res, 404, { error: "Report not found." });
      return;
    }
    if (kind === "sarif") {
      sendJson(res, 200, reportToSarif(report));
      return;
    }
    sendJson(res, 200, report);
    return;
  }
  const reportMatch = /^\/api\/reports\/([^/]+)$/.exec(url.pathname);
  if (method === "GET" && reportMatch) {
    const id = decodeURIComponent(reportMatch[1] ?? "");
    if (!isReportId(id)) {
      sendJson(res, 404, { error: "Report not found." });
      return;
    }
    const report = deps.store.get(id);
    if (!report) {
      sendJson(res, 404, { error: "Report not found." });
      return;
    }
    sendJson(res, 200, report);
    return;
  }
  if (method === "POST" && url.pathname === "/api/scans") {
    const body = await readBody(req, 4_096);
    if (body === undefined) {
      sendJson(res, 413, { error: "Request body is too large." });
      return;
    }
    let payload: unknown;
    try {
      payload = JSON.parse(body);
    } catch {
      sendJson(res, 400, { error: "Send JSON with a url field." });
      return;
    }
    if (!isRecord(payload) || typeof payload.url !== "string") {
      sendJson(res, 400, { error: "Send JSON with a url field." });
      return;
    }
    try {
      const report = await scanUrl(payload.url, deps);
      sendJson(res, 200, report);
    } catch (error) {
      if (error instanceof ScanBusy) {
        sendJson(res, 429, { error: error.message });
        return;
      }
      if (error instanceof FetchError) {
        sendJson(res, 422, { error: error.message });
        return;
      }
      log("scan-error", { name: error instanceof Error ? error.name : "error" });
      await captureServerError(error);
      sendJson(res, 500, { error: "The scan failed before a report could be saved." });
    }
    return;
  }
  if (method === "GET" && url.pathname === "/") {
    sendFile(res, path.join(deps.webDir, "index.html"), "text/html; charset=utf-8");
    return;
  }
  const pageMatch = /^\/report\/([^/]+)$/.exec(url.pathname);
  if (method === "GET" && pageMatch) {
    sendFile(res, path.join(deps.webDir, "report.html"), "text/html; charset=utf-8");
    return;
  }
  if (method === "GET" && url.pathname.startsWith("/assets/")) {
    const asset = assetPath(deps, decodeURIComponent(url.pathname.slice("/assets/".length)));
    if (!asset || !fs.existsSync(asset.file)) {
      send(res, 404, "Not found", "text/plain; charset=utf-8");
      return;
    }
    sendFile(res, asset.file, asset.type);
    return;
  }
  send(res, 404, "Not found", "text/plain; charset=utf-8");
}

export function createApp(deps: AppDeps): http.Server {
  return http.createServer((req, res) => {
    handle(req, res, deps).catch((error: unknown) => {
      log("http-error", { name: error instanceof Error ? error.name : "error" });
      void captureServerError(error);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "The server hit an unexpected error." });
      } else {
        res.end();
      }
    });
  });
}

export function resetInflight(): void {
  inflight.clear();
}

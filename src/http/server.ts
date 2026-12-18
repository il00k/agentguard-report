import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { parsePublicGitHubRepo, type PublicRepo } from "../boundary/github-url.ts";
import { isRecord } from "../boundary/json.ts";
import {
  BYOK_CAPS,
  BYOK_HEADER,
  ByokLimited,
  ByokRunCanceled,
  ByokTableFull,
  byokHeaderOnlyMessage,
  byokShapeMessage,
  byokTimeoutMessage,
  clientAddress,
  createByokRateGate,
  noteForByokUse,
  queryCarriesSecret,
  readByokHeader,
  recordCarriesSecret,
  scrubError,
  scrubText,
  type ByokRateGate,
  type GrokUse,
  type KeyLease,
} from "../domain/byok.ts";
import { reportToSarif } from "../domain/sarif-export.ts";
import { ENGINE_IDS, isReportId, reportIdFor, type Report, type ReportId } from "../domain/model.ts";
import { resolveBinary } from "../process/which.ts";
import { log } from "../log.ts";
import { captureServerError } from "../observability/sentry.ts";
import { FetchError, fetchPublicRepo } from "../scan/fetch-repo.ts";
import { scanDirectory } from "../scan/pipeline.ts";
import { parseReport, type ReportStore } from "../store/reports.ts";

export class ScanBusy extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanBusy";
  }
}

export const DEFAULT_SCAN_LIMIT = 2;

export type ScanExecution = {
  repo: PublicRepo;
  id: ReportId;
  deps: AppDeps;
  byok?: KeyLease;
  signal?: AbortSignal;
  onGrok?: (use: GrokUse) => void;
};

export type AppDeps = {
  store: ReportStore;
  rulesDir: string;
  trivyCacheDir: string;
  webDir: string;
  maxConcurrentScans?: number;
  byokRunTimeoutMs?: number;
  byokRateGate?: ByokRateGate;
  now?: () => number;
  executeScan?: (input: ScanExecution) => Promise<Report>;
  onServerError?: (error: unknown) => void;
};

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
};

const inflight = new Map<string, Promise<Report>>();
let activeScans = 0;
let rateGate = createByokRateGate();

function currentGate(deps: AppDeps): ByokRateGate {
  return deps.byokRateGate ?? rateGate;
}

function dropHeader(req: http.IncomingMessage, name: string): string | string[] | undefined {
  const value = req.headers[name];
  delete req.headers[name];
  const raw = req.rawHeaders;
  for (let index = raw.length - 2; index >= 0; index -= 2) {
    if (raw[index]?.toLowerCase() === name) {
      raw.splice(index, 2);
    }
  }
  return value;
}

function scrubReport(report: Report, secret: string | undefined): Report | undefined {
  if (secret === undefined) {
    return report;
  }
  const json = JSON.stringify(report);
  if (!json.includes(secret)) {
    return report;
  }
  try {
    return parseReport(JSON.parse(scrubText(json, secret)) as unknown);
  } catch {
    return undefined;
  }
}

function withRunCap(work: Promise<Report>, ms: number, abort: () => void): Promise<Report> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      abort();
      reject(new ByokRunCanceled());
    }, ms);
  });
  return Promise.race([work, timeout]).finally(() => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    void work.catch(() => undefined);
  });
}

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

async function scanUrl(
  url: string,
  deps: AppDeps,
  args: { byok?: KeyLease; signal?: AbortSignal; onGrok?: (use: GrokUse) => void; clientIp: string },
): Promise<Report> {
  const parsed = parsePublicGitHubRepo(url);
  if (!parsed.ok) {
    throw new FetchError(parsed.error);
  }
  const id = reportIdFor(parsed.repo.owner, parsed.repo.repo);
  if (id === undefined) {
    throw new FetchError("That repository name is not accepted.");
  }
  if (args.byok === undefined) {
    const existing = inflight.get(id);
    if (existing) {
      return existing;
    }
  }
  const limit = deps.maxConcurrentScans ?? DEFAULT_SCAN_LIMIT;
  if (activeScans >= limit) {
    throw new ScanBusy("Too many scans are already running. Try this repository again in a moment.");
  }
  if (args.byok !== undefined) {
    const admission = currentGate(deps).allow(args.clientIp, (deps.now ?? Date.now)());
    if (admission === "address") {
      throw new ByokLimited();
    }
    if (admission === "table") {
      throw new ByokTableFull();
    }
  }
  activeScans += 1;
  const run = deps.executeScan ?? scanOne;
  const pending = run({
    repo: parsed.repo,
    id,
    deps,
    byok: args.byok,
    signal: args.signal,
    onGrok: args.onGrok,
  }).finally(() => {
    activeScans -= 1;
    if (args.byok === undefined) {
      inflight.delete(id);
    }
  });
  if (args.byok === undefined) {
    inflight.set(id, pending);
  }
  return pending;
}

async function scanOne(input: ScanExecution): Promise<Report> {
  let fetched: Awaited<ReturnType<typeof fetchPublicRepo>>;
  try {
    fetched = await fetchPublicRepo(input.repo, input.signal);
  } catch (error) {
    if (input.signal?.aborted) {
      throw new ByokRunCanceled();
    }
    throw error;
  }
  try {
    if (input.signal?.aborted) {
      throw new ByokRunCanceled();
    }
    const report = await scanDirectory({
      repoDir: fetched.repoDir,
      source: { kind: "github", url: input.repo.htmlUrl, owner: input.repo.owner, repo: input.repo.repo },
      commitSha: fetched.commitSha,
      rulesDir: input.deps.rulesDir,
      trivyCacheDir: input.deps.trivyCacheDir,
      byok: input.byok,
      signal: input.signal,
      onGrok: input.onGrok,
    });
    if (report.id !== input.id) {
      throw new Error("report id did not match the repository");
    }
    if (input.signal?.aborted) {
      throw new ByokRunCanceled();
    }
    log("scan", {
      id: input.id,
      findings: report.findings.length,
      risk: report.risk.label,
      byok: input.byok !== undefined,
    });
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
    if (queryCarriesSecret(url)) {
      dropHeader(req, BYOK_HEADER);
      sendJson(res, 400, { error: byokHeaderOnlyMessage() });
      return;
    }
    const header = readByokHeader(dropHeader(req, BYOK_HEADER));
    if (header.state === "invalid") {
      sendJson(res, 400, { error: byokShapeMessage() });
      return;
    }
    const lease = header.state === "present" ? header.lease : undefined;
    const controller = new AbortController();
    const onClose = () => {
      if (!res.writableFinished) {
        controller.abort();
        lease?.release();
      }
    };
    if (lease) {
      res.on("close", onClose);
      if (res.closed) {
        onClose();
      }
    }
    try {
      let body = await readBody(req, 4_096);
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
      if (isRecord(payload) && recordCarriesSecret(payload)) {
        body = "";
        sendJson(res, 400, { error: byokHeaderOnlyMessage() });
        return;
      }
      if (!isRecord(payload) || typeof payload.url !== "string") {
        sendJson(res, 400, { error: "Send JSON with a url field." });
        return;
      }
      if (lease && (controller.signal.aborted || res.closed)) {
        onClose();
        if (!res.headersSent) {
          sendJson(res, 408, { error: byokTimeoutMessage() });
        }
        return;
      }
      let use: GrokUse | undefined;
      const scan = scanUrl(payload.url, deps, {
        byok: lease,
        signal: lease ? controller.signal : undefined,
        onGrok: (next) => {
          use = next;
        },
        clientIp: clientAddress(req.socket.remoteAddress),
      });
      const report = lease
        ? await withRunCap(scan, deps.byokRunTimeoutMs ?? BYOK_CAPS.runTimeoutMs, () => controller.abort())
        : await scan;
      if (controller.signal.aborted) {
        throw new ByokRunCanceled();
      }
      const secret = lease?.read();
      const clean = scrubReport(report, secret);
      const note = noteForByokUse(use);
      const responseBody = clean && note ? { ...clean, grokNote: note } : clean;
      const encoded = responseBody ? JSON.stringify(responseBody) : "";
      if (!clean || !responseBody || (secret !== undefined && (JSON.stringify(clean).includes(secret) || encoded.includes(secret)))) {
        sendJson(res, 500, { error: "The scan failed before a report could be saved." });
        return;
      }
      deps.store.save(clean);
      send(res, 200, encoded, "application/json; charset=utf-8");
    } catch (error) {
      const cleaned = scrubError(error, lease?.read());
      if (cleaned instanceof ByokRunCanceled) {
        sendJson(res, 408, { error: cleaned.message });
        return;
      }
      if (cleaned instanceof ByokLimited || cleaned instanceof ByokTableFull) {
        sendJson(res, 429, { error: cleaned.message });
        return;
      }
      if (cleaned instanceof ScanBusy) {
        sendJson(res, 429, { error: cleaned.message });
        return;
      }
      if (cleaned instanceof FetchError) {
        sendJson(res, 422, { error: cleaned.message });
        return;
      }
      log("scan-error", { name: cleaned instanceof Error ? cleaned.name : "error" });
      const reportError = deps.onServerError ?? captureServerError;
      await reportError(cleaned);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "The scan failed before a report could be saved." });
      }
    } finally {
      if (lease) {
        res.off("close", onClose);
      }
      lease?.release();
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
  activeScans = 0;
  rateGate = createByokRateGate();
}

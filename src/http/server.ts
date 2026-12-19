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
  byokConfirmMessage,
  byokHeaderOnlyMessage,
  byokRiskAccepted,
  byokShapeMessage,
  byokTimeoutMessage,
  createByokRateGate,
  noteForByokUse,
  queryCarriesSecret,
  leaseKey,
  readByokHeader,
  recordCarriesSecret,
  scrubError,
  scrubText,
  type ByokRateGate,
  type GrokUse,
  type KeyLease,
} from "../domain/byok.ts";
import { clientIpFromRequest, trustsRailwayProxy } from "./client-ip.ts";
import { pdfDownloadFilename, reportToPdf } from "../domain/pdf-export.ts";
import { reportToSarif } from "../domain/sarif-export.ts";
import {
  CHALLENGE_HEADER,
  FIX_HEADER,
  challengeNote,
  CHALLENGE_CAPS,
  challengeProviderFrom,
  challengeProviderIssue,
  readVisitorHeader,
  remediationTargetFrom,
  type ChallengeProvider,
  type ChallengeUse,
  type RemediationTarget,
} from "../domain/challenge.ts";
import { ENGINE_IDS, isReportId, reportIdFor, type Report, type ReportId } from "../domain/model.ts";
import { resolveBinary } from "../process/which.ts";
import { log } from "../log.ts";
import { captureServerError } from "../observability/sentry.ts";
import { FetchError, fetchPublicRepo } from "../scan/fetch-repo.ts";
import { scanDirectory } from "../scan/pipeline.ts";
import { parseReport, type ReportStore } from "../store/reports.ts";
import { deploymentModels, modelOverride, selfHosted, type DeploymentModels } from "../domain/deployment.ts";
import { grokCliHealth, type GrokCliClient } from "../domain/grok-cli.ts";
import { challengeModelFor } from "../domain/challenge.ts";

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
  fetchImpl?: typeof fetch;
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
  fetchImpl?: typeof fetch;
  trustRailwayProxy?: boolean;
  demoEnabled?: boolean;
  selfHosted?: boolean;
  models?: DeploymentModels;
  grokCli?: GrokCliClient;
};

export const SESSION_COOKIE = "agentguard_session";
export const SAMPLE_REPORT_ID = ".sample--planted-agent";

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};

function headersFor(pathname: string, extra: Record<string, string> = {}): Record<string, string> {
  const headers = { ...SECURITY_HEADERS, ...extra };
  if (pathname === "/api" || pathname.startsWith("/api/")) {
    headers["cache-control"] = "no-store";
  }
  return headers;
}

function requestPath(req: http.IncomingMessage): string {
  try {
    return new URL(req.url ?? "/", "http://127.0.0.1").pathname;
  } catch {
    return "/";
  }
}

type InflightScan = {
  promise: Promise<Report>;
  waiters: number;
  controller: AbortController;
};

const inflight = new Map<string, InflightScan>();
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

function scrubReport(report: Report, secrets: readonly string[]): Report | undefined {
  let json = JSON.stringify(report);
  for (const secret of secrets) {
    if (secret.length > 0 && json.includes(secret)) {
      json = scrubText(json, secret);
    }
  }
  if (json === JSON.stringify(report)) {
    return report;
  }
  try {
    return parseReport(JSON.parse(json) as unknown);
  } catch {
    return undefined;
  }
}

function scrubUnknown(error: unknown, secrets: readonly string[]): unknown {
  let next = error;
  for (const secret of secrets) {
    next = scrubError(next, secret);
  }
  return next;
}

function liveSecrets(leases: Array<KeyLease | undefined>): string[] {
  const secrets: string[] = [];
  for (const lease of leases) {
    const value = lease?.read();
    if (value !== undefined && value.length > 0) {
      secrets.push(value);
    }
  }
  return secrets;
}

function releaseLeases(leases: Array<KeyLease | undefined>): void {
  for (const lease of leases) {
    lease?.release();
  }
}

function withRunCap(work: Promise<Report>, ms: number, abort: () => void): Promise<Report> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      abort();
      reject(new ByokRunCanceled(ms));
    }, ms);
  });
  return Promise.race([work, timeout]).finally(() => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    void work.catch(() => undefined);
  });
}

function send(
  res: http.ServerResponse,
  status: number,
  body: string | Buffer,
  type: string,
  pathname: string,
  extra: Record<string, string> = {},
): void {
  res.writeHead(status, { "content-type": type, ...headersFor(pathname), ...extra });
  res.end(body);
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  value: unknown,
  pathname: string,
  extra: Record<string, string> = {},
): void {
  send(res, status, JSON.stringify(value), "application/json; charset=utf-8", pathname, extra);
}

function headerValue(req: http.IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];
  return typeof value === "string" ? value : undefined;
}

function readCookie(req: http.IncomingMessage, name: string): string | undefined {
  const header = headerValue(req, "cookie");
  if (header === undefined) {
    return undefined;
  }
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    if (trimmed.slice(0, eq) === name) {
      return trimmed.slice(eq + 1);
    }
  }
  return undefined;
}

function sessionToken(req: http.IncomingMessage): string | undefined {
  return readCookie(req, SESSION_COOKIE);
}

function cookieSecure(req: http.IncomingMessage, deps: AppDeps): boolean {
  if (deps.trustRailwayProxy ?? trustsRailwayProxy()) {
    return true;
  }
  const forwarded = headerValue(req, "x-forwarded-proto");
  if (forwarded !== undefined && forwarded.split(",")[0]?.trim().toLowerCase() === "https") {
    return true;
  }
  const socket = req.socket as { encrypted?: boolean };
  return socket.encrypted === true;
}

function sessionCookie(tokenHex: string, secure: boolean, clear = false): string {
  const parts = [
    `${SESSION_COOKIE}=${clear ? "" : tokenHex}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
  ];
  if (secure) {
    parts.push("Secure");
  }
  if (clear) {
    parts.push("Max-Age=0");
  }
  return parts.join("; ");
}

function demoEnabled(deps: AppDeps): boolean {
  return deps.demoEnabled ?? (isReportId(SAMPLE_REPORT_ID) && deps.store.readSample(SAMPLE_REPORT_ID) !== undefined);
}

function hostedMode(deps: AppDeps): boolean {
  return !(deps.selfHosted ?? selfHosted());
}

function modelsFor(deps: AppDeps): DeploymentModels {
  return deps.models ?? deploymentModels();
}

function isSampleId(id: string): boolean {
  return id === SAMPLE_REPORT_ID;
}

function reportForRequest(deps: AppDeps, req: http.IncomingMessage, id: ReportId): Report | undefined {
  if (isSampleId(id)) {
    const sample = deps.store.readSample(id);
    if (sample) {
      return sample;
    }
  }
  return deps.store.readSession(sessionToken(req), id);
}

function sendFile(res: http.ServerResponse, filePath: string, type: string, pathname: string): void {
  fs.readFile(filePath, (error, data) => {
    if (error) {
      send(res, 404, "Not found", "text/plain; charset=utf-8", pathname);
      return;
    }
    res.writeHead(200, { "content-type": type, ...headersFor(pathname) });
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
  args: {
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
    clientIp: string;
  },
): Promise<Report> {
  const parsed = parsePublicGitHubRepo(url);
  if (!parsed.ok) {
    throw new FetchError(parsed.error);
  }
  const id = reportIdFor(parsed.repo.owner, parsed.repo.repo);
  if (id === undefined) {
    throw new FetchError("That repository name is not accepted.");
  }
  if (args.signal?.aborted) {
    throw new ByokRunCanceled();
  }
  const keyed = args.byok !== undefined || args.challengeKey !== undefined || args.fixKey !== undefined;
  if (!keyed) {
    const existing = inflight.get(id);
    if (existing && !existing.controller.signal.aborted) {
      existing.waiters += 1;
      let left = false;
      const leave = (): void => {
        if (left) {
          return;
        }
        left = true;
        existing.waiters -= 1;
        if (existing.waiters <= 0) {
          existing.controller.abort();
          if (inflight.get(id) === existing) {
            inflight.delete(id);
          }
        }
      };
      if (args.signal?.aborted) {
        leave();
      } else {
        args.signal?.addEventListener("abort", leave, { once: true });
      }
      try {
        return await existing.promise;
      } finally {
        args.signal?.removeEventListener("abort", leave);
        leave();
      }
    }
  }
  const limit = deps.maxConcurrentScans ?? DEFAULT_SCAN_LIMIT;
  if (activeScans >= limit) {
    throw new ScanBusy("Too many scans are already running. Try this repository again in a moment.");
  }
  if (keyed) {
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
  const shared = keyed ? undefined : new AbortController();
  const pending = run({
    repo: parsed.repo,
    id,
    deps,
    byok: args.byok,
    challengeKey: args.challengeKey,
    fixKey: args.fixKey,
    challengeProvider: args.challengeProvider,
    challengeModel: args.challengeModel,
    grokModel: args.grokModel,
    fixModel: args.fixModel,
    remediationTarget: args.remediationTarget,
    signal: shared?.signal ?? args.signal,
    onGrok: args.onGrok,
    onChallenge: args.onChallenge,
  }).finally(() => {
    activeScans -= 1;
    if (!keyed && inflight.get(id)?.promise === pending) {
      inflight.delete(id);
    }
  });
  if (!keyed && shared) {
    const entry: InflightScan = { promise: pending, waiters: 1, controller: shared };
    inflight.set(id, entry);
    let left = false;
    const leave = (): void => {
      if (left) {
        return;
      }
      left = true;
      entry.waiters -= 1;
      if (entry.waiters <= 0) {
        entry.controller.abort();
        if (inflight.get(id) === entry) {
          inflight.delete(id);
        }
      }
    };
    if (args.signal?.aborted) {
      leave();
    } else {
      args.signal?.addEventListener("abort", leave, { once: true });
    }
    try {
      return await pending;
    } finally {
      args.signal?.removeEventListener("abort", leave);
      leave();
    }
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
      challengeKey: input.challengeKey,
      fixKey: input.fixKey,
      challengeProvider: input.challengeProvider,
      challengeModel: input.challengeModel,
      grokModel: input.grokModel,
      fixModel: input.fixModel,
      remediationTarget: input.remediationTarget,
      signal: input.signal,
      onGrok: input.onGrok,
      onChallenge: input.onChallenge,
      fetchImpl: input.deps.fetchImpl,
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
      challenge: input.challengeKey !== undefined,
      fix: input.fixKey !== undefined,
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
  const pathname = url.pathname;
  if (method === "GET" && pathname === "/api/health") {
    const engines: Record<string, boolean> = {};
    for (const id of ENGINE_IDS) {
      engines[id] = resolveBinary(id) !== undefined;
    }
    sendJson(res, 200, {
      ok: true,
      engines,
      demoEnabled: demoEnabled(deps),
      selfHosted: !hostedMode(deps),
      models: modelsFor(deps),
      grokCli: hostedMode(deps)
        ? { enabled: false }
        : grokCliHealth(process.env, deps.grokCli ?? undefined),
    }, pathname);
    return;
  }
  if (method === "GET" && pathname === "/api/reports") {
    sendJson(res, 404, { error: "Report not found." }, pathname);
    return;
  }
  const exportMatch = /^\/api\/reports\/([^/]+)\/export\.(json|sarif|pdf)$/.exec(pathname);
  if (method === "GET" && exportMatch) {
    const id = decodeURIComponent(exportMatch[1] ?? "");
    const kind = exportMatch[2];
    if (!isReportId(id)) {
      sendJson(res, 404, { error: "Report not found." }, pathname);
      return;
    }
    const report = reportForRequest(deps, req, id);
    if (!report) {
      sendJson(res, 404, { error: "Report not found." }, pathname);
      return;
    }
    if (kind === "sarif") {
      sendJson(res, 200, reportToSarif(report), pathname);
      return;
    }
    if (kind === "pdf") {
      const pdf = await reportToPdf(report);
      send(res, 200, pdf, "application/pdf", pathname, {
        "content-disposition": `attachment; filename="${pdfDownloadFilename(report)}"`,
        "content-length": String(pdf.length),
      });
      return;
    }
    sendJson(res, 200, report, pathname);
    return;
  }
  const reportMatch = /^\/api\/reports\/([^/]+)$/.exec(pathname);
  if ((method === "GET" || method === "DELETE") && reportMatch) {
    const id = decodeURIComponent(reportMatch[1] ?? "");
    if (!isReportId(id)) {
      sendJson(res, 404, { error: "Report not found." }, pathname);
      return;
    }
    if (method === "DELETE") {
      if (isSampleId(id) || !deps.store.deleteSession(sessionToken(req), id)) {
        sendJson(res, 404, { error: "Report not found." }, pathname);
        return;
      }
      sendJson(res, 200, { ok: true }, pathname, {
        "set-cookie": sessionCookie("", cookieSecure(req, deps), true),
      });
      return;
    }
    const report = reportForRequest(deps, req, id);
    if (!report) {
      sendJson(res, 404, { error: "Report not found." }, pathname);
      return;
    }
    sendJson(res, 200, report, pathname);
    return;
  }
  if (method === "DELETE" && pathname === "/api/session") {
    deps.store.forgetSession(sessionToken(req));
    sendJson(res, 200, { ok: true }, pathname, {
      "set-cookie": sessionCookie("", cookieSecure(req, deps), true),
    });
    return;
  }
  if (method === "POST" && pathname === "/api/scans") {
    const contentType = headerValue(req, "content-type") ?? "";
    if (!contentType.toLowerCase().startsWith("application/json")) {
      dropHeader(req, BYOK_HEADER);
      dropHeader(req, CHALLENGE_HEADER);
      dropHeader(req, FIX_HEADER);
      sendJson(res, 415, { error: "Send JSON with a url field." }, pathname);
      return;
    }
    if (queryCarriesSecret(url)) {
      dropHeader(req, BYOK_HEADER);
      dropHeader(req, CHALLENGE_HEADER);
      dropHeader(req, FIX_HEADER);
      sendJson(res, 400, { error: byokHeaderOnlyMessage() }, pathname);
      return;
    }
    const header = readByokHeader(dropHeader(req, BYOK_HEADER));
    const challengeHeader = readVisitorHeader(dropHeader(req, CHALLENGE_HEADER));
    const fixHeader = readVisitorHeader(dropHeader(req, FIX_HEADER));
    if (header.state === "invalid" || challengeHeader.state === "invalid" || fixHeader.state === "invalid") {
      sendJson(res, 400, { error: byokShapeMessage() }, pathname);
      return;
    }
    const lease = header.state === "present" ? header.lease : undefined;
    const hosted = hostedMode(deps);
    const models = modelsFor(deps);
    const challengeLease = challengeHeader.state === "present"
      ? leaseKey(challengeHeader.key)
      : hosted && lease
        ? lease
        : undefined;
    const fixLease = fixHeader.state === "present" ? leaseKey(fixHeader.key) : undefined;
    const leases = [lease, challengeLease === lease ? undefined : challengeLease, fixLease];
    const keyed = leases.some((item) => item !== undefined);
    const controller = new AbortController();
    let clientGone = false;
    const onClose = () => {
      if (!res.writableFinished) {
        clientGone = true;
        controller.abort();
        releaseLeases(leases);
      }
    };
    res.on("close", onClose);
    if (res.closed) {
      onClose();
    }
    try {
      let body = await readBody(req, 4_096);
      if (body === undefined) {
        sendJson(res, 413, { error: "Request body is too large." }, pathname);
        return;
      }
      let payload: unknown;
      try {
        payload = JSON.parse(body);
      } catch {
        sendJson(res, 400, { error: "Send JSON with a url field." }, pathname);
        return;
      }
      if (isRecord(payload) && recordCarriesSecret(payload)) {
        body = "";
        sendJson(res, 400, { error: byokHeaderOnlyMessage() }, pathname);
        return;
      }
      if (!isRecord(payload) || typeof payload.url !== "string") {
        sendJson(res, 400, { error: "Send JSON with a url field." }, pathname);
        return;
      }
      if (keyed && !byokRiskAccepted(payload)) {
        sendJson(res, 400, { error: byokConfirmMessage() }, pathname);
        return;
      }
      const extraModelMs = deps.byokRunTimeoutMs === undefined
        ? (challengeLease ? CHALLENGE_CAPS.timeoutMs : 0) + (fixLease ? CHALLENGE_CAPS.timeoutMs : 0)
        : 0;
      const runTimeoutMs = (deps.byokRunTimeoutMs ?? BYOK_CAPS.runTimeoutMs) + extraModelMs;
      if (clientGone || controller.signal.aborted || (keyed && res.closed)) {
        onClose();
        if (keyed && !res.headersSent) {
          sendJson(res, 408, { error: byokTimeoutMessage(runTimeoutMs) }, pathname);
        }
        return;
      }
      let use: GrokUse | undefined;
      let challengeUse: ChallengeUse | undefined;
      if (challengeLease && challengeLease !== lease) {
        const providerIssue = challengeProviderIssue(payload.challengeProvider);
        if (providerIssue) {
          sendJson(res, 400, { error: providerIssue }, pathname);
          return;
        }
      }
      const challengeProvider = hosted && challengeLease === lease
        ? "xai"
        : challengeProviderFrom(payload.challengeProvider ?? models.challengeProvider);
      const challengeModel = challengeModelFor(
        challengeProvider,
        modelOverride(!hosted, payload.challengeModel, models.challengeModel),
      );
      const grokModel = modelOverride(!hosted, payload.grokModel, models.grok);
      const fixModel = modelOverride(!hosted, payload.fixModel, models.fixModel);
      const remediationTarget = remediationTargetFrom(payload.remediationTarget);
      const scan = scanUrl(payload.url, deps, {
        byok: lease,
        challengeKey: challengeLease,
        fixKey: fixLease,
        challengeProvider,
        challengeModel,
        grokModel,
        fixModel,
        remediationTarget,
        signal: controller.signal,
        onGrok: (next) => {
          use = next;
        },
        onChallenge: (next) => {
          challengeUse = next;
        },
        clientIp: clientIpFromRequest(
          req.socket.remoteAddress,
          req.headers,
          deps.trustRailwayProxy ?? trustsRailwayProxy(),
        ),
      });
      const report = keyed
        ? await withRunCap(scan, runTimeoutMs, () => controller.abort())
        : await scan;
      if (controller.signal.aborted) {
        throw new ByokRunCanceled(runTimeoutMs);
      }
      const secrets = liveSecrets(leases);
      const clean = scrubReport(report, secrets);
      const note = noteForByokUse(use);
      const challenge = challengeNote(challengeUse);
      const responseBody = clean
        ? {
            ...clean,
            ...(note ? { grokNote: note } : {}),
            ...(challenge ? { challengeNote: challenge } : {}),
          }
        : clean;
      const encoded = responseBody ? JSON.stringify(responseBody) : "";
      const leaked = secrets.some((secret) => JSON.stringify(clean).includes(secret) || encoded.includes(secret));
      if (!clean || !responseBody || leaked) {
        sendJson(res, 500, { error: "The scan failed before a report could be saved." }, pathname);
        return;
      }
      if (clientGone || controller.signal.aborted) {
        return;
      }
      const previous = sessionToken(req);
      if (previous !== undefined) {
        deps.store.forgetSession(previous);
      }
      const saved = deps.store.saveSession(clean);
      send(res, 200, encoded, "application/json; charset=utf-8", pathname, {
        "set-cookie": sessionCookie(saved.tokenHex, cookieSecure(req, deps)),
      });
    } catch (error) {
      const cleaned = scrubUnknown(error, liveSecrets(leases));
      if (cleaned instanceof ByokRunCanceled) {
        sendJson(res, 408, { error: cleaned.message }, pathname);
        return;
      }
      if (cleaned instanceof ByokLimited || cleaned instanceof ByokTableFull) {
        sendJson(res, 429, { error: cleaned.message }, pathname);
        return;
      }
      if (cleaned instanceof ScanBusy) {
        sendJson(res, 429, { error: cleaned.message }, pathname);
        return;
      }
      if (cleaned instanceof FetchError) {
        sendJson(res, 422, { error: cleaned.message }, pathname);
        return;
      }
      log("scan-error", { name: cleaned instanceof Error ? cleaned.name : "error" });
      const reportError = deps.onServerError ?? captureServerError;
      await reportError(cleaned);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "The scan failed before a report could be saved." }, pathname);
      }
    } finally {
      res.off("close", onClose);
      releaseLeases(leases);
    }
    return;
  }
  if (method === "GET" && pathname === "/") {
    fs.readFile(path.join(deps.webDir, "index.html"), (error, data) => {
      if (error) {
        send(res, 404, "Not found", "text/plain; charset=utf-8", pathname);
        return;
      }
      const html = hostedMode(deps)
        ? data.toString("utf8")
        : data.toString("utf8").replace("<body class=\"landing\">", "<body class=\"landing\" data-self-hosted=\"1\">");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...headersFor(pathname) });
      res.end(html);
    });
    return;
  }
  const pageMatch = /^\/report\/([^/]+)$/.exec(pathname);
  if (method === "GET" && pageMatch) {
    const id = decodeURIComponent(pageMatch[1] ?? "");
    if (!isReportId(id) || !reportForRequest(deps, req, id)) {
      send(res, 404, "Not found", "text/plain; charset=utf-8", pathname);
      return;
    }
    sendFile(res, path.join(deps.webDir, "report.html"), "text/html; charset=utf-8", pathname);
    return;
  }
  if (method === "GET" && pathname.startsWith("/assets/")) {
    const asset = assetPath(deps, decodeURIComponent(pathname.slice("/assets/".length)));
    if (!asset || !fs.existsSync(asset.file)) {
      send(res, 404, "Not found", "text/plain; charset=utf-8", pathname);
      return;
    }
    sendFile(res, asset.file, asset.type, pathname);
    return;
  }
  send(res, 404, "Not found", "text/plain; charset=utf-8", pathname);
}

export function createApp(deps: AppDeps): http.Server {
  return http.createServer((req, res) => {
    handle(req, res, deps).catch((error: unknown) => {
      log("http-error", { name: error instanceof Error ? error.name : "error" });
      void captureServerError(error);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "The server hit an unexpected error." }, requestPath(req));
      } else {
        res.end();
      }
    });
  });
}

export function resetInflight(): void {
  for (const entry of inflight.values()) {
    entry.controller.abort();
  }
  inflight.clear();
  activeScans = 0;
  rateGate = createByokRateGate();
}

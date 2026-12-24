import { BYOK_CAPS, BYOK_HEADER, byokConfirmMessage, byokCopy, isByokNote } from "../src/domain/byok.ts";
import {
  CHALLENGE_HEADER,
  FIX_HEADER,
  PATCH_REVIEW_NOTE,
  isChallengeNote,
  verdictLabel,
  type ChallengeVerdictKind,
  type RemediationTarget,
} from "../src/domain/challenge-copy.ts";
import {
  SAMPLE_NOTICE,
  actionSentence,
  findingFixPrompt,
  incompleteScanners,
  omissionSentence,
  plainTitle,
  reportFixPrompt,
  whyItMatters,
  fixSteps,
  type PromptFinding,
} from "../src/domain/fix-prompt.ts";

type Severity = PromptFinding["severity"];

type EngineStatus = {
  state: string;
  detail: string;
  findingCount: number;
};

type Source =
  | { kind: "github"; url: string; owner: string; repo: string }
  | { kind: "fixture"; name: string };

type ChallengeVerdict = {
  verdict: ChallengeVerdictKind;
  confidence: string;
  evidence: { path: string; line: number; quote: string }[];
  rationale: string;
  model: string;
};

type GroupedCve = {
  id: string;
  packageName: string;
  version: string;
  severity: string;
  title: string;
  description: string;
  fixHint: string;
};

type Finding = PromptFinding & {
  id: string;
  signal?: "high-signal" | "audit";
  cveCount?: number;
  uniqueCveCount?: number;
  groupedCves?: GroupedCve[];
  challenge?: ChallengeVerdict;
  candidatePatch?: { patch: string; rationale: string; model: string };
};

type Report = {
  id: string;
  source: Source;
  scannedAt: string;
  risk: { label: string; counts: Record<Severity, number> };
  engines: Record<string, EngineStatus>;
  findings: Finding[];
  omittedFindings: number;
  challenge?: { provider: string; model: string; outcome: string; detail?: string };
  aiConfig?: { found: boolean; files: string[]; statusLine: string };
  remediationTarget?: RemediationTarget;
};

type ReviewState = "open" | "confirmed" | "dismissed";

const SEVERITY_TABS = ["all", "critical", "high", "medium", "low"] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, content?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (content !== undefined) {
    node.textContent = content;
  }
  return node;
}

function repoLabel(source: Source): string {
  return source.kind === "github" ? `${source.owner}/${source.repo}` : source.name;
}

function count(report: Report, severity: Severity): number {
  return report.risk.counts[severity] ?? 0;
}

async function copyText(button: HTMLButtonElement, value: string, idle: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
  window.setTimeout(() => {
    button.textContent = idle;
  }, 1600);
}

const BYOK_NOTE_KEY = "agentguard-grok-note";
const CHALLENGE_NOTE_KEY = "agentguard-challenge-note";
const SAMPLE_REPORT_ID = ".sample--planted-agent";

function rememberByokNote(note: string | undefined, secret: string | undefined): void {
  if (note === undefined || !isByokNote(note)) {
    return;
  }
  if (secret !== undefined && secret.length > 0 && note.includes(secret)) {
    return;
  }
  sessionStorage.setItem(BYOK_NOTE_KEY, note);
}

function takeByokNote(): string | undefined {
  const note = sessionStorage.getItem(BYOK_NOTE_KEY);
  sessionStorage.removeItem(BYOK_NOTE_KEY);
  return note !== null && isByokNote(note) ? note : undefined;
}

function rememberChallengeNote(note: string | undefined, secrets: string[]): void {
  if (note === undefined || !isChallengeNote(note)) {
    return;
  }
  if (secrets.some((secret) => secret.length > 0 && note.includes(secret))) {
    return;
  }
  sessionStorage.setItem(CHALLENGE_NOTE_KEY, note);
}

function takeChallengeNote(): string | undefined {
  const note = sessionStorage.getItem(CHALLENGE_NOTE_KEY);
  sessionStorage.removeItem(CHALLENGE_NOTE_KEY);
  return note !== null && isChallengeNote(note) ? note : undefined;
}

function reviewKey(reportId: string, scannedAt: string): string {
  return `agentguard-review:${reportId}:${scannedAt}`;
}

function loadReview(reportId: string, scannedAt: string): Record<string, ReviewState> {
  try {
    const raw = sessionStorage.getItem(reviewKey(reportId, scannedAt));
    if (raw === null) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) {
      return {};
    }
    const next: Record<string, ReviewState> = {};
    for (const [id, value] of Object.entries(parsed)) {
      if (value === "confirmed" || value === "dismissed" || value === "open") {
        next[id] = value;
      }
    }
    return next;
  } catch {
    return {};
  }
}

function saveReview(reportId: string, scannedAt: string, review: Record<string, ReviewState>): void {
  sessionStorage.setItem(reviewKey(reportId, scannedAt), JSON.stringify(review));
}

function clearField(buttonSelector: string, fieldSelector: string): void {
  const clear = document.querySelector(buttonSelector);
  const field = document.querySelector(fieldSelector);
  if (clear instanceof HTMLButtonElement && field instanceof HTMLInputElement) {
    clear.addEventListener("click", () => {
      field.value = "";
      field.focus();
    });
  }
}

function fieldValue(selector: string): string {
  const field = document.querySelector(selector);
  return field instanceof HTMLInputElement ? field.value.trim() : "";
}

type HealthInfo = {
  demoEnabled: boolean;
  selfHosted: boolean;
  models?: { grok?: string; challengeProvider?: string; challengeModel?: string; fixModel?: string };
  grokCli?: { enabled: boolean; available?: boolean; authenticated?: boolean };
};

async function readHealth(): Promise<HealthInfo> {
  try {
    const response = await fetch("/api/health");
    const body: unknown = await response.json();
    if (!isRecord(body)) {
      return { demoEnabled: true, selfHosted: document.body.dataset.selfHosted === "1" };
    }
    const models = isRecord(body.models) ? body.models : undefined;
    const grokCli = isRecord(body.grokCli) ? body.grokCli : undefined;
    return {
      demoEnabled: body.demoEnabled !== false,
      selfHosted: body.selfHosted === true,
      grokCli: grokCli
        ? {
            enabled: grokCli.enabled === true,
            available: grokCli.available === true,
            authenticated: grokCli.authenticated === true,
          }
        : undefined,
      models: models
        ? {
            grok: typeof models.grok === "string" ? models.grok : undefined,
            challengeProvider: typeof models.challengeProvider === "string" ? models.challengeProvider : undefined,
            challengeModel: typeof models.challengeModel === "string" ? models.challengeModel : undefined,
            fixModel: typeof models.fixModel === "string" ? models.fixModel : undefined,
          }
        : undefined,
    };
  } catch {
    return { demoEnabled: true, selfHosted: document.body.dataset.selfHosted === "1" };
  }
}

function wipeFields(): void {
  for (const selector of ["#xai-key", "#challenge-key", "#fix-key"]) {
    const field = document.querySelector(selector);
    if (field instanceof HTMLInputElement) {
      field.value = "";
    }
  }
}

function selectedValue(selector: string): string {
  const field = document.querySelector(selector);
  return field instanceof HTMLSelectElement ? field.value : "";
}

async function revealSampleLinks(): Promise<HealthInfo> {
  const health = await readHealth();
  const links = document.querySelectorAll("[data-sample-link]");
  for (let index = 0; index < links.length; index += 1) {
    const node = links.item(index);
    if (node instanceof HTMLElement) {
      node.hidden = !health.demoEnabled;
    }
  }
  return health;
}

function dropSessionState(): void {
  sessionStorage.removeItem(BYOK_NOTE_KEY);
  sessionStorage.removeItem(CHALLENGE_NOTE_KEY);
  const reviewKeys: string[] = [];
  for (let index = 0; index < sessionStorage.length; index += 1) {
    const key = sessionStorage.key(index);
    if (key !== null && key.startsWith("agentguard-review:")) {
      reviewKeys.push(key);
    }
  }
  for (const key of reviewKeys) {
    sessionStorage.removeItem(key);
  }
}

let scanAbort: AbortController | undefined;
let scanGeneration = 0;

async function deleteCurrentSession(): Promise<boolean> {
  dropSessionState();
  try {
    const response = await fetch("/api/session", { method: "DELETE" });
    return response.ok;
  } catch {
    return false;
  }
}

async function deleteOwnedReport(id: string): Promise<boolean> {
  try {
    const response = await fetch(`/api/reports/${encodeURIComponent(id)}`, { method: "DELETE" });
    return response.ok || response.status === 404;
  } catch {
    return false;
  }
}

let byokWired = false;

function grokCliHint(health: HealthInfo): string | undefined {
  if (!health.selfHosted || health.grokCli?.enabled !== true) {
    return undefined;
  }
  if (health.grokCli.authenticated === true) {
    return "Local Grok CLI subscription auth is active (signed in).";
  }
  return "Run grok login --device-auth in your local container to use your Grok plan without an API key.";
}

function wireByok(selfHostedMode: boolean, models?: HealthInfo["models"], grokCliStatus?: string): void {
  const copy = byokCopy(BYOK_CAPS, selfHostedMode);
  const how = document.querySelector("#byok-how");
  const scope = document.querySelector("#byok-scope");
  const wipe = document.querySelector("#byok-wipe");
  if (how instanceof HTMLElement) {
    how.textContent = copy.how;
  }
  if (scope instanceof HTMLElement) {
    scope.textContent = copy.scope;
  }
  if (wipe instanceof HTMLElement) {
    wipe.textContent = copy.wipe;
  }
  const hostedNote = document.querySelector("#hosted-auto-note");
  const selfHostedPanel = document.querySelector("#self-hosted-models");
  if (hostedNote instanceof HTMLElement) {
    hostedNote.hidden = selfHostedMode;
  }
  if (selfHostedPanel instanceof HTMLElement) {
    selfHostedPanel.hidden = !selfHostedMode;
  }
  const grokCliNote = document.querySelector("#grok-cli-status");
  if (grokCliNote instanceof HTMLElement) {
    if (selfHostedMode && grokCliStatus) {
      grokCliNote.hidden = false;
      grokCliNote.textContent = grokCliStatus;
    } else {
      grokCliNote.hidden = true;
      grokCliNote.textContent = "";
    }
  }
  if (selfHostedMode && models) {
    const grokModel = document.querySelector("#grok-model");
    const challengeModel = document.querySelector("#challenge-model");
    const fixModel = document.querySelector("#fix-model");
    const provider = document.querySelector("#challenge-provider");
    if (grokModel instanceof HTMLInputElement && models.grok) {
      grokModel.value = models.grok;
    }
    if (challengeModel instanceof HTMLInputElement && models.challengeModel) {
      challengeModel.value = models.challengeModel;
    }
    if (fixModel instanceof HTMLInputElement && models.fixModel) {
      fixModel.value = models.fixModel;
    }
    if (provider instanceof HTMLSelectElement && models.challengeProvider) {
      provider.value = models.challengeProvider;
      provider.dataset.previous = provider.value;
    }
  }
  if (byokWired) {
    return;
  }
  byokWired = true;
  clearField("#byok-clear", "#xai-key");
  clearField("#challenge-clear", "#challenge-key");
  clearField("#fix-clear", "#fix-key");
  const provider = document.querySelector("#challenge-provider");
  const target = document.querySelector("#remediation-target");
  if (provider instanceof HTMLSelectElement) {
    provider.addEventListener("change", () => {
      const previous = CHALLENGE_MODEL_DEFAULTS[provider.dataset.previous ?? ""] ?? "";
      const next = CHALLENGE_MODEL_DEFAULTS[provider.value] ?? "";
      if (next.length > 0) {
        syncModelField("#challenge-model", next, previous);
      }
      provider.dataset.previous = provider.value;
    });
    provider.dataset.previous = provider.value;
  }
  if (target instanceof HTMLSelectElement) {
    target.addEventListener("change", () => {
      const previous = FIX_MODEL_DEFAULTS[target.dataset.previous ?? ""] ?? "";
      const next = FIX_MODEL_DEFAULTS[target.value] ?? "";
      if (next.length > 0) {
        syncModelField("#fix-model", next, previous);
      }
      target.dataset.previous = target.value;
    });
    target.dataset.previous = target.value;
  }
}

let selfHostedMode = document.body.dataset.selfHosted === "1";

const CHALLENGE_MODEL_DEFAULTS: Record<string, string> = {
  openai: "gpt-6.2-sol",
  gemini: "gemini-4-neon",
  xai: "grok-4.7",
};

const FIX_MODEL_DEFAULTS: Record<string, string> = {
  "claude-opus-5-5": "claude-opus-5-5",
  codex: "gpt-5.3-codex",
};

function syncModelField(fieldSelector: string, nextDefault: string, previousDefault: string): void {
  const field = document.querySelector(fieldSelector);
  if (!(field instanceof HTMLInputElement)) {
    return;
  }
  if (field.value.trim().length === 0 || field.value.trim() === previousDefault) {
    field.value = nextDefault;
  }
}

function wireScanClear(): void {
  const clear = document.querySelector("#scan-clear");
  const scan = document.querySelector("#scan-button");
  const input = document.querySelector("#repo-url");
  const status = document.querySelector("#scan-status");
  const error = document.querySelector("#scan-error");
  if (
    !(clear instanceof HTMLButtonElement) ||
    !(scan instanceof HTMLButtonElement) ||
    !(input instanceof HTMLInputElement) ||
    !(status instanceof HTMLElement) ||
    !(error instanceof HTMLElement)
  ) {
    return;
  }
  clear.addEventListener("click", () => {
    input.value = "";
    wipeFields();
    const confirm = document.querySelector("#byok-confirm");
    if (confirm instanceof HTMLInputElement) {
      confirm.checked = false;
    }
    status.textContent = "";
    error.textContent = "";
    scanGeneration += 1;
    scanAbort?.abort();
    scanAbort = undefined;
    scan.disabled = false;
    input.disabled = false;
    const generation = scanGeneration;
    void deleteCurrentSession().then((cleared) => {
      if (generation !== scanGeneration) {
        return;
      }
      if (!cleared) {
        error.textContent = "The session report could not be deleted.";
      }
    });
  });
}

function wireForm(): void {
  const form = document.querySelector("#scan-form");
  const input = document.querySelector("#repo-url");
  const button = document.querySelector("#scan-button");
  const status = document.querySelector("#scan-status");
  const error = document.querySelector("#scan-error");
  if (
    !(form instanceof HTMLFormElement) ||
    !(input instanceof HTMLInputElement) ||
    !(button instanceof HTMLButtonElement) ||
    !(status instanceof HTMLElement) ||
    !(error instanceof HTMLElement)
  ) {
    return;
  }
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    error.textContent = "";
    const confirm = document.querySelector("#byok-confirm");
    const pendingKeys = [fieldValue("#xai-key"), fieldValue("#challenge-key"), fieldValue("#fix-key")];
    if (pendingKeys.some((value) => value.length > 0) && (!(confirm instanceof HTMLInputElement) || !confirm.checked)) {
      error.textContent = byokConfirmMessage();
      status.textContent = "";
      return;
    }
    status.textContent = "Scanning. This page stays here until the report is ready.";
    button.disabled = true;
    input.disabled = true;
    scanAbort?.abort();
    const abort = new AbortController();
    scanAbort = abort;
    scanGeneration += 1;
    const generation = scanGeneration;
    void (async () => {
      const secrets: string[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      const payload: {
        url: string;
        byokRiskAccepted?: boolean;
        challengeProvider?: string;
        challengeModel?: string;
        grokModel?: string;
        fixModel?: string;
        remediationTarget?: string;
      } = { url: input.value };
      try {
        const xai = fieldValue("#xai-key");
        const challenge = fieldValue("#challenge-key");
        const fix = fieldValue("#fix-key");
        wipeFields();
        if (xai.length > 0) {
          headers[BYOK_HEADER] = xai;
          secrets.push(xai);
        }
        if (challenge.length > 0) {
          headers[CHALLENGE_HEADER] = challenge;
          secrets.push(challenge);
          payload.challengeProvider = selectedValue("#challenge-provider") || "openai";
        }
        if (fix.length > 0) {
          headers[FIX_HEADER] = fix;
          secrets.push(fix);
        }
        if (selfHostedMode) {
          const grokModel = fieldValue("#grok-model");
          const challengeModel = fieldValue("#challenge-model");
          const fixModel = fieldValue("#fix-model");
          if (grokModel.length > 0) {
            payload.grokModel = grokModel;
          }
          if (challenge.length > 0) {
            payload.challengeProvider = selectedValue("#challenge-provider") || "openai";
          }
          if (challengeModel.length > 0) {
            payload.challengeModel = challengeModel;
          }
          if (fixModel.length > 0) {
            payload.fixModel = fixModel;
          }
          const keysPanel = document.querySelector("#byok");
          const target = selectedValue("#remediation-target");
          const panelOpen = keysPanel instanceof HTMLDetailsElement && keysPanel.open;
          if ((panelOpen || fix.length > 0) && (target === "claude-opus-5-5" || target === "codex")) {
            payload.remediationTarget = target;
          }
        }
        if (secrets.length > 0) {
          payload.byokRiskAccepted = true;
        }
        const response = await fetch("/api/scans", {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
          signal: abort.signal,
        });
        const body: unknown = await response.json();
        if (generation !== scanGeneration) {
          return;
        }
        const note = isRecord(body) && typeof body.grokNote === "string" ? body.grokNote : undefined;
        const challengeNote = isRecord(body) && typeof body.challengeNote === "string" ? body.challengeNote : undefined;
        if (!response.ok) {
          let message = isRecord(body) && typeof body.error === "string" ? body.error : "The scan did not finish.";
          if (secrets.some((secret) => message.includes(secret))) {
            message = "The scan did not finish.";
          }
          throw new Error(message);
        }
        if (!isRecord(body) || typeof body.id !== "string") {
          throw new Error("The scan did not return a report.");
        }
        rememberByokNote(note, secrets[0]);
        rememberChallengeNote(challengeNote, secrets);
        window.location.assign(`/report/${body.id}`);
      } catch (reason: unknown) {
        if (generation !== scanGeneration || abort.signal.aborted) {
          return;
        }
        let message = reason instanceof Error ? reason.message : "The scan did not finish.";
        if (secrets.some((secret) => message.includes(secret))) {
          message = "The scan did not finish.";
        }
        error.textContent = message;
        status.textContent = "";
        button.disabled = false;
        input.disabled = false;
      } finally {
        delete headers[BYOK_HEADER];
        delete headers[CHALLENGE_HEADER];
        delete headers[FIX_HEADER];
        secrets.length = 0;
        wipeFields();
        if (scanAbort === abort) {
          scanAbort = undefined;
        }
      }
    })();
  });
}

function actionLine(report: Report): string {
  return actionSentence({
    critical: count(report, "critical"),
    high: count(report, "high"),
    findings: report.findings.length,
    incomplete: incompleteScanners(engineNotes(report)).length > 0,
  });
}

function renderReport(report: Report, byokNote?: string, challengeNote?: string): void {
  const root = document.querySelector("#report-root");
  document.querySelector("#report-loading")?.remove();
  if (!(root instanceof HTMLElement)) {
    return;
  }
  document.title = `${repoLabel(report.source)} · AgentGuard Report`;
  root.replaceChildren();
  if (byokNote) {
    root.append(el("p", "status", byokNote));
  }
  const label = repoLabel(report.source);
  const review = loadReview(report.id, report.scannedAt);
  const reviewFilter = { value: "open" as "open" | "dismissed" | "all" };

  const action = el("section", "action");
  const intro = el("div");
  if (report.source.kind === "fixture" || report.id === SAMPLE_REPORT_ID) {
    intro.append(el("p", "sample-banner", SAMPLE_NOTICE));
  }
  intro.append(el("h1", undefined, label));
  intro.append(el("p", undefined, actionLine(report)));
  const reviewSummary = el("p", "review-summary");
  intro.append(reviewSummary);
  intro.append(el("p", "patch-note", PATCH_REVIEW_NOTE));
  if (report.challenge && report.challenge.outcome !== "ok") {
    intro.append(el("p", "challenge-banner", report.challenge.detail ?? challengeNote ?? `The AI challenge pass did not verify findings (${report.challenge.outcome}). Findings were not verified or cleared.`));
  } else if (report.challenge) {
    intro.append(el("p", "status", `Challenge pass: ${report.challenge.model} (${report.challenge.outcome}). Original scanner findings stay visible.`));
  } else if (challengeNote) {
    intro.append(el("p", "challenge-banner", challengeNote));
  } else {
    intro.append(el("p", "challenge-banner", "The AI challenge pass did not run because no challenge key was provided. Findings were not verified or cleared."));
  }
  if (report.aiConfig?.statusLine) {
    intro.append(el("p", "ai-config-status", report.aiConfig.statusLine));
  }
  const omitted = omissionSentence(report.findings.length, report.omittedFindings ?? 0);
  if (omitted) {
    intro.append(el("p", "status", omitted));
  }
  const gaps = incompleteScanners(engineNotes(report));
  if (gaps.length > 0) {
    const note = el("details", "meta");
    note.append(el("summary", undefined, "Coverage is incomplete"));
    for (const engine of gaps) {
      note.append(el("p", "meta", `${engine.name}: ${engine.state}. ${engine.detail}`));
    }
    intro.append(note);
  }
  const tools = el("div", "action-tools");
  const copyAll = el("button", "primary", "Copy all fixes as agent prompt");
  copyAll.type = "button";
  const share = el("button", "quiet", "Share link");
  share.type = "button";
  const json = el("a", "text-button", "JSON");
  json.href = `/api/reports/${report.id}/export.json`;
  const sarif = el("a", "text-button", "SARIF");
  sarif.href = `/api/reports/${report.id}/export.sarif`;
  const pdf = el("a", "text-button", "Download PDF");
  pdf.href = `/api/reports/${report.id}/export.pdf`;
  const secondary = el("div", "secondary-tools");
  secondary.append(share, json, sarif, pdf);
  const sample = report.source.kind === "fixture" || report.id === SAMPLE_REPORT_ID;
  if (!sample) {
    const clear = el("button", "quiet", "Clear");
    clear.type = "button";
    clear.addEventListener("click", () => {
      void (async () => {
        const cleared = await deleteOwnedReport(report.id);
        if (!cleared) {
          const error = document.querySelector("#report-error");
          if (error instanceof HTMLElement) {
            error.textContent = "The session report could not be deleted.";
          }
          return;
        }
        root.replaceChildren();
        dropSessionState();
        window.location.replace("/");
      })();
    });
    secondary.append(clear);
    intro.append(el("p", "status", "This report URL works only in the browser session that owns it."));
  }
  tools.append(copyAll, secondary);
  action.append(intro, tools);
  root.append(action);

  const filter = { severity: "all" as (typeof SEVERITY_TABS)[number], engine: "all", owasp: "all", query: "", signal: "all" as "all" | "high-signal" | "audit" };
  const controls = el("div", "controls");
  const list = el("div");
  list.id = "findings";

  const reviewOf = (finding: Finding): ReviewState => review[finding.id] ?? "open";
  const visible = () => report.findings.filter((finding) => {
    if (!matches(finding, filter)) {
      return false;
    }
    if (reviewFilter.value === "all") {
      return true;
    }
    if (reviewFilter.value === "dismissed") {
      return reviewOf(finding) === "dismissed";
    }
    return reviewOf(finding) !== "dismissed";
  });
  const filtered = () => filter.severity !== "all" || filter.engine !== "all" || filter.owasp !== "all" || filter.signal !== "all" || filter.query.trim().length > 0 || reviewFilter.value !== "open";

  copyAll.addEventListener("click", () => {
    const prompt = reportFixPrompt({
      repoLabel: label,
      findings: visible().map(toPrompt),
      filtered: filtered(),
      omitted: report.omittedFindings ?? 0,
      gaps: incompleteScanners(engineNotes(report)),
      remediationTarget: report.remediationTarget,
    });
    void copyText(copyAll, prompt, "Copy all fixes as agent prompt");
  });
  share.addEventListener("click", () => {
    void copyText(share, window.location.href, "Share link");
  });

  const tabs = el("div", "tabs");
  tabs.setAttribute("role", "group");
  tabs.setAttribute("aria-label", "Severity");
  for (const tab of SEVERITY_TABS) {
    const button = el("button");
    button.type = "button";
    button.dataset.severity = tab;
    button.addEventListener("click", () => {
      filter.severity = tab;
      sync();
    });
    tabs.append(button);
  }
  const engine = el("select");
  engine.setAttribute("aria-label", "Engine");
  engine.append(new Option("All engines", "all"));
  for (const name of Object.keys(report.engines)) {
    engine.append(new Option(name, name));
  }
  engine.addEventListener("change", () => {
    filter.engine = engine.value;
    sync();
  });
  const signal = el("select");
  signal.setAttribute("aria-label", "Signal tier");
  signal.append(new Option("All signals", "all"));
  signal.append(new Option("High-signal vulnerabilities", "high-signal"));
  signal.append(new Option("Audit and hardening hints", "audit"));
  signal.addEventListener("change", () => {
    filter.signal = signal.value === "audit" || signal.value === "high-signal" ? signal.value : "all";
    sync();
  });
  const owasp = el("select");
  owasp.setAttribute("aria-label", "OWASP");
  owasp.append(new Option("All OWASP", "all"));
  for (const tag of owaspTags(report.findings)) {
    owasp.append(new Option(tag, tag));
  }
  owasp.addEventListener("change", () => {
    filter.owasp = owasp.value;
    sync();
  });
  const search = el("input");
  search.type = "search";
  search.placeholder = "Search findings";
  search.setAttribute("aria-label", "Search findings");
  search.addEventListener("input", () => {
    filter.query = search.value;
    sync();
  });
  const reviewSelect = el("select");
  reviewSelect.setAttribute("aria-label", "Review");
  reviewSelect.append(new Option("Open findings", "open"));
  reviewSelect.append(new Option("Dismissed findings", "dismissed"));
  reviewSelect.append(new Option("All findings", "all"));
  reviewSelect.addEventListener("change", () => {
    reviewFilter.value = reviewSelect.value === "dismissed" || reviewSelect.value === "all" ? reviewSelect.value : "open";
    sync();
  });
  controls.append(tabs, engine, signal, owasp, search, reviewSelect);

  const drawFindings = () => {
    list.replaceChildren();
    const rows = visible();
    if (rows.length === 0) {
      list.append(el("p", "status", "No findings match."));
      return;
    }
    const high = rows.filter((finding) => (finding.signal ?? "high-signal") !== "audit");
    const audit = rows.filter((finding) => finding.signal === "audit");
    const appendGroup = (title: string, group: Finding[]) => {
      if (group.length === 0) {
        return;
      }
      list.append(el("h2", "signal-heading", title));
      for (const finding of group) {
        list.append(findingCard(label, finding, report.remediationTarget, reviewOf(finding), (next) => {
          review[finding.id] = next;
          saveReview(report.id, report.scannedAt, review);
          sync();
        }));
      }
    };
    appendGroup("High-signal vulnerabilities", high);
    appendGroup("Audit and hardening hints", audit);
  };

  function sync(): void {
    const openCount = report.findings.filter((finding) => reviewOf(finding) !== "dismissed").length;
    const confirmedCount = report.findings.filter((finding) => reviewOf(finding) === "confirmed").length;
    const dismissedCount = report.findings.filter((finding) => reviewOf(finding) === "dismissed").length;
    reviewSummary.textContent = `${String(openCount)} open, ${String(confirmedCount)} confirmed, ${String(dismissedCount)} dismissed. Dismissed findings stay inspectable.`;
    for (const tab of SEVERITY_TABS) {
      const button = tabs.querySelector(`button[data-severity="${tab}"]`);
      if (!(button instanceof HTMLButtonElement)) {
        continue;
      }
      const amount = report.findings.filter((finding) => matches(finding, { ...filter, severity: tab }) && (reviewFilter.value === "all" || (reviewFilter.value === "dismissed" ? reviewOf(finding) === "dismissed" : reviewOf(finding) !== "dismissed"))).length;
      const name = tab === "all" ? "All" : `${tab[0]?.toUpperCase() ?? ""}${tab.slice(1)}`;
      button.textContent = `${name} ${String(amount)}`;
      button.setAttribute("aria-pressed", filter.severity === tab ? "true" : "false");
    }
    drawFindings();
  }

  root.append(controls, list);
  sync();
}

function engineNotes(report: Report): { name: string; state: string; detail: string }[] {
  return Object.entries(report.engines).map(([name, status]) => ({
    name,
    state: status.state,
    detail: status.detail,
  }));
}

function owaspTags(findings: Finding[]): string[] {
  const tags = new Set<string>();
  for (const finding of findings) {
    for (const tag of [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp]) {
      tags.add(tag);
    }
  }
  return [...tags];
}

function matches(finding: Finding, filter: { severity: string; engine: string; owasp: string; query: string; signal?: string }): boolean {
  if (filter.severity !== "all" && finding.severity !== filter.severity) {
    return false;
  }
  if (filter.engine !== "all" && !finding.engines.includes(filter.engine)) {
    return false;
  }
  if (filter.signal && filter.signal !== "all" && (finding.signal ?? "high-signal") !== filter.signal) {
    return false;
  }
  if (filter.owasp !== "all") {
    const tags = [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp];
    if (!tags.includes(filter.owasp)) {
      return false;
    }
  }
  const query = filter.query.trim().toLowerCase();
  if (query.length === 0) {
    return true;
  }
  const nested = (finding.groupedCves ?? []).map((cve) => `${cve.id} ${cve.packageName} ${cve.title} ${cve.description}`).join(" ");
  const haystack = `${plainTitle(finding)} ${finding.path} ${finding.message} ${nested}`.toLowerCase();
  return haystack.includes(query);
}

function toPrompt(finding: Finding): PromptFinding {
  return finding;
}

function findingCard(
  repoLabelText: string,
  finding: Finding,
  remediationTarget: RemediationTarget | undefined,
  review: ReviewState,
  onReview: (next: ReviewState) => void,
): HTMLElement {
  const card = el("article", `finding ${finding.severity}${review === "dismissed" ? " dismissed" : ""}`);
  card.dataset.findingId = finding.id;
  const badges = el("div", "finding-badges");
  badges.append(el("p", "severity", finding.severity));
  const signalTier = finding.signal ?? "high-signal";
  const signalBadge = el("p", `signal-badge ${signalTier}`, signalTier === "audit" ? "◆ Audit hint" : "▲ High-signal");
  badges.append(signalBadge);
  card.append(badges);
  card.append(el("h2", undefined, plainTitle(finding)));
  card.append(el("p", "path", `${finding.path}:${String(finding.startLine)}`));
  if ((finding.cveCount ?? 0) > 0) {
    const unique = finding.uniqueCveCount ?? finding.cveCount ?? 0;
    const count = finding.cveCount ?? 0;
    const label = unique === count
      ? `${String(count)} ${count === 1 ? "advisory" : "advisories"}`
      : `${String(count)} advisories (${String(unique)} unique ${unique === 1 ? "ID" : "IDs"})`;
    card.append(el("p", "cve-count", `${label} in this grouped row`));
  }
  if ((finding.cveCount ?? 0) > (finding.groupedCves?.length ?? 0)) {
    card.append(el("p", "cve-truncated", `Showing ${String(finding.groupedCves?.length ?? 0)} of ${String(finding.cveCount)} advisories.`));
  }
  card.append(el("p", "scanner-finding", finding.message));
  if (finding.groupedCves && finding.groupedCves.length > 0) {
    const nested = el("details", "cve-group");
    nested.open = finding.groupedCves.length <= 8;
    const total = finding.cveCount ?? finding.groupedCves.length;
    nested.append(el("summary", undefined, `Show ${String(finding.groupedCves.length)} of ${String(total)} grouped ${total === 1 ? "advisory" : "advisories"}`));
    const fill = () => {
      if (nested.dataset.filled === "1") {
        return;
      }
      nested.dataset.filled = "1";
      for (const cve of finding.groupedCves ?? []) {
        const row = el("article", "cve-entry");
        row.append(el("p", "cve-id", `${cve.id} · ${cve.severity}`));
        row.append(el("p", "meta", `${cve.packageName} ${cve.version}`));
        row.append(el("p", undefined, cve.title));
        row.append(el("p", "meta", cve.description));
        if (cve.fixHint) {
          row.append(el("p", "meta", cve.fixHint));
        }
        nested.append(row);
      }
    };
    nested.addEventListener("toggle", fill);
    if (nested.open) {
      fill();
    }
    card.append(nested);
  }
  if (finding.challenge) {
    const box = el("div", `challenge ${finding.challenge.verdict}`);
    box.append(el("span", "badge", verdictLabel(finding.challenge.verdict)));
    box.append(el("p", "meta", `${finding.challenge.confidence} confidence · ${finding.challenge.model}`));
    box.append(el("p", undefined, finding.challenge.rationale));
    for (const item of finding.challenge.evidence) {
      box.append(el("p", "meta", `${item.path}:${String(item.line)} ${item.quote}`));
    }
    card.append(box);
  }
  const reviewLine = el("p", "review-state", review === "confirmed" ? "You confirmed this finding." : review === "dismissed" ? "You dismissed this finding. It is still in the report." : "Review this finding.");
  card.append(reviewLine);
  const how = el("div");
  how.append(el("h3", undefined, "How to fix"));
  const steps = el("ol", "steps");
  for (const step of fixSteps(finding.explanation.fix)) {
    steps.append(el("li", undefined, step));
  }
  how.append(steps);
  card.append(how);
  if (finding.candidatePatch) {
    const patch = el("details", "meta");
    patch.append(el("summary", undefined, "Candidate patch"));
    patch.append(el("p", "patch-note", PATCH_REVIEW_NOTE));
    patch.append(el("p", undefined, finding.candidatePatch.rationale));
    const pre = el("pre");
    pre.textContent = finding.candidatePatch.patch;
    patch.append(pre);
    card.append(patch);
  }
  const actions = el("div", "card-actions");
  const confirm = el("button", "quiet", review === "confirmed" ? "Confirmed" : "Confirm");
  confirm.type = "button";
  confirm.addEventListener("click", () => {
    onReview("confirmed");
  });
  const dismiss = el("button", "quiet", review === "dismissed" ? "Restore" : "Dismiss");
  dismiss.type = "button";
  dismiss.addEventListener("click", () => {
    onReview(review === "dismissed" ? "open" : "dismissed");
  });
  const copy = el("button", "quiet", "Copy fix prompt");
  copy.type = "button";
  const prompt = findingFixPrompt({ repoLabel: repoLabelText, finding, remediationTarget });
  copy.addEventListener("click", () => {
    void copyText(copy, prompt, "Copy fix prompt");
  });
  const preview = el("button", "quiet", "Preview prompt");
  preview.type = "button";
  preview.setAttribute("aria-expanded", "false");
  const pre = el("pre", "prompt");
  pre.hidden = true;
  pre.textContent = prompt;
  preview.addEventListener("click", () => {
    const open = pre.hidden;
    pre.hidden = !open;
    preview.setAttribute("aria-expanded", open ? "true" : "false");
    preview.textContent = open ? "Hide prompt" : "Preview prompt";
  });
  actions.append(confirm, dismiss, copy, preview);
  card.append(actions, pre);
  card.append(el("p", "why", whyItMatters(finding.explanation.impact)));
  if (finding.snippet.length > 0 && !finding.snippet.startsWith("[snippet")) {
    const code = el("details", "meta");
    code.append(el("summary", undefined, "Current code"));
    const snippet = el("pre");
    snippet.textContent = finding.snippet;
    code.append(snippet);
    card.append(code);
  }
  const meta = el("details", "meta");
  meta.append(el("summary", undefined, "Source"));
  meta.append(el("p", "meta", `${finding.engines.join(", ")} · ${finding.rules.join(", ")}`));
  meta.append(el("p", "meta", [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp].filter((tag) => tag.length > 0).join(" · ")));
  card.append(meta);
  return card;
}

function isReport(value: unknown): value is Report {
  return isRecord(value) && typeof value.id === "string" && Array.isArray(value.findings) && isRecord(value.source);
}

async function loadReport(): Promise<void> {
  const error = document.querySelector("#report-error");
  const byokNote = takeByokNote();
  const challengeNote = takeChallengeNote();
  const parts = window.location.pathname.split("/").filter((part) => part.length > 0);
  const id = decodeURIComponent(parts[1] ?? "");
  try {
    const response = await fetch(`/api/reports/${encodeURIComponent(id)}`);
    const body: unknown = await response.json();
    if (!response.ok || !isReport(body)) {
      if (error instanceof HTMLElement) {
        error.textContent = "That report is not on this server.";
      }
      document.querySelector("#report-loading")?.remove();
      return;
    }
    renderReport(body, byokNote, challengeNote);
  } catch {
    if (error instanceof HTMLElement) {
      error.textContent = "The report could not be loaded.";
    }
  }
}

if (window.location.pathname === "/") {
  wireByok(selfHostedMode);
  wireForm();
  wireScanClear();
} else if (window.location.pathname.startsWith("/report/")) {
  void loadReport();
}
void revealSampleLinks().then((health) => {
  selfHostedMode = health.selfHosted || document.body.dataset.selfHosted === "1";
  if (window.location.pathname === "/") {
    wireByok(selfHostedMode, health.models, grokCliHint(health));
  }
});

import { BYOK_HEADER, byokConfirmMessage, byokCopy, isByokNote } from "../src/domain/byok.ts";
import {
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

type Finding = PromptFinding & { id: string };

type Report = {
  id: string;
  source: Source;
  scannedAt: string;
  risk: { label: string; counts: Record<Severity, number> };
  engines: Record<string, EngineStatus>;
  findings: Finding[];
  omittedFindings: number;
};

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

async function revealSampleLinks(): Promise<void> {
  try {
    const response = await fetch("/api/health");
    const body: unknown = await response.json();
    if (!isRecord(body) || body.demoEnabled !== true) {
      return;
    }
    const links = document.querySelectorAll("[data-sample-link]");
    for (let index = 0; index < links.length; index += 1) {
      const node = links.item(index);
      if (node instanceof HTMLElement) {
        node.hidden = false;
      }
    }
  } catch {
    // Sample links stay hidden when health is unavailable.
  }
}

function dropSessionState(): void {
  sessionStorage.removeItem(BYOK_NOTE_KEY);
}

let scanAbort: AbortController | undefined;
let scanGeneration = 0;

async function deleteCurrentSession(): Promise<void> {
  dropSessionState();
  try {
    await fetch("/api/session", { method: "DELETE" });
  } catch {
    // The form is already cleared in this browser.
  }
}

function wireByok(): void {
  const copy = byokCopy();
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
  const clear = document.querySelector("#byok-clear");
  const field = document.querySelector("#xai-key");
  if (clear instanceof HTMLButtonElement && field instanceof HTMLInputElement) {
    clear.addEventListener("click", () => {
      field.value = "";
      field.focus();
    });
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
    const field = document.querySelector("#xai-key");
    if (field instanceof HTMLInputElement) {
      field.value = "";
    }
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
    void deleteCurrentSession();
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
    const field = document.querySelector("#xai-key");
    const confirm = document.querySelector("#byok-confirm");
    const pendingKey = field instanceof HTMLInputElement ? field.value.trim() : "";
    if (pendingKey.length > 0 && (!(confirm instanceof HTMLInputElement) || !confirm.checked)) {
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
    const generation = scanGeneration;
    void (async () => {
      let secret: string | undefined;
      const headers: Record<string, string> = { "content-type": "application/json" };
      const payload: { url: string; byokRiskAccepted?: boolean } = { url: input.value };
      try {
        if (field instanceof HTMLInputElement) {
          secret = field.value.trim();
          field.value = "";
          if (secret.length > 0) {
            headers[BYOK_HEADER] = secret;
            payload.byokRiskAccepted = true;
          }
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
        if (!response.ok) {
          let message = isRecord(body) && typeof body.error === "string" ? body.error : "The scan did not finish.";
          if (secret !== undefined && secret.length > 0 && message.includes(secret)) {
            message = "The scan did not finish.";
          }
          throw new Error(message);
        }
        if (!isRecord(body) || typeof body.id !== "string") {
          throw new Error("The scan did not return a report.");
        }
        rememberByokNote(note, secret);
        window.location.assign(`/report/${body.id}`);
      } catch (reason: unknown) {
        if (generation !== scanGeneration || abort.signal.aborted) {
          return;
        }
        let message = reason instanceof Error ? reason.message : "The scan did not finish.";
        if (secret !== undefined && secret.length > 0 && message.includes(secret)) {
          message = "The scan did not finish.";
        }
        error.textContent = message;
        status.textContent = "";
        button.disabled = false;
        input.disabled = false;
      } finally {
        delete headers[BYOK_HEADER];
        secret = undefined;
        if (field instanceof HTMLInputElement) {
          field.value = "";
        }
        if (scanAbort === abort) {
          scanAbort = undefined;
        }
      }
    })();
  });
}

function actionLine(report: Report): string {
  const critical = count(report, "critical");
  const high = count(report, "high");
  const incomplete = incompleteScanners(engineNotes(report));
  if (critical + high === 0) {
    if (report.findings.length === 0 && incomplete.length > 0) {
      return "This scan did not cover the whole repository, so an empty list is not a clean result.";
    }
    return report.findings.length === 0
      ? "Nothing in this scan needs action."
      : "No critical or high issues. Review the remaining findings when you have time.";
  }
  const parts = [];
  if (critical > 0) {
    parts.push(`${String(critical)} critical`);
  }
  if (high > 0) {
    parts.push(`${String(high)} high`);
  }
  return `${parts.join(" and ")} need action first.`;
}

function renderReport(report: Report, byokNote?: string): void {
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

  const action = el("section", "action");
  const intro = el("div");
  intro.append(el("h1", undefined, label));
  intro.append(el("p", undefined, actionLine(report)));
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
  const secondary = el("div", "secondary-tools");
  secondary.append(share, json, sarif);
  const sample = report.source.kind === "fixture" || report.id === SAMPLE_REPORT_ID;
  if (!sample) {
    const clear = el("button", "quiet", "Clear");
    clear.type = "button";
    clear.addEventListener("click", () => {
      void (async () => {
        try {
          await fetch(`/api/reports/${encodeURIComponent(report.id)}`, { method: "DELETE" });
        } catch {
          // Leave the page even if the delete request fails.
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

  const filter = { severity: "all" as (typeof SEVERITY_TABS)[number], engine: "all", owasp: "all", query: "" };
  const controls = el("div", "controls");
  const list = el("div");
  list.id = "findings";

  const visible = () => report.findings.filter((finding) => matches(finding, filter));
  const filtered = () => filter.severity !== "all" || filter.engine !== "all" || filter.owasp !== "all" || filter.query.trim().length > 0;

  copyAll.addEventListener("click", () => {
    const prompt = reportFixPrompt({
      repoLabel: label,
      findings: visible().map(toPrompt),
      filtered: filtered(),
      omitted: report.omittedFindings ?? 0,
      gaps: incompleteScanners(engineNotes(report)),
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
  controls.append(tabs, engine, owasp, search);

  const drawFindings = () => {
    list.replaceChildren();
    const rows = visible();
    if (rows.length === 0) {
      list.append(el("p", "status", "No findings match."));
      return;
    }
    for (const finding of rows) {
      list.append(findingCard(label, finding));
    }
  };

  function sync(): void {
    for (const tab of SEVERITY_TABS) {
      const button = tabs.querySelector(`button[data-severity="${tab}"]`);
      if (!(button instanceof HTMLButtonElement)) {
        continue;
      }
      const amount = report.findings.filter((finding) => matches(finding, { ...filter, severity: tab })).length;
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

function matches(finding: Finding, filter: { severity: string; engine: string; owasp: string; query: string }): boolean {
  if (filter.severity !== "all" && finding.severity !== filter.severity) {
    return false;
  }
  if (filter.engine !== "all" && !finding.engines.includes(filter.engine)) {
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
  const haystack = `${plainTitle(finding)} ${finding.path} ${finding.message}`.toLowerCase();
  return haystack.includes(query);
}

function toPrompt(finding: Finding): PromptFinding {
  return finding;
}

function findingCard(repoLabelText: string, finding: Finding): HTMLElement {
  const card = el("article", `finding ${finding.severity}`);
  card.append(el("p", "severity", finding.severity));
  card.append(el("h2", undefined, plainTitle(finding)));
  card.append(el("p", "path", `${finding.path}:${String(finding.startLine)}`));
  const how = el("div");
  how.append(el("h3", undefined, "How to fix"));
  const steps = el("ol", "steps");
  for (const step of fixSteps(finding.explanation.fix)) {
    steps.append(el("li", undefined, step));
  }
  how.append(steps);
  card.append(how);
  const actions = el("div", "card-actions");
  const copy = el("button", "quiet", "Copy fix prompt");
  copy.type = "button";
  const prompt = findingFixPrompt({ repoLabel: repoLabelText, finding });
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
  actions.append(copy, preview);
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
  meta.append(el("p", "meta", [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp].join(" · ")));
  card.append(meta);
  return card;
}

function isReport(value: unknown): value is Report {
  return isRecord(value) && typeof value.id === "string" && Array.isArray(value.findings) && isRecord(value.source);
}

async function loadReport(): Promise<void> {
  const error = document.querySelector("#report-error");
  const byokNote = takeByokNote();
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
    renderReport(body, byokNote);
  } catch {
    if (error instanceof HTMLElement) {
      error.textContent = "The report could not be loaded.";
    }
  }
}

void revealSampleLinks();
if (window.location.pathname === "/") {
  wireByok();
  wireForm();
  wireScanClear();
} else if (window.location.pathname.startsWith("/report/")) {
  void loadReport();
}

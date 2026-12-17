type Severity = "critical" | "high" | "medium" | "low" | "info";

type EngineState = "ok" | "skipped" | "failed" | "timeout";

type Source =
  | { kind: "github"; url: string; owner: string; repo: string }
  | { kind: "fixture"; name: string };

type Summary = {
  id: string;
  source: Source;
  scannedAt: string;
  risk: { score: number; label: string; counts: Record<Severity, number> };
  findingCount: number;
};

type Finding = {
  id: string;
  engines: string[];
  rules: string[];
  title: string;
  message: string;
  severity: Severity;
  path: string;
  startLine: number;
  endLine: number;
  snippet: string;
  owasp: { top10: string[]; llm: string[]; mcp: string[] };
  explanation: { source: "grok" | "fallback"; impact: string; fix: string };
};

type EngineStatus = {
  state: EngineState;
  detail: string;
  durationMs: number;
  findingCount: number;
};

type ScanReport = {
  id: string;
  source: Source;
  commitSha: string | null;
  scannedAt: string;
  risk: Summary["risk"];
  engines: Record<string, EngineStatus>;
  findings: Finding[];
  omittedFindings: number;
};

const ENGINE_ORDER = ["cfgaudit", "zizmor", "actionlint", "opengrep", "trivy", "shellcheck"];

function text(value: string): Text {
  return document.createTextNode(value);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  content?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (content !== undefined) {
    node.append(text(content));
  }
  return node;
}

function sourceTitle(source: Source): string {
  return source.kind === "github" ? `${source.owner}/${source.repo}` : `Sample · ${source.name}`;
}

function pills(counts: Record<Severity, number>): HTMLElement {
  const row = el("div", "pills");
  for (const severity of ["critical", "high", "medium", "low", "info"] as const) {
    const count = counts[severity] ?? 0;
    if (count > 0) {
      row.append(el("span", `pill ${severity}`, `${String(count)} ${severity}`));
    }
  }
  return row;
}

async function loadSamples(): Promise<void> {
  const list = document.querySelector("#sample-list");
  if (!(list instanceof HTMLElement)) {
    return;
  }
  const response = await fetch("/api/reports");
  if (!response.ok) {
    list.append(el("p", "status", "Sample reports are not available."));
    return;
  }
  const body: unknown = await response.json();
  const samples = Array.isArray(body) ? body.filter(isSummary).filter((item) => item.source.kind === "fixture") : [];
  if (samples.length === 0) {
    list.append(el("p", "status", "No sample report has been generated yet."));
    return;
  }
  for (const sample of samples) {
    const card = el("article", "sample-card");
    const link = el("a", undefined, sourceTitle(sample.source));
    link.href = `/report/${sample.id}`;
    card.append(link);
    card.append(el("p", "meta", `${sample.risk.label} · ${String(sample.findingCount)} findings`));
    card.append(pills(sample.risk.counts));
    list.append(card);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSummary(value: unknown): value is Summary {
  return isRecord(value) && typeof value.id === "string" && isRecord(value.source);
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
    status.textContent = "Cloning read-only and running the scanners. This page stays here until the report is ready.";
    button.disabled = true;
    input.disabled = true;
    void fetch("/api/scans", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: input.value }),
    })
      .then(async (response) => {
        const body: unknown = await response.json();
        if (!response.ok) {
          const message = typeof body === "object" && body !== null && "error" in body && typeof body.error === "string"
            ? body.error
            : "The scan did not finish.";
          throw new Error(message);
        }
        if (typeof body !== "object" || body === null || !("id" in body) || typeof body.id !== "string") {
          throw new Error("The scan did not return a report.");
        }
        window.location.assign(`/report/${body.id}`);
      })
      .catch((reason: unknown) => {
        error.textContent = reason instanceof Error ? reason.message : "The scan did not finish.";
        status.textContent = "";
        button.disabled = false;
        input.disabled = false;
      });
  });
}

function reportIdFromPath(): string {
  const parts = window.location.pathname.split("/").filter((part) => part.length > 0);
  return decodeURIComponent(parts[1] ?? "");
}

function chip(label: string, pressed: boolean, onClick: () => void): HTMLButtonElement {
  const button = el("button", undefined, label);
  button.type = "button";
  button.setAttribute("aria-pressed", pressed ? "true" : "false");
  button.addEventListener("click", onClick);
  return button;
}

function renderReport(report: ScanReport): void {
  const root = document.querySelector("#report-root");
  const loading = document.querySelector("#report-loading");
  const kicker = document.querySelector("#report-kicker");
  if (!(root instanceof HTMLElement)) {
    return;
  }
  loading?.remove();
  if (kicker) {
    kicker.textContent = report.source.kind === "fixture" ? "Bundled sample" : report.source.url;
  }
  document.title = `${sourceTitle(report.source)} · AgentGuard Report`;
  root.replaceChildren();

  const toolbar = el("div", "toolbar");
  const copy = el("button", undefined, "Copy link");
  copy.type = "button";
  copy.addEventListener("click", () => {
    void navigator.clipboard.writeText(window.location.href).then(
      () => {
        copy.textContent = "Link copied";
      },
      () => {
        copy.textContent = window.location.href;
      },
    );
  });
  const json = el("a", "text-button", "JSON");
  json.href = `/api/reports/${report.id}/export.json`;
  const sarif = el("a", "text-button", "SARIF");
  sarif.href = `/api/reports/${report.id}/export.sarif`;
  toolbar.append(copy, json, sarif);
  root.append(toolbar);

  const summary = el("section", "summary");
  const score = el("div");
  score.append(el("div", `score ${report.risk.label}`, report.risk.label));
  score.append(el("p", "meta", `score ${String(report.risk.score)} · ${String(report.findings.length)} findings`));
  const detail = el("div");
  detail.append(el("h1", undefined, sourceTitle(report.source)));
  const when = report.commitSha ? `${report.scannedAt} · ${report.commitSha.slice(0, 12)}` : report.scannedAt;
  detail.append(el("p", "meta", when));
  detail.append(pills(report.risk.counts));
  if (report.omittedFindings > 0) {
    detail.append(el("p", "meta", `${String(report.omittedFindings)} additional findings were omitted from this page.`));
  }
  summary.append(score, detail);
  root.append(summary);

  const engines = el("div", "engine-row");
  for (const name of ENGINE_ORDER) {
    const status = report.engines[name];
    if (!status) {
      continue;
    }
    const card = el("div", "engine");
    card.append(el("strong", undefined, name));
    card.append(el("span", `pill ${status.state === "ok" ? "ok" : status.state}`, status.state));
    card.append(el("p", "meta", status.detail));
    engines.append(card);
  }
  root.append(engines);

  const selected = {
    engines: new Set<string>(),
    severities: new Set<string>(),
    top10: new Set<string>(),
    llm: new Set<string>(),
    mcp: new Set<string>(),
  };
  const filters = el("section", "filters");
  filters.setAttribute("aria-label", "Filter findings");
  const list = el("div");
  list.id = "findings";

  const redraw = () => {
    filters.replaceChildren();
    const addRow = (title: string, values: string[], bucket: Set<string>) => {
      const row = el("div", "filter-row");
      row.append(el("span", "meta", title));
      for (const value of values) {
        row.append(chip(value, bucket.has(value), () => {
          if (bucket.has(value)) {
            bucket.delete(value);
          } else {
            bucket.add(value);
          }
          redraw();
        }));
      }
      filters.append(row);
    };
    addRow("Engine", ENGINE_ORDER, selected.engines);
    addRow("Severity", ["critical", "high", "medium", "low", "info"], selected.severities);
    addRow("OWASP Top 10", unique(report.findings.flatMap((finding) => finding.owasp.top10)), selected.top10);
    addRow("OWASP LLM", unique(report.findings.flatMap((finding) => finding.owasp.llm)), selected.llm);
    addRow("OWASP MCP", unique(report.findings.flatMap((finding) => finding.owasp.mcp)), selected.mcp);
    list.replaceChildren();
    const visible = report.findings.filter((finding) => matches(finding, selected));
    if (visible.length === 0) {
      list.append(el("p", "status", "No findings match these filters."));
      return;
    }
    visible.forEach((finding, index) => {
      list.append(findingCard(finding, index === 0));
    });
  };
  root.append(filters, list);
  redraw();
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function matches(
  finding: Finding,
  selected: {
    engines: Set<string>;
    severities: Set<string>;
    top10: Set<string>;
    llm: Set<string>;
    mcp: Set<string>;
  },
): boolean {
  if (selected.engines.size > 0 && !finding.engines.some((engine) => selected.engines.has(engine))) {
    return false;
  }
  if (selected.severities.size > 0 && !selected.severities.has(finding.severity)) {
    return false;
  }
  if (selected.top10.size > 0 && !finding.owasp.top10.some((tag) => selected.top10.has(tag))) {
    return false;
  }
  if (selected.llm.size > 0 && !finding.owasp.llm.some((tag) => selected.llm.has(tag))) {
    return false;
  }
  if (selected.mcp.size > 0 && !finding.owasp.mcp.some((tag) => selected.mcp.has(tag))) {
    return false;
  }
  return true;
}

function findingCard(finding: Finding, open: boolean): HTMLElement {
  const details = el("details", "finding");
  details.open = open;
  const summary = el("summary");
  summary.append(el("span", `pill ${finding.severity}`, finding.severity));
  summary.append(el("span", undefined, finding.title));
  summary.append(el("span", "path", `${finding.path}:${String(finding.startLine)}`));
  const body = el("div", "body");
  body.append(el("p", "meta", finding.engines.join(" · ") + " · " + finding.rules.join(", ")));
  const tags = el("div", "pills");
  for (const tag of [...finding.owasp.top10, ...finding.owasp.llm, ...finding.owasp.mcp]) {
    tags.append(el("span", "pill", tag));
  }
  body.append(tags);
  const pre = el("pre");
  pre.append(text(finding.snippet));
  body.append(pre);
  const source = finding.explanation.source === "grok" ? "Grok" : "Deterministic explanation";
  body.append(el("p", "meta", source));
  body.append(el("p", undefined, finding.explanation.impact));
  const fix = el("div", "fix");
  fix.append(el("p", undefined, finding.explanation.fix));
  body.append(fix);
  details.append(summary, body);
  return details;
}

async function loadReport(): Promise<void> {
  const error = document.querySelector("#report-error");
  const id = reportIdFromPath();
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
    renderReport(body);
  } catch {
    if (error instanceof HTMLElement) {
      error.textContent = "The report could not be loaded.";
    }
  }
}

function isReport(value: unknown): value is ScanReport {
  return isRecord(value) && typeof value.id === "string" && Array.isArray(value.findings) && isRecord(value.engines);
}

if (window.location.pathname === "/") {
  wireForm();
  void loadSamples();
} else if (window.location.pathname.startsWith("/report/")) {
  void loadReport();
}

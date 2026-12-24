import fs from "node:fs/promises";
import path from "node:path";
import { buffer as readAll } from "node:stream/consumers";
import * as fontkit from "fontkit";
import PDFDocument from "pdfkit";
import { packageRoot } from "../paths.ts";
import { SAMPLE_REPORT_ID } from "../scan/synthetic-sample.ts";
import { verdictLabel } from "./challenge-copy.ts";
import {
  SAMPLE_NOTICE,
  actionSentence,
  compareFindings,
  fixSteps,
  incompleteScanners,
  plainTitle,
  remediationLabel,
  type EngineNote,
} from "./fix-prompt.ts";
import {
  ENGINE_IDS,
  SEVERITIES,
  type ChallengeVerdict,
  type EngineStatus,
  type Finding,
  type OwaspTags,
  type Report,
  type RiskLabel,
  type Severity,
} from "./model.ts";

const FACES = ["regular", "bold", "mono"] as const;

type Face = (typeof FACES)[number];

const FONT_FILES: Record<Face, string> = {
  regular: "DejaVuSans.ttf",
  bold: "DejaVuSans-Bold.ttf",
  mono: "DejaVuSansMono.ttf",
};

type BundledFont = { data: Buffer; glyphs: fontkit.Font };
type Pen = { doc: PDFKit.PDFDocument; fonts: Record<Face, BundledFont> };
type Style = { face: Face; size: number; color: string };
type Tone = { fill: string; stroke: string; title: Style; body: Style };

const A4 = { width: 595.28, height: 841.89 };
const MARGINS = { top: 54, bottom: 78, left: 54, right: 54 };
const LEFT = MARGINS.left;
const WIDTH = A4.width - MARGINS.left - MARGINS.right;
const FLOOR = A4.height - MARGINS.bottom;
const LABEL_WIDTH = 92;
const LINE_GAP = 2;
const REPLACEMENT = "\uFFFD";

const INK = "#0f172a";
const BODY = "#334155";
const MUTED = "#64748b";
const LINE = "#e5e7eb";
const PAPER = "#f8fafc";

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#dc2626",
  high: "#b45309",
  medium: "#2563eb",
  low: "#475569",
  info: "#64748b",
};

const RISK_COLOR: Record<RiskLabel, string> = {
  critical: SEVERITY_COLOR.critical,
  high: SEVERITY_COLOR.high,
  medium: SEVERITY_COLOR.medium,
  low: SEVERITY_COLOR.low,
  clean: "#15803d",
};

const STATE_LABEL: Record<EngineStatus["state"], { text: string; color: string }> = {
  ok: { text: "Ran", color: "#15803d" },
  skipped: { text: "Skipped", color: MUTED },
  failed: { text: "Failed", color: SEVERITY_COLOR.critical },
  timeout: { text: "Timed out", color: SEVERITY_COLOR.high },
};

const VERDICT_COLOR: Record<ChallengeVerdict["verdict"], { fill: string; text: string }> = {
  confirmed: { fill: "#dcfce7", text: "#166534" },
  likely_false_positive: { fill: "#fef3c7", text: "#92400e" },
  uncertain: { fill: "#e2e8f0", text: BODY },
};

const OWASP_FAMILIES: { key: keyof OwaspTags; title: string; short: string }[] = [
  { key: "top10", title: "OWASP Top 10 2021", short: "OWASP Top 10" },
  { key: "llm", title: "OWASP LLM Top 10 2025", short: "OWASP LLM" },
  { key: "mcp", title: "OWASP MCP Top 10 2025", short: "OWASP MCP" },
];

const TEXT = {
  brand: { face: "bold", size: 10, color: INK },
  eyebrow: { face: "regular", size: 8.5, color: MUTED },
  title: { face: "bold", size: 22, color: INK },
  link: { face: "mono", size: 9, color: "#1d4ed8" },
  heading: { face: "bold", size: 15, color: INK },
  subheading: { face: "bold", size: 10.5, color: INK },
  findingTitle: { face: "bold", size: 12.5, color: INK },
  sectionLabel: { face: "bold", size: 9, color: INK },
  lead: { face: "regular", size: 11, color: BODY },
  body: { face: "regular", size: 9.5, color: BODY },
  label: { face: "bold", size: 8.5, color: MUTED },
  value: { face: "regular", size: 9.5, color: INK },
  code: { face: "mono", size: 8.5, color: BODY },
  small: { face: "regular", size: 8, color: MUTED },
} satisfies Record<string, Style>;

const TONES = {
  sample: {
    fill: "#fffbeb",
    stroke: "#f59e0b",
    title: { face: "bold", size: 10.5, color: "#92400e" },
    body: { face: "regular", size: 9.5, color: "#92400e" },
  },
  note: {
    fill: PAPER,
    stroke: LINE,
    title: { face: "bold", size: 10, color: INK },
    body: { face: "regular", size: 9.5, color: BODY },
  },
} satisfies Record<string, Tone>;

let bundled: Promise<Record<Face, BundledFont>> | undefined;

async function loadFont(face: Face): Promise<BundledFont> {
  const data = await fs.readFile(path.join(packageRoot(), "fonts", FONT_FILES[face]));
  const glyphs = fontkit.create(data);
  if (!("hasGlyphForCodePoint" in glyphs)) {
    throw new Error(`${FONT_FILES[face]} is a font collection, not a single font`);
  }
  return { data, glyphs };
}

async function loadFonts(): Promise<Record<Face, BundledFont>> {
  const [regular, bold, mono] = await Promise.all([loadFont("regular"), loadFont("bold"), loadFont("mono")]);
  return { regular, bold, mono };
}

function bundledFonts(): Promise<Record<Face, BundledFont>> {
  bundled ??= loadFonts().catch((error: unknown) => {
    bundled = undefined;
    throw error;
  });
  return bundled;
}

function isSample(report: Report): boolean {
  return report.source.kind === "fixture" || report.id === SAMPLE_REPORT_ID;
}

function sourceLabel(report: Report): string {
  return report.source.kind === "github" ? `${report.source.owner}/${report.source.repo}` : report.source.name;
}

function plural(count: number, noun: string): string {
  return `${String(count)} ${noun}${count === 1 ? "" : "s"}`;
}

function capitalized(value: string): string {
  return `${value[0]?.toUpperCase() ?? ""}${value.slice(1)}`;
}

function scannedLabel(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function engineSummary(engines: Report["engines"]): string {
  const states = ENGINE_IDS.map((id) => engines[id].state);
  const parts = [`${String(states.filter((state) => state === "ok").length)} of ${String(states.length)} engines ran`];
  for (const state of ["skipped", "failed", "timeout"] satisfies EngineStatus["state"][]) {
    const count = states.filter((item) => item === state).length;
    if (count > 0) {
      parts.push(`${String(count)} ${STATE_LABEL[state].text.toLowerCase()}`);
    }
  }
  return parts.join(", ");
}

function coverageGaps(report: Report): EngineNote[] {
  return incompleteScanners(
    ENGINE_IDS.map((name) => ({ name, state: report.engines[name].state, detail: report.engines[name].detail })),
  );
}

function owaspCounts(findings: Finding[], family: keyof OwaspTags): { tag: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const finding of findings) {
    for (const tag of new Set(finding.owasp[family])) {
      counts.set(tag, (counts.get(tag) ?? 0) + 1);
    }
  }
  return [...counts]
    .map(([tag, count]) => ({ tag, count }))
    .sort((left, right) => right.count - left.count || (left.tag < right.tag ? -1 : 1));
}

function printable(pen: Pen, text: string, face: Face): string {
  const glyphs = pen.fonts[face].glyphs;
  let out = "";
  for (const char of text.replace(/\r\n?/g, "\n").replace(/\t/g, "  ")) {
    out += char === "\n" || glyphs.hasGlyphForCodePoint(char.codePointAt(0) ?? 0) ? char : REPLACEMENT;
  }
  return out;
}

function styled(pen: Pen, style: Style): PDFKit.PDFDocument {
  return pen.doc.font(style.face).fontSize(style.size).fillColor(style.color);
}

function measure(pen: Pen, text: string, style: Style, width = WIDTH): number {
  return styled(pen, style).heightOfString(printable(pen, text, style.face), { width, lineGap: LINE_GAP });
}

function write(
  pen: Pen,
  text: string,
  style: Style,
  options: { x?: number; width?: number; after?: number; link?: string } = {},
): void {
  const doc = styled(pen, style);
  doc.text(printable(pen, text, style.face), options.x ?? LEFT, doc.y, {
    width: options.width ?? WIDTH,
    lineGap: LINE_GAP,
    link: options.link,
  });
  doc.y += options.after ?? 0;
}

function place(
  pen: Pen,
  text: string,
  style: Style,
  at: { x: number; y: number; width: number; align?: "left" | "right" },
): void {
  const doc = styled(pen, style);
  const cursor = doc.y;
  doc.text(printable(pen, text, style.face), at.x, at.y, {
    width: at.width,
    align: at.align,
    lineGap: LINE_GAP,
  });
  doc.y = cursor;
}

function marginLine(pen: Pen, text: string, at: { x: number; y: number; width: number; align?: "left" | "right" }): void {
  const doc = styled(pen, TEXT.small);
  doc.text(printable(pen, text, TEXT.small.face), at.x, at.y, {
    width: at.width,
    align: at.align,
    height: doc.currentLineHeight(true),
    ellipsis: true,
  });
}

function ensureSpace(pen: Pen, height: number): void {
  if (pen.doc.y + height > FLOOR) {
    pen.doc.addPage();
  }
}

function rule(pen: Pen, y: number): void {
  pen.doc.moveTo(LEFT, y).lineTo(LEFT + WIDTH, y).lineWidth(0.75).strokeColor(LINE).stroke();
}

function pill(pen: Pen, text: string, colors: { fill: string; text: string }, at: { x: number; y: number; size: number }): number {
  const label = printable(pen, text, "bold");
  const doc = styled(pen, { face: "bold", size: at.size, color: colors.text });
  const width = doc.widthOfString(label) + at.size * 1.8;
  const height = at.size * 2.1;
  doc.roundedRect(at.x, at.y, width, height, height / 2).fill(colors.fill);
  place(pen, text, { face: "bold", size: at.size, color: colors.text }, { x: at.x + at.size * 0.9, y: at.y + at.size * 0.5, width });
  return width;
}

function heading(pen: Pen, text: string): void {
  ensureSpace(pen, 90);
  write(pen, text, TEXT.heading, { after: 8 });
}

function subheading(pen: Pen, text: string): void {
  ensureSpace(pen, 70);
  write(pen, text, TEXT.subheading, { after: 8 });
}

function fact(pen: Pen, label: string, value: string, face: Face): void {
  const style = { ...TEXT.value, face };
  ensureSpace(pen, measure(pen, value, style, WIDTH - LABEL_WIDTH) + 4);
  place(pen, label, TEXT.label, { x: LEFT, y: pen.doc.y + 1, width: LABEL_WIDTH - 8 });
  write(pen, value, style, { x: LEFT + LABEL_WIDTH, width: WIDTH - LABEL_WIDTH, after: 4 });
}

function panel(pen: Pen, tone: Tone, title: string, body: string): void {
  const inner = WIDTH - 28;
  const height = measure(pen, title, tone.title, inner) + 3 + measure(pen, body, tone.body, inner) + 22;
  ensureSpace(pen, height);
  const top = pen.doc.y;
  pen.doc.roundedRect(LEFT, top, WIDTH, height, 8).lineWidth(0.75).fillAndStroke(tone.fill, tone.stroke);
  pen.doc.y = top + 11;
  write(pen, title, tone.title, { x: LEFT + 14, width: inner, after: 3 });
  write(pen, body, tone.body, { x: LEFT + 14, width: inner });
  pen.doc.y = top + height + 14;
}

function drawCover(pen: Pen, report: Report): void {
  const top = pen.doc.y;
  place(pen, "AgentGuard Report", TEXT.brand, { x: LEFT, y: top, width: WIDTH / 2 });
  place(pen, "Static security scan", TEXT.eyebrow, { x: LEFT + WIDTH / 2, y: top + 1.5, width: WIDTH / 2, align: "right" });
  rule(pen, top + 20);
  pen.doc.y = top + 36;
  if (isSample(report)) {
    panel(pen, TONES.sample, "Sample report with fake example data", SAMPLE_NOTICE);
  }
  write(pen, sourceLabel(report), TEXT.title, { after: 4 });
  if (report.source.kind === "github") {
    write(pen, report.source.url, TEXT.link, { link: report.source.url });
  }
  pen.doc.y += 12;
  const risk = report.risk;
  const label = risk.label === "clean" ? "Clean" : `${capitalized(risk.label)} risk`;
  pill(pen, `${label} · score ${String(risk.score)} of 100`, { fill: RISK_COLOR[risk.label], text: "#ffffff" }, {
    x: LEFT,
    y: pen.doc.y,
    size: 10,
  });
  pen.doc.y += 36;
  if (report.commitSha !== null) {
    fact(pen, "Commit", report.commitSha, "mono");
  }
  fact(pen, "Scanned", scannedLabel(report.scannedAt), "regular");
  fact(pen, "Engines", engineSummary(report.engines), "regular");
  if (report.challenge) {
    fact(pen, "Challenge pass", `${report.challenge.model} (${report.challenge.outcome})`, "regular");
    if (report.challenge.outcome !== "ok") {
      panel(pen, TONES.sample, "AI challenge pass did not verify findings", report.challenge.detail);
    }
  }
  if (report.aiConfig) {
    fact(pen, "AI-agent files", report.aiConfig.statusLine, "regular");
  }
  const target = remediationLabel(report.remediationTarget);
  if (target) {
    fact(pen, "Fix target", target, "regular");
  }
  pen.doc.y += 18;
}

function severityTiles(pen: Pen, counts: Record<Severity, number>): void {
  const gap = 8;
  const width = (WIDTH - gap * (SEVERITIES.length - 1)) / SEVERITIES.length;
  const height = 50;
  ensureSpace(pen, height);
  const top = pen.doc.y;
  SEVERITIES.forEach((severity, index) => {
    const x = LEFT + index * (width + gap);
    const count = counts[severity];
    pen.doc.roundedRect(x, top, width, height, 6).lineWidth(0.75).fillAndStroke(PAPER, LINE);
    place(pen, capitalized(severity), TEXT.label, { x: x + 10, y: top + 9, width: width - 20 });
    place(pen, String(count), { face: "bold", size: 18, color: count > 0 ? SEVERITY_COLOR[severity] : MUTED }, {
      x: x + 10,
      y: top + 22,
      width: width - 20,
    });
  });
  pen.doc.y = top + height + 20;
}

function owaspColumns(pen: Pen, findings: Finding[]): void {
  subheading(pen, "OWASP categories");
  const gap = 14;
  const width = (WIDTH - gap * 2) / 3;
  const columns = OWASP_FAMILIES.map((family) => {
    const rows = owaspCounts(findings, family.key).map((row) => ({
      ...row,
      height: measure(pen, row.tag, TEXT.body, width - 32) + 4,
    }));
    return { title: family.title, rows, height: 18 + Math.max(14, rows.reduce((sum, row) => sum + row.height, 0)) };
  });
  const tallest = Math.max(...columns.map((column) => column.height));
  ensureSpace(pen, tallest);
  const top = pen.doc.y;
  columns.forEach((column, index) => {
    const x = LEFT + index * (width + gap);
    place(pen, column.title, TEXT.label, { x, y: top, width });
    let y = top + 18;
    if (column.rows.length === 0) {
      place(pen, "None", TEXT.small, { x, y, width });
    }
    for (const row of column.rows) {
      place(pen, String(row.count), { face: "bold", size: 9.5, color: INK }, { x, y, width: 26, align: "right" });
      place(pen, row.tag, TEXT.body, { x: x + 32, y, width: width - 32 });
      y += row.height;
    }
  });
  pen.doc.y = top + tallest + 18;
}

function engineTable(pen: Pen, engines: Report["engines"]): void {
  subheading(pen, "Engine coverage");
  const detailX = LEFT + 214;
  const detailWidth = WIDTH - 214;
  const head = pen.doc.y;
  place(pen, "Engine", TEXT.label, { x: LEFT, y: head, width: 84 });
  place(pen, "Status", TEXT.label, { x: LEFT + 88, y: head, width: 60 });
  place(pen, "Findings", TEXT.label, { x: LEFT + 150, y: head, width: 44, align: "right" });
  place(pen, "Detail", TEXT.label, { x: detailX, y: head, width: detailWidth });
  rule(pen, head + 15);
  pen.doc.y = head + 21;
  for (const id of ENGINE_IDS) {
    const status = engines[id];
    const height = Math.max(measure(pen, status.detail, TEXT.small, detailWidth), 12) + 6;
    ensureSpace(pen, height + 6);
    const top = pen.doc.y;
    place(pen, id, { face: "mono", size: 9, color: INK }, { x: LEFT, y: top, width: 84 });
    place(pen, STATE_LABEL[status.state].text, { face: "bold", size: 9, color: STATE_LABEL[status.state].color }, {
      x: LEFT + 88,
      y: top,
      width: 60,
    });
    place(pen, String(status.findingCount), TEXT.value, { x: LEFT + 150, y: top, width: 44, align: "right" });
    place(pen, status.detail, TEXT.small, { x: detailX, y: top + 1, width: detailWidth });
    rule(pen, top + height);
    pen.doc.y = top + height + 6;
  }
  pen.doc.y += 12;
}

function drawSummary(pen: Pen, report: Report, gaps: EngineNote[]): void {
  heading(pen, "Summary");
  const sentence = actionSentence({
    critical: report.risk.counts.critical,
    high: report.risk.counts.high,
    findings: report.findings.length,
    incomplete: gaps.length > 0,
  });
  write(pen, sentence, TEXT.lead, { after: 14 });
  severityTiles(pen, report.risk.counts);
  const gapLines = gaps.map((gap) => `${gap.name}: ${gap.state}. ${gap.detail}`).join("\n");
  if (report.findings.length === 0) {
    panel(
      pen,
      TONES.note,
      "No findings",
      gaps.length > 0
        ? `Coverage is incomplete, so this is not a clean result.\n${gapLines}`
        : "Every engine finished and reported nothing to fix.",
    );
  }
  owaspColumns(pen, report.findings);
  engineTable(pen, report.engines);
  if (report.omittedFindings > 0) {
    panel(
      pen,
      TONES.note,
      "Some findings were left out",
      `This report lists ${plural(report.findings.length, "finding")} and leaves out ${String(report.omittedFindings)} more.`,
    );
  }
  if (report.findings.length > 0 && gaps.length > 0) {
    panel(pen, TONES.note, "Coverage is incomplete", gapLines);
  }
}

function section(pen: Pen, label: string, text: string): void {
  ensureSpace(pen, 16 + Math.min(measure(pen, text, TEXT.body), 40));
  write(pen, label, TEXT.sectionLabel, { after: 2 });
  write(pen, text, TEXT.body, { after: 9 });
}

function steps(pen: Pen, label: string, items: string[]): void {
  ensureSpace(pen, 34);
  write(pen, label, TEXT.sectionLabel, { after: 2 });
  items.forEach((item, index) => {
    ensureSpace(pen, Math.min(measure(pen, item, TEXT.body, WIDTH - 16), 40));
    place(pen, `${String(index + 1)}.`, TEXT.body, { x: LEFT, y: pen.doc.y, width: 14 });
    write(pen, item, TEXT.body, { x: LEFT + 16, width: WIDTH - 16, after: 2 });
  });
  pen.doc.y += 7;
}

function challenge(pen: Pen, verdict: ChallengeVerdict): void {
  ensureSpace(pen, 60);
  write(pen, "AI challenge (advisory)", TEXT.sectionLabel, { after: 4 });
  const top = pen.doc.y;
  const width = pill(pen, verdictLabel(verdict.verdict), VERDICT_COLOR[verdict.verdict], { x: LEFT, y: top, size: 8 });
  place(pen, `${verdict.confidence} confidence · ${verdict.model}`, TEXT.small, {
    x: LEFT + width + 8,
    y: top + 4,
    width: WIDTH - width - 8,
  });
  pen.doc.y = top + 23;
  write(pen, verdict.rationale, TEXT.body, { after: 3 });
  for (const item of verdict.evidence) {
    write(pen, `${item.path}:${String(item.line)} ${item.quote}`, TEXT.code, { after: 2 });
  }
  pen.doc.y += 8;
}

function drawFinding(pen: Pen, finding: Finding, position: string): void {
  const title = plainTitle(finding);
  ensureSpace(pen, 90 + measure(pen, title, TEXT.findingTitle));
  const top = pen.doc.y;
  pill(pen, finding.severity.toUpperCase(), { fill: SEVERITY_COLOR[finding.severity], text: "#ffffff" }, {
    x: LEFT,
    y: top,
    size: 7.5,
  });
  place(pen, position, TEXT.small, { x: LEFT, y: top + 3, width: WIDTH, align: "right" });
  pen.doc.y = top + 23;
  write(pen, title, TEXT.findingTitle, { after: 3 });
  write(pen, `${finding.path}:${String(finding.startLine)}`, TEXT.code, { after: 9 });
  fact(pen, "Signal", finding.signal === "audit" ? "Audit / hardening hint" : "High-signal vulnerability", "regular");
  fact(pen, "Rule", finding.rules.join(", "), "mono");
  fact(pen, "Engine", finding.engines.join(", "), "regular");
  for (const family of OWASP_FAMILIES) {
    const tags = finding.owasp[family.key];
    if (tags.length > 0) {
      fact(pen, family.short, tags.join(", "), "regular");
    }
  }
  if ((finding.cveCount ?? 0) > 0) {
    const unique = finding.uniqueCveCount ?? finding.cveCount ?? 0;
    const count = finding.cveCount ?? 0;
    const label = unique === count
      ? `${String(count)} ${count === 1 ? "advisory" : "advisories"}`
      : `${String(count)} advisories (${String(unique)} unique ${unique === 1 ? "ID" : "IDs"})`;
    fact(pen, "Advisories", label, "regular");
  }
  pen.doc.y += 8;
  section(pen, "Scanner finding", finding.message);
  if (finding.groupedCves && finding.groupedCves.length > 0) {
    section(pen, "Grouped advisories", `${String(finding.cveCount ?? finding.groupedCves.length)} advisories. Each entry keeps its own ID, package, version, severity, title, description, and fix.`);
    const shown = finding.groupedCves.slice(0, 40);
    for (const cve of shown) {
      write(
        pen,
        `${cve.id} · ${cve.packageName} ${cve.version} · ${cve.severity.toUpperCase()} · ${cve.title}. ${cve.description} ${cve.fixHint}`,
        TEXT.body,
        { after: 4 },
      );
    }
    for (const cve of finding.groupedCves.slice(40)) {
      write(pen, `${cve.id} · ${cve.packageName} ${cve.version} · ${cve.severity.toUpperCase()} · ${cve.title}`, TEXT.body, { after: 2 });
    }
    const total = finding.cveCount ?? finding.groupedCves.length;
    if (total > finding.groupedCves.length) {
      write(pen, `Showing ${String(finding.groupedCves.length)} of ${String(total)} advisories.`, TEXT.body, { after: 4 });
    }
  }
  if (finding.challenge) {
    challenge(pen, finding.challenge);
  }
  section(pen, "Why it matters", finding.explanation.impact);
  steps(pen, "How to fix", fixSteps(finding.explanation.fix));
  rule(pen, pen.doc.y);
  pen.doc.y += 18;
}

function drawFindingGroup(pen: Pen, title: string, findings: Finding[], offset: number, total: number): void {
  if (findings.length === 0) {
    return;
  }
  heading(pen, title);
  write(pen, `${plural(findings.length, "finding")}.`, TEXT.body, { after: 12 });
  findings.forEach((finding, index) => {
    drawFinding(pen, finding, `${String(offset + index + 1)} of ${String(total)}`);
  });
}

function drawFindings(pen: Pen, report: Report): void {
  if (report.findings.length === 0) {
    return;
  }
  pen.doc.addPage();
  const ordered = [...report.findings].sort(compareFindings);
  const high = ordered.filter((finding) => finding.signal !== "audit");
  const audit = ordered.filter((finding) => finding.signal === "audit");
  write(pen, `${plural(ordered.length, "finding")}. High-signal vulnerabilities are listed before audit hints.`, TEXT.body, { after: 16 });
  drawFindingGroup(pen, "High-signal vulnerabilities", high, 0, ordered.length);
  drawFindingGroup(pen, "Audit and hardening hints", audit, high.length, ordered.length);
}

function drawFooters(pen: Pen, report: Report): void {
  const label = isSample(report)
    ? `AgentGuard Report · ${sourceLabel(report)} · Sample report, fake example data`
    : `AgentGuard Report · ${sourceLabel(report)}`;
  const y = FLOOR + 36;
  const range = pen.doc.bufferedPageRange();
  for (let index = 0; index < range.count; index += 1) {
    pen.doc.switchToPage(range.start + index);
    rule(pen, y - 9);
    marginLine(pen, label, { x: LEFT, y, width: WIDTH - 80 });
    marginLine(pen, `Page ${String(index + 1)} of ${String(range.count)}`, {
      x: LEFT + WIDTH - 80,
      y,
      width: 80,
      align: "right",
    });
  }
}

export async function reportToPdf(report: Report): Promise<Buffer> {
  const fonts = await bundledFonts();
  const sample = isSample(report);
  const doc = new PDFDocument({
    size: [A4.width, A4.height],
    margins: MARGINS,
    bufferPages: true,
    lang: "en-US",
    displayTitle: true,
    info: {
      Title: `AgentGuard Report: ${sourceLabel(report)}${sample ? " (sample, fake example data)" : ""}`,
      Author: "AgentGuard Report",
      Subject: "Static security scan report",
    },
  });
  for (const face of FACES) {
    doc.registerFont(face, fonts[face].data);
  }
  const bytes = readAll(doc);
  const pen = { doc, fonts };
  const gaps = coverageGaps(report);
  drawCover(pen, report);
  drawSummary(pen, report, gaps);
  drawFindings(pen, report);
  drawFooters(pen, report);
  doc.end();
  return bytes;
}

function filenamePart(value: string): string {
  return value
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/\.{2,}/g, ".")
    .slice(0, 96)
    .replace(/^[.-]+|[.-]+$/g, "");
}

export function pdfDownloadFilename(report: Report): string {
  const parts = ["agentguard", filenamePart(report.id), /^\d{4}-\d{2}-\d{2}/.exec(report.scannedAt)?.[0] ?? ""];
  return `${parts.filter((part) => part.length > 0).join("-")}.pdf`;
}

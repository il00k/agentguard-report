import path from "node:path";
import { redactText } from "./redact.ts";
import { numberedLine, readRepoText, readSnippet } from "./snippet.ts";

type EvidenceTarget = {
  path: string;
  startLine: number;
  endLine: number;
  title: string;
  message: string;
  dependencyRefs?: readonly { name: string; version: string }[];
};

type LineRange = { from: number; to: number };

type PackageRef = { name: string; versions: string[] };

const MAX_EVIDENCE_CHARS = 120_000;
const MAX_READ_BYTES = 50 * 1024 * 1024;
const HEAD_LINES = 40;
const FOCUS_LINES = 20;
const BLOCK_BEFORE = 2;
const BLOCK_MIN_AFTER = 4;
const BLOCK_MAX_AFTER = 40;
const GAP = "   …";

const DEPENDENCY_FILES = new Set([
  "pnpm-lock.yaml",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "bun.lock",
  "package.json",
  "go.mod",
  "go.sum",
  "Cargo.lock",
  "Cargo.toml",
  "poetry.lock",
  "uv.lock",
  "pdm.lock",
  "Pipfile.lock",
  "Pipfile",
  "pyproject.toml",
  "Gemfile.lock",
  "gems.locked",
  "composer.lock",
  "composer.json",
  "pom.xml",
  "gradle.lockfile",
  "packages.lock.json",
  "mix.lock",
  "pubspec.lock",
  "Podfile.lock",
  "Package.resolved",
]);

const REQUIREMENTS_FILE = /^requirements.*\.txt$/;
const WORKFLOW_FILE = /(^|\/)\.github\/(workflows\/[^/]+\.ya?ml|actions\/.+)$/;
const WORKFLOW_KEY = /^\s*(-\s+)?(on|permissions|uses)\s*:/;

function evidenceKind(repoPath: string): "dependency" | "workflow" | "code" {
  const base = path.posix.basename(repoPath);
  if (DEPENDENCY_FILES.has(base) || REQUIREMENTS_FILE.test(base)) {
    return "dependency";
  }
  return WORKFLOW_FILE.test(repoPath) ? "workflow" : "code";
}

function tokenPattern(token: string): RegExp {
  const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[^A-Za-z0-9._-])${escaped}($|[^A-Za-z0-9._-])`, "i");
}

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

function blockAround(lines: readonly string[], lineNumber: number): LineRange {
  const indent = indentOf(lines[lineNumber - 1] ?? "");
  let to = lineNumber;
  while (to < lines.length && to - lineNumber < BLOCK_MAX_AFTER) {
    const next = lines[to] ?? "";
    if (next.trim().length === 0 || indentOf(next) <= indent) {
      break;
    }
    to += 1;
  }
  return { from: lineNumber - BLOCK_BEFORE, to: Math.max(to, lineNumber + BLOCK_MIN_AFTER) };
}

function rememberPackage(refs: Map<string, PackageRef>, name: string, version: string | undefined): void {
  const key = name.toLowerCase();
  const existing = refs.get(key);
  if (existing === undefined) {
    refs.set(key, { name, versions: version === undefined ? [] : [version] });
    return;
  }
  if (version !== undefined && !existing.versions.includes(version)) {
    existing.versions.push(version);
  }
}

function packageRefs(target: EvidenceTarget): PackageRef[] {
  const refs = new Map<string, PackageRef>();
  for (const ref of target.dependencyRefs ?? []) {
    rememberPackage(refs, ref.name, ref.version);
  }
  for (const match of target.message.matchAll(/(\S+) (?:(v?\d\S*) )?is flagged as /g)) {
    const name = match[1];
    if (name !== undefined) {
      rememberPackage(refs, name, match[2]);
    }
  }
  const titled = /^([^\s:]+):\s/.exec(target.title)?.[1];
  if (titled !== undefined) {
    rememberPackage(refs, titled, undefined);
  }
  return [...refs.values()];
}

function searchNames(name: string): string[] {
  const names = [name];
  const split = name.lastIndexOf(":");
  if (split > 0 && split < name.length - 1) {
    names.push(name.slice(split + 1));
  }
  return names;
}

function anchorRanges(target: EvidenceTarget): LineRange[] {
  return [
    { from: 1, to: HEAD_LINES },
    { from: target.startLine - FOCUS_LINES, to: target.endLine + FOCUS_LINES },
  ];
}

function dependencyRanges(lines: readonly string[], target: EvidenceTarget): LineRange[] {
  const leads: LineRange[] = [];
  const versioned: LineRange[] = [];
  const named: LineRange[] = [];
  for (const ref of packageRefs(target)) {
    const names = searchNames(ref.name).map((name) => tokenPattern(name));
    const versions = ref.versions.map((version) => tokenPattern(version));
    const blocks: { range: LineRange; versioned: boolean }[] = [];
    lines.forEach((line, index) => {
      if (names.some((name) => name.test(line))) {
        const range = blockAround(lines, index + 1);
        const shown = versions.some((version) => lines.slice(Math.max(0, range.from - 1), range.to).some((item) => version.test(item)));
        blocks.push({ range, versioned: shown });
      }
    });
    const lead = blocks.find((block) => block.versioned) ?? blocks[0];
    if (lead !== undefined) {
      leads.push(lead.range);
    }
    for (const block of blocks) {
      (block.versioned ? versioned : named).push(block.range);
    }
  }
  return [...anchorRanges(target), ...leads, ...versioned, ...named];
}

function workflowRanges(lines: readonly string[], target: EvidenceTarget): LineRange[] {
  const keys = lines.flatMap((line, index) => (WORKFLOW_KEY.test(line) ? [blockAround(lines, index + 1)] : []));
  return [...anchorRanges(target), ...keys, { from: 1, to: lines.length }];
}

function pickLines(lines: readonly string[], ranges: readonly LineRange[]): Set<number> {
  const picked = new Set<number>();
  let used = GAP.length + 1;
  for (const range of ranges) {
    for (let lineNumber = Math.max(1, range.from); lineNumber <= Math.min(lines.length, range.to); lineNumber += 1) {
      if (picked.has(lineNumber)) {
        continue;
      }
      const gap = picked.has(lineNumber - 1) ? 0 : GAP.length + 1;
      const cost = numberedLine(lineNumber, lines[lineNumber - 1] ?? "").length + 1 + gap;
      if (used + cost > MAX_EVIDENCE_CHARS) {
        return picked;
      }
      picked.add(lineNumber);
      used += cost;
    }
  }
  return picked;
}

function renderLines(lines: readonly string[], picked: ReadonlySet<number>): string {
  const rendered: string[] = [];
  let previous = 0;
  for (const lineNumber of [...picked].sort((left, right) => left - right)) {
    if (lineNumber !== previous + 1) {
      rendered.push(GAP);
    }
    rendered.push(numberedLine(lineNumber, lines[lineNumber - 1] ?? ""));
    previous = lineNumber;
  }
  if (previous < lines.length) {
    rendered.push(GAP);
  }
  return rendered.join("\n");
}

export function readChallengeEvidence(repoDir: string, target: EvidenceTarget): string {
  const kind = evidenceKind(target.path);
  if (kind === "code") {
    return readSnippet(repoDir, target.path, target.startLine, target.endLine);
  }
  const file = readRepoText(repoDir, target.path, MAX_READ_BYTES);
  if (!file.ok) {
    return file.note;
  }
  const lines = file.text.split(/\r?\n/);
  const whole = pickLines(lines, [{ from: 1, to: lines.length }]);
  if (whole.size === lines.length) {
    return redactText(renderLines(lines, whole));
  }
  const ranges = kind === "dependency" ? dependencyRanges(lines, target) : workflowRanges(lines, target);
  // Lines are already redacted from the full file. Re-redacting a window must
  // keep SQL continuation visible when the opening quote is outside the slice.
  return redactText(renderLines(lines, pickLines(lines, ranges)));
}

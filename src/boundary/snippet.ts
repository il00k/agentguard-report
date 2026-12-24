import fs from "node:fs";
import path from "node:path";
import { isSecretPath, redactPreservingLines, redactText } from "./redact.ts";

const MAX_LINES = 12;
const MAX_LINE = 240;
const SNIPPET_MAX_BYTES = 1_000_000;

export function toRepoPath(repoDir: string, rawPath: string): string | undefined {
  if (rawPath.includes("\0")) {
    return undefined;
  }
  const root = path.resolve(repoDir);
  const withoutFile = rawPath.startsWith("file://") ? rawPath.slice("file://".length) : rawPath;
  let decoded = withoutFile;
  try {
    decoded = decodeURIComponent(withoutFile);
  } catch {
    decoded = withoutFile;
  }
  const candidate = path.isAbsolute(decoded) ? decoded : path.resolve(root, decoded);
  const relative = path.relative(root, path.normalize(candidate));
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return undefined;
  }
  if (relative === "") {
    return ".";
  }
  return relative.split(path.sep).join("/");
}

export function readRepoText(repoDir: string, repoPath: string, maxBytes: number): { ok: true; text: string } | { ok: false; note: string } {
  if (isSecretPath(repoPath)) {
    return { ok: false, note: "[snippet withheld because this file looks like a secret store]" };
  }
  const root = path.resolve(repoDir);
  let rootReal = root;
  try {
    rootReal = fs.realpathSync(root);
  } catch {
    rootReal = root;
  }
  const absolute = path.resolve(root, repoPath);
  let real = absolute;
  try {
    real = fs.realpathSync(absolute);
  } catch {
    return { ok: false, note: "[snippet unavailable]" };
  }
  const relative = path.relative(rootReal, real);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return { ok: false, note: "[snippet withheld because the path escapes the checkout]" };
  }
  try {
    const stat = fs.lstatSync(real);
    if (!stat.isFile() || stat.size > maxBytes) {
      return { ok: false, note: "[snippet unavailable]" };
    }
    return { ok: true, text: redactPreservingLines(fs.readFileSync(real, "utf8")) };
  } catch {
    return { ok: false, note: "[snippet unavailable]" };
  }
}

export function numberedLine(lineNumber: number, line: string): string {
  const clipped = line.length > MAX_LINE ? `${line.slice(0, MAX_LINE)}…` : line;
  return `${String(lineNumber).padStart(4, " ")}  ${clipped}`;
}

export function readSnippet(repoDir: string, repoPath: string, startLine: number, endLine: number): string {
  const file = readRepoText(repoDir, repoPath, SNIPPET_MAX_BYTES);
  if (!file.ok) {
    return file.note;
  }
  const lines = file.text.split(/\r?\n/);
  const start = Math.max(1, startLine);
  const end = Math.max(start, endLine);
  const from = Math.max(1, start - 2);
  const to = Math.min(lines.length, Math.max(end + 2, from + MAX_LINES - 1));
  const slice = lines.slice(from - 1, Math.min(to, from - 1 + MAX_LINES));
  // The file was already redacted with full quote context. A second pass still
  // masks secrets left by clipping, and continued SQL stays visible because the
  // continuation quote is followed by concatenation.
  return redactText(slice.map((line, index) => numberedLine(from + index, line)).join("\n"));
}

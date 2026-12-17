import fs from "node:fs";
import path from "node:path";
import { isSecretPath, redactText } from "./redact.ts";

const MAX_LINES = 12;
const MAX_LINE = 240;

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

export function readSnippet(repoDir: string, repoPath: string, startLine: number, endLine: number): string {
  if (isSecretPath(repoPath)) {
    return "[snippet withheld because this file looks like a secret store]";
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
    return "[snippet unavailable]";
  }
  const relative = path.relative(rootReal, real);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return "[snippet withheld because the path escapes the checkout]";
  }
  let text: string;
  try {
    const stat = fs.lstatSync(real);
    if (!stat.isFile() || stat.size > 1_000_000) {
      return "[snippet unavailable]";
    }
    text = fs.readFileSync(real, "utf8");
  } catch {
    return "[snippet unavailable]";
  }
  const lines = text.split(/\r?\n/);
  const start = Math.max(1, startLine);
  const end = Math.max(start, endLine);
  const from = Math.max(1, start - 2);
  const to = Math.min(lines.length, Math.max(end + 2, from + MAX_LINES - 1));
  const slice = lines.slice(from - 1, Math.min(to, from - 1 + MAX_LINES));
  const body = slice
    .map((line, index) => {
      const number = String(from + index).padStart(4, " ");
      const clipped = line.length > MAX_LINE ? `${line.slice(0, MAX_LINE)}…` : line;
      return `${number}  ${clipped}`;
    })
    .join("\n");
  return redactText(body);
}

import fs from "node:fs";
import path from "node:path";
import { parseShellcheck } from "./parsers.ts";
import { skipped, type ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";

const MAX_SCRIPTS = 200;

function looksLikeShell(filePath: string): boolean {
  if (filePath.endsWith(".sh") || filePath.endsWith(".bash")) {
    return true;
  }
  try {
    const fd = fs.openSync(filePath, "r");
    const buffer = Buffer.alloc(80);
    const read = fs.readSync(fd, buffer, 0, buffer.length, 0);
    fs.closeSync(fd);
    return buffer.subarray(0, read).toString("utf8").startsWith("#!") && /sh|bash|ksh/.test(buffer.toString("utf8"));
  } catch {
    return false;
  }
}

export function listShellFiles(repoDir: string): string[] {
  const files: string[] = [];
  const walk = (dir: string) => {
    if (files.length >= MAX_SCRIPTS) {
      return;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= MAX_SCRIPTS) {
        return;
      }
      if (entry.name === ".git" || entry.name === "node_modules") {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (entry.isFile() && looksLikeShell(full)) {
        files.push(full);
      }
    }
  };
  walk(repoDir);
  return files;
}

export const shellcheckPlugin: ScannerPlugin = {
  id: "shellcheck",
  scan(context) {
    const files = listShellFiles(context.repoDir);
    if (files.length === 0) {
      return Promise.resolve(skipped("no shell scripts"));
    }
    return runEngine({
      binaryName: "shellcheck",
      versionArgs: ["--version"],
      scanArgs: ["-f", "json", ...files],
      context,
      timeoutMs: 45_000,
      acceptExit: (code) => code === 0 || code === 1,
      parse: (stdout) => parseShellcheck(stdout, context.repoDir),
    });
  },
};

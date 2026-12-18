import fs from "node:fs";
import path from "node:path";
import { parseShellcheck } from "./parsers.ts";
import { skipped, succeeded, type ScannerPlugin } from "./plugin.ts";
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

export function listShellFiles(repoDir: string): { files: string[]; omitted: number } {
  const files: string[] = [];
  let omitted = 0;
  const walk = (dir: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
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
        if (files.length >= MAX_SCRIPTS) {
          omitted += 1;
        } else {
          files.push(full);
        }
      }
    }
  };
  walk(repoDir);
  return { files, omitted };
}

export const shellcheckPlugin: ScannerPlugin = {
  id: "shellcheck",
  async scan(context) {
    const listed = listShellFiles(context.repoDir);
    if (listed.files.length === 0) {
      return skipped(listed.omitted > 0 ? "shell script list was empty" : "no shell scripts");
    }
    const run = await runEngine({
      binaryName: "shellcheck",
      versionArgs: ["--version"],
      scanArgs: ["--norc", "-f", "json", ...listed.files],
      context,
      timeoutMs: 45_000,
      acceptExit: (code) => code === 0 || code === 1,
      parse: (stdout) => parseShellcheck(stdout, context.repoDir),
    });
    if (run.status.state === "ok" && listed.omitted > 0) {
      return succeeded(
        `${run.status.detail}; ${String(listed.omitted)} additional scripts were not scanned`,
        run.status.durationMs,
        run.findings,
      );
    }
    return run;
  },
};

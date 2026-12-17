import fs from "node:fs";
import path from "node:path";
import { parseActionlint } from "./parsers.ts";
import { skipped, type ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";

function workflowFiles(repoDir: string): string[] {
  const workflows = path.join(repoDir, ".github", "workflows");
  if (!fs.existsSync(workflows)) {
    return [];
  }
  return fs
    .readdirSync(workflows)
    .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
    .map((name) => path.join(".github", "workflows", name));
}

export const actionlintPlugin: ScannerPlugin = {
  id: "actionlint",
  scan(context) {
    const files = workflowFiles(context.repoDir);
    if (files.length === 0) {
      return Promise.resolve(skipped("no GitHub Actions workflows"));
    }
    return runEngine({
      binaryName: "actionlint",
      versionArgs: ["-version"],
      // Pass the files. A bare invocation walks up to the git root and misses a nested tree.
      scanArgs: ["-shellcheck=", "-pyflakes=", "-no-color", "-format", "{{json .}}", ...files],
      context,
      timeoutMs: 45_000,
      acceptExit: (code) => code === 0 || code === 1,
      parse: (stdout) => parseActionlint(stdout, context.repoDir),
    });
  },
};

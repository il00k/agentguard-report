import fs from "node:fs";
import path from "node:path";
import { parseActionlint } from "./parsers.ts";
import { failed, skipped, type ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";

export function workflowFiles(repoDir: string): { files: string[]; problem: string | null } {
  const workflows = path.join(repoDir, ".github", "workflows");
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(workflows);
  } catch {
    return { files: [], problem: null };
  }
  if (!stat.isDirectory()) {
    return { files: [], problem: ".github/workflows is not a directory" };
  }
  let names: string[];
  try {
    names = fs.readdirSync(workflows);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "could not read workflows";
    return { files: [], problem: detail };
  }
  return {
    files: names
      .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
      .map((name) => path.join(".github", "workflows", name)),
    problem: null,
  };
}

export const actionlintPlugin: ScannerPlugin = {
  id: "actionlint",
  scan(context) {
    const listed = workflowFiles(context.repoDir);
    if (listed.problem) {
      return Promise.resolve(failed(listed.problem, 0));
    }
    if (listed.files.length === 0) {
      return Promise.resolve(skipped("no GitHub Actions workflows"));
    }
    const configPath = path.join(context.homeDir, "actionlint.yaml");
    fs.writeFileSync(configPath, "{}\n");
    return runEngine({
      binaryName: "actionlint",
      versionArgs: ["-version"],
      // Pass the files. A bare invocation walks up to the git root and misses a nested tree.
      // An explicit config file keeps the repository's actionlint.yaml from disabling rules.
      scanArgs: ["-config-file", configPath, "-shellcheck=", "-pyflakes=", "-no-color", "-format", "{{json .}}", ...listed.files],
      context,
      timeoutMs: 45_000,
      acceptExit: (code) => code === 0 || code === 1,
      parse: (stdout) => parseActionlint(stdout, context.repoDir),
    });
  },
};

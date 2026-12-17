import { parseOpengrep } from "./parsers.ts";
import type { ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";

export const opengrepPlugin: ScannerPlugin = {
  id: "opengrep",
  scan(context) {
    return runEngine({
      binaryName: "opengrep",
      versionArgs: ["--version"],
      scanArgs: [
        "scan",
        "--quiet",
        "--json",
        "--disable-nosem",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        "--config",
        context.rulesDir,
        "--exclude",
        ".git",
        context.repoDir,
      ],
      context,
      timeoutMs: 60_000,
      extraEnv: {
        SEMGREP_SEND_METRICS: "off",
        OPENGREP_SEND_METRICS: "off",
      },
      acceptExit: (code) => code === 0 || code === 1,
      parse: (stdout) => parseOpengrep(stdout, context.repoDir),
    });
  },
};

import { parseCfgaudit } from "./parsers.ts";
import type { ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";

const CLAUDE_VERSION = "2.1.148";

export const cfgauditPlugin: ScannerPlugin = {
  id: "cfgaudit",
  scan(context) {
    return runEngine({
      binaryName: "cfgaudit",
      versionArgs: ["--version"],
      // A repository .cfgaudit.yml can turn rules off. /dev/null is an empty config,
      // and a fixed --claude-version keeps the binary from executing claude on PATH.
      scanArgs: [
        "--config",
        "/dev/null",
        "--claude-version",
        CLAUDE_VERSION,
        "--format",
        "json",
        "--no-color",
        context.repoDir,
      ],
      context,
      timeoutMs: 45_000,
      acceptExit: (code) => code === 0 || code === 1,
      parse: (stdout) => parseCfgaudit(stdout, context.repoDir),
    });
  },
};

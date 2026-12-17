import { parseSarif } from "./parsers.ts";
import { skipped, type ScannerPlugin } from "./plugin.ts";
import { runEngine } from "./run-engine.ts";

export const zizmorPlugin: ScannerPlugin = {
  id: "zizmor",
  async scan(context) {
    const run = await runEngine({
      binaryName: "zizmor",
      versionArgs: ["--version"],
      scanArgs: ["--offline", "--no-ignores", "--format=sarif", "--persona=regular", "--color=never", "."],
      context,
      timeoutMs: 45_000,
      acceptExit: (code) => code === 0,
      parse: (stdout) => parseSarif(stdout, context.repoDir, "zizmor"),
    });
    if (run.status.state === "failed" && /no inputs collected|no audit was performed/i.test(run.status.detail)) {
      return skipped("no GitHub Actions workflows");
    }
    return run;
  },
};

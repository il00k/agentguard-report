import { actionlintPlugin } from "./actionlint.ts";
import { cfgauditPlugin } from "./cfgaudit.ts";
import { opengrepPlugin } from "./opengrep.ts";
import type { ScannerPlugin } from "./plugin.ts";
import { shellcheckPlugin } from "./shellcheck.ts";
import { trivyPlugin } from "./trivy.ts";
import { zizmorPlugin } from "./zizmor.ts";

export function scannerPlugins(): ScannerPlugin[] {
  return [
    cfgauditPlugin,
    zizmorPlugin,
    actionlintPlugin,
    opengrepPlugin,
    trivyPlugin,
    shellcheckPlugin,
  ];
}

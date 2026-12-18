import fs from "node:fs";
import path from "node:path";

export function resolveBinary(name: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (name.length === 0 || name.includes("/") || name.includes("\0")) {
    return undefined;
  }
  const dirs = [env.AGENTGUARD_ENGINES, env.PATH]
    .filter((value): value is string => typeof value === "string" && value.length > 0)
    .join(":")
    .split(":")
    .filter((dir) => dir.length > 0);
  for (const dir of dirs) {
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.realpathSync(candidate);
    } catch {
      continue;
    }
  }
  return undefined;
}

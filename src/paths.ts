import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export function packageRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const parent = path.resolve(here, "..");
  if (fs.existsSync(path.join(parent, "package.json"))) {
    return parent;
  }
  return path.resolve(here, "../..");
}

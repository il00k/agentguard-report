import fs from "node:fs";
import path from "node:path";

export class TreeRejected extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TreeRejected";
  }
}

export function assertTreeSafe(root: string, limits: { maxFiles: number; maxBytes: number }): void {
  const resolvedRoot = fs.realpathSync(root);
  let files = 0;
  let bytes = 0;
  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === ".git") {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        let target: string;
        try {
          target = fs.realpathSync(full);
        } catch {
          continue;
        }
        const relative = path.relative(resolvedRoot, target);
        if (relative.startsWith("..") || path.isAbsolute(relative)) {
          throw new TreeRejected("The checkout contains a symlink that points outside the repository.");
        }
        continue;
      }
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) {
        continue;
      }
      files += 1;
      bytes += fs.statSync(full).size;
      if (files > limits.maxFiles || bytes > limits.maxBytes) {
        throw new TreeRejected("The repository is larger than the scan limit.");
      }
    }
  };
  walk(resolvedRoot);
}

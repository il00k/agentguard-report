import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const TEMPLATE_NAME = "package-lock.template.json";

export async function materializePlantedFixture(repoRoot: string): Promise<{
  dir: string;
  cleanup: () => Promise<void>;
}> {
  const source = path.join(repoRoot, "fixtures", "planted-agent");
  const parent = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-fixture-"));
  const dir = path.join(parent, "planted-agent");
  await fs.cp(source, dir, { recursive: true });
  await fs.rename(path.join(dir, TEMPLATE_NAME), path.join(dir, "package-lock.json"));
  return {
    dir,
    cleanup: async () => {
      await fs.rm(parent, { recursive: true, force: true });
    },
  };
}

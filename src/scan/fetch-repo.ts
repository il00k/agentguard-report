import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { buildCloneArgs, type PublicRepo } from "../boundary/github-url.ts";
import { runIsolated } from "../process/run-isolated.ts";
import { resolveBinary } from "../process/which.ts";
import { assertTreeSafe, TreeRejected } from "./tree.ts";

export class FetchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FetchError";
  }
}

const LIMITS = { maxFiles: 8_000, maxBytes: 50 * 1024 * 1024 };

export async function fetchPublicRepo(repo: PublicRepo, signal?: AbortSignal): Promise<{
  repoDir: string;
  commitSha: string | null;
  cleanup: () => Promise<void>;
}> {
  const git = resolveBinary("git");
  if (git === undefined) {
    throw new FetchError("git is not installed on this server.");
  }
  const parent = await fs.mkdtemp(path.join(os.tmpdir(), "agentguard-repo-"));
  const repoDir = path.join(parent, "repo");
  const homeDir = path.join(parent, "home");
  await fs.mkdir(homeDir);
  const cleanup = async () => {
    await fs.rm(parent, { recursive: true, force: true });
  };
  const cloned = await runIsolated({
    command: git,
    args: buildCloneArgs(repo, repoDir),
    cwd: parent,
    homeDir,
    timeoutMs: 45_000,
    maxOutputBytes: 200_000,
    extraEnv: {
      GIT_TERMINAL_PROMPT: "0",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_COUNT: "0",
      GCM_INTERACTIVE: "never",
    },
    signal,
  });
  if (!cloned.ok || cloned.exitCode !== 0) {
    await cleanup();
    throw new FetchError("That repository is not a public GitHub repo this server can clone read-only.");
  }
  try {
    assertTreeSafe(repoDir, LIMITS);
  } catch (error) {
    await cleanup();
    if (error instanceof TreeRejected) {
      throw new FetchError(error.message);
    }
    throw new FetchError("The checkout could not be read.");
  }
  const rev = await runIsolated({
    command: git,
    args: ["-C", repoDir, "rev-parse", "HEAD"],
    cwd: parent,
    homeDir,
    timeoutMs: 8_000,
    maxOutputBytes: 10_000,
    extraEnv: {
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_COUNT: "0",
    },
    signal,
  });
  const commitSha = rev.ok && rev.exitCode === 0 ? rev.stdout.trim() : null;
  return { repoDir, commitSha: commitSha && /^[0-9a-f]{40}$/.test(commitSha) ? commitSha : null, cleanup };
}

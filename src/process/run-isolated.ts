import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export type IsolatedRequest = {
  command: string;
  args: string[];
  cwd: string;
  timeoutMs: number;
  maxOutputBytes: number;
  homeDir: string;
  extraEnv?: Record<string, string>;
  signal?: AbortSignal;
};

export type IsolatedResult =
  | {
      ok: true;
      exitCode: number;
      stdout: string;
      stderr: string;
      durationMs: number;
    }
  | {
      ok: false;
      reason: "timeout" | "spawn" | "output-limit" | "refused" | "aborted";
      detail: string;
      stdout: string;
      stderr: string;
      durationMs: number;
    };

const EXTRA_KEYS = new Set([
  "SEMGREP_SEND_METRICS",
  "OPENGREP_SEND_METRICS",
  "TRIVY_CACHE_DIR",
  "GIT_TERMINAL_PROMPT",
  "GIT_CONFIG_NOSYSTEM",
  "GIT_CONFIG_GLOBAL",
  "GIT_CONFIG_COUNT",
  "GCM_INTERACTIVE",
]);

function safeExtra(extra: Record<string, string> | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!extra) {
    return result;
  }
  for (const [key, value] of Object.entries(extra)) {
    if (EXTRA_KEYS.has(key) && !value.includes("\0") && !value.includes("\n")) {
      result[key] = value;
    }
  }
  return result;
}

function toolEnv(request: IsolatedRequest): NodeJS.ProcessEnv {
  const pathValue = ["/usr/local/bin", "/usr/bin", "/bin", path.dirname(request.command)].join(":");
  return {
    PATH: pathValue,
    HOME: request.homeDir,
    TMPDIR: request.homeDir,
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    ...safeExtra(request.extraEnv),
  };
}

export function assertOutsideRepo(command: string, repoDir: string | undefined): string | undefined {
  if (!path.isAbsolute(command) || command.includes("\0")) {
    return "tool path must be absolute";
  }
  let resolved: string;
  try {
    resolved = fs.realpathSync(command);
  } catch {
    return "tool path does not exist";
  }
  if (repoDir !== undefined) {
    const root = fs.realpathSync(repoDir);
    if (resolved === root || resolved.startsWith(`${root}${path.sep}`)) {
      return "refusing to execute a file inside the repository";
    }
  }
  return undefined;
}

const tracked = new Set<number>();

export function trackChild(pid: number): void {
  tracked.add(pid);
}

export function untrackChild(pid: number): void {
  tracked.delete(pid);
}

export function stopTrackedChildren(): void {
  for (const pid of tracked) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // The process already exited.
      }
    }
  }
  tracked.clear();
}

export function runIsolated(request: IsolatedRequest, repoDir?: string): Promise<IsolatedResult> {
  const refused = assertOutsideRepo(request.command, repoDir);
  if (refused !== undefined) {
    return Promise.resolve({
      ok: false,
      reason: "refused",
      detail: refused,
      stdout: "",
      stderr: "",
      durationMs: 0,
    });
  }
  if (request.signal?.aborted) {
    return Promise.resolve({
      ok: false,
      reason: "aborted",
      detail: "stopped because the scan was canceled",
      stdout: "",
      stderr: "",
      durationMs: 0,
    });
  }
  const started = Date.now();
  return new Promise((resolve) => {
    const usePrlimit = process.platform === "linux" && fs.existsSync("/usr/bin/prlimit");
    const bin = usePrlimit ? "/usr/bin/prlimit" : request.command;
    // RLIMIT_AS breaks Go scanners that reserve a large virtual map. RLIMIT_NPROC
    // counts every thread of this user, so the cap stays above a normal dev session.
    const args = usePrlimit
      ? ["--cpu=180", "--nproc=4096", "--nofile=1024", "--", request.command, ...request.args]
      : request.args;
    const child = spawn(bin, args, {
      cwd: request.cwd,
      env: toolEnv(request),
      shell: false,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (child.pid !== undefined) {
      trackChild(child.pid);
    }
    let stdout = "";
    let stderr = "";
    let settled = false;
    let overflow = false;

    const finish = (result: IsolatedResult) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", onAbort);
      resolve(result);
    };

    const killGroup = () => {
      if (child.pid !== undefined) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          child.kill("SIGKILL");
        }
      }
    };

    const timer = setTimeout(() => {
      killGroup();
      finish({
        ok: false,
        reason: "timeout",
        detail: `stopped after ${String(request.timeoutMs)}ms`,
        stdout,
        stderr,
        durationMs: Date.now() - started,
      });
    }, request.timeoutMs);

    const onAbort = () => {
      killGroup();
      finish({
        ok: false,
        reason: "aborted",
        detail: "stopped because the scan was canceled",
        stdout,
        stderr,
        durationMs: Date.now() - started,
      });
    };
    request.signal?.addEventListener("abort", onAbort);
    if (request.signal?.aborted) {
      onAbort();
    }

    const take = (current: string, chunk: Buffer): string => {
      if (current.length >= request.maxOutputBytes) {
        overflow = true;
        killGroup();
        return current;
      }
      const next = current + chunk.toString("utf8");
      if (next.length > request.maxOutputBytes) {
        overflow = true;
        killGroup();
        return next.slice(0, request.maxOutputBytes);
      }
      return next;
    };

    child.stdout?.on("data", (chunk: Buffer) => {
      stdout = take(stdout, chunk);
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr = take(stderr, chunk);
    });
    child.on("error", (error) => {
      finish({
        ok: false,
        reason: "spawn",
        detail: error.message,
        stdout,
        stderr,
        durationMs: Date.now() - started,
      });
    });
    child.on("close", (code) => {
      if (child.pid !== undefined) {
        untrackChild(child.pid);
      }
      if (overflow) {
        finish({
          ok: false,
          reason: "output-limit",
          detail: "tool output exceeded the limit",
          stdout,
          stderr,
          durationMs: Date.now() - started,
        });
        return;
      }
      finish({
        ok: true,
        exitCode: code ?? 1,
        stdout,
        stderr,
        durationMs: Date.now() - started,
      });
    });
  });
}

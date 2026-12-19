import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isRecord } from "../boundary/json.ts";
import { trackChild, untrackChild } from "../process/run-isolated.ts";
import { grokCliEnabled, selfHosted } from "./deployment.ts";

export const GROK_CLI_MAX_OUTPUT_BYTES = 512 * 1024;

export const GROK_CLI_PROMPT_FILE = "prompt.txt";

export const GROK_CLI_ARGS_SUFFIX = [
  "--output-format",
  "json",
  "--max-turns",
  "1",
  "--permission-mode",
  "dontAsk",
  "--no-memory",
  "--no-subagents",
  "--disable-web-search",
  "--sandbox",
  "enabled",
  "--no-auto-update",
] as const;

const BLOCKED_ENV = [
  "XAI_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "SENTRY_DSN",
  "AGENTGUARD_XAI_KEY",
] as const;

export type GrokCliResult =
  | { ok: true; text: string }
  | { ok: false; reason: "disabled" | "unavailable" | "unauthenticated" | "timeout" | "failed" | "malformed" };

export type GrokCliClient = {
  status(): { enabled: boolean; available: boolean; authenticated: boolean };
  complete(prompt: string, timeoutMs: number, signal?: AbortSignal): Promise<GrokCliResult>;
};

export type GrokCliSpawn = {
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
  maxOutputBytes: number;
  signal?: AbortSignal;
};

export type GrokCliSpawner = (request: GrokCliSpawn) => Promise<{
  ok: boolean;
  stdout: string;
  stderr: string;
  timedOut?: boolean;
}>;

function readableNonEmpty(filePath: string): boolean {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size <= 0) {
      return false;
    }
    fs.accessSync(filePath, fs.constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

export function grokUserHome(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const grokHome = env.GROK_HOME?.trim();
  if (grokHome && grokHome.length > 0 && !grokHome.includes("\0")) {
    return grokHome.endsWith(`${path.sep}.grok`) || grokHome.endsWith("/.grok")
      ? path.dirname(grokHome)
      : grokHome;
  }
  const home = env.HOME?.trim();
  return home && home.length > 0 && !home.includes("\0") ? home : undefined;
}

export function grokAuthPath(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const grokHome = env.GROK_HOME?.trim();
  if (grokHome && grokHome.length > 0 && !grokHome.includes("\0")) {
    const official = path.join(grokHome, "auth.json");
    const nested = path.join(grokHome, ".grok", "auth.json");
    return readableNonEmpty(official) ? official : nested;
  }
  const home = env.HOME?.trim();
  if (!home || home.includes("\0")) {
    return undefined;
  }
  return path.join(home, ".grok", "auth.json");
}

export function grokCliAuthenticated(env: NodeJS.ProcessEnv = process.env): boolean {
  const authPath = grokAuthPath(env);
  return authPath !== undefined && readableNonEmpty(authPath);
}

function isSafeBinName(value: string): boolean {
  return value.length > 0 && !value.includes("\0") && !value.includes("/") && !value.includes("\\");
}

function isSafeAbsoluteBin(value: string): boolean {
  return path.isAbsolute(value) && !value.includes("\0") && !value.split(path.sep).includes("..");
}

export function resolveGrokCliBin(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const configured = env.AGENTGUARD_GROK_CLI_BIN?.trim();
  const requested = configured && configured.length > 0 ? configured : "grok";
  if (requested.includes("\0")) {
    return undefined;
  }
  if (requested.includes("/") || requested.includes("\\") || path.isAbsolute(requested)) {
    if (!isSafeAbsoluteBin(requested)) {
      return undefined;
    }
    try {
      fs.accessSync(requested, fs.constants.X_OK);
      return fs.realpathSync(requested);
    } catch {
      return undefined;
    }
  }
  if (!isSafeBinName(requested)) {
    return undefined;
  }
  const dirs = (env.PATH ?? "")
    .split(path.delimiter)
    .filter((dir) => dir.length > 0);
  for (const dir of dirs) {
    const candidate = path.join(dir, requested);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.realpathSync(candidate);
    } catch {
      continue;
    }
  }
  return undefined;
}

export function grokCliChildEnv(env: NodeJS.ProcessEnv = process.env, bin?: string): NodeJS.ProcessEnv {
  const home = grokUserHome(env) ?? os.tmpdir();
  const pathParts = [
    bin ? path.dirname(bin) : undefined,
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
  ].filter((value): value is string => typeof value === "string" && value.length > 0);
  const child: NodeJS.ProcessEnv = {
    HOME: home,
    PATH: pathParts.join(path.delimiter),
    LANG: env.LANG && env.LANG.trim().length > 0 ? env.LANG : "C.UTF-8",
    LC_ALL: env.LC_ALL && env.LC_ALL.trim().length > 0 ? env.LC_ALL : "C.UTF-8",
  };
  const grokHome = env.GROK_HOME?.trim();
  if (grokHome && grokHome.length > 0 && !grokHome.includes("\0")) {
    child.GROK_HOME = grokHome;
  }
  for (const name of BLOCKED_ENV) {
    delete child[name];
  }
  return child;
}

export function grokCliArgs(promptFile: string = GROK_CLI_PROMPT_FILE): string[] {
  return ["--prompt-file", promptFile, ...GROK_CLI_ARGS_SUFFIX];
}

function extractJsonValue(text: string): unknown {
  const trimmed = text.trim().replace(/^```(?:json)?/i, "").replace(/```$/i, "").trim();
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    // Fall through to a search for a JSON object or array inside stray prose.
  }
  const start = trimmed.search(/[[{]/);
  if (start < 0) {
    return undefined;
  }
  const opener = trimmed[start];
  const closer = opener === "{" ? "}" : "]";
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < trimmed.length; index += 1) {
    const char = trimmed[index];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (char === "\\") {
        escaped = true;
      } else if (char === "\"") {
        inString = false;
      }
      continue;
    }
    if (char === "\"") {
      inString = true;
      continue;
    }
    if (char === opener) {
      depth += 1;
    } else if (char === closer) {
      depth -= 1;
      if (depth === 0) {
        try {
          return JSON.parse(trimmed.slice(start, index + 1)) as unknown;
        } catch {
          return undefined;
        }
      }
    }
  }
  return undefined;
}

export function textFromGrokCliStdout(stdout: string): string | undefined {
  const envelope = extractJsonValue(stdout);
  if (!isRecord(envelope)) {
    return undefined;
  }
  if (envelope.is_error === true) {
    return undefined;
  }
  if (typeof envelope.result === "string" && envelope.result.trim().length > 0) {
    return envelope.result;
  }
  if (typeof envelope.text === "string" && envelope.text.trim().length > 0) {
    return envelope.text;
  }
  return undefined;
}

export function jsonFromGrokCliText(text: string): unknown {
  return extractJsonValue(text);
}

async function defaultSpawn(request: GrokCliSpawn): Promise<{
  ok: boolean;
  stdout: string;
  stderr: string;
  timedOut?: boolean;
}> {
  return new Promise((resolve) => {
    const child = spawn(request.command, request.args, {
      cwd: request.cwd,
      env: request.env,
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

    const finish = (result: { ok: boolean; stdout: string; stderr: string; timedOut?: boolean }) => {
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
      finish({ ok: false, stdout, stderr, timedOut: true });
    }, request.timeoutMs);

    const onAbort = () => {
      killGroup();
      finish({ ok: false, stdout, stderr, timedOut: true });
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
    child.on("error", () => {
      if (child.pid !== undefined) {
        untrackChild(child.pid);
      }
      finish({ ok: false, stdout, stderr });
    });
    child.on("close", (code) => {
      if (child.pid !== undefined) {
        untrackChild(child.pid);
      }
      if (overflow) {
        finish({ ok: false, stdout, stderr });
        return;
      }
      finish({ ok: code === 0, stdout, stderr });
    });
  });
}

export function createGrokCli(
  env: NodeJS.ProcessEnv = process.env,
  spawnImpl: GrokCliSpawner = defaultSpawn,
): GrokCliClient {
  return {
    status() {
      const enabled = grokCliEnabled(env);
      if (!enabled) {
        return { enabled: false, available: false, authenticated: false };
      }
      return {
        enabled: true,
        available: resolveGrokCliBin(env) !== undefined,
        authenticated: grokCliAuthenticated(env),
      };
    },
    async complete(prompt, timeoutMs, signal) {
      if (!grokCliEnabled(env) || env.AGENTGUARD_DISABLE_GROK === "1") {
        return { ok: false, reason: "disabled" };
      }
      const bin = resolveGrokCliBin(env);
      if (bin === undefined) {
        return { ok: false, reason: "unavailable" };
      }
      if (!grokCliAuthenticated(env)) {
        return { ok: false, reason: "unauthenticated" };
      }
      const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-cli-"));
      try {
        const promptFile = path.join(cwd, GROK_CLI_PROMPT_FILE);
        fs.writeFileSync(promptFile, prompt, { encoding: "utf8", mode: 0o600 });
        const spawned = await spawnImpl({
          command: bin,
          args: grokCliArgs(GROK_CLI_PROMPT_FILE),
          cwd,
          env: grokCliChildEnv(env, bin),
          timeoutMs,
          maxOutputBytes: GROK_CLI_MAX_OUTPUT_BYTES,
          signal,
        });
        if (spawned.timedOut) {
          return { ok: false, reason: "timeout" };
        }
        if (!spawned.ok) {
          return { ok: false, reason: "failed" };
        }
        const text = textFromGrokCliStdout(spawned.stdout);
        if (text === undefined) {
          return { ok: false, reason: "malformed" };
        }
        return { ok: true, text };
      } finally {
        fs.rmSync(cwd, { recursive: true, force: true });
      }
    },
  };
}

export function grokCliHealth(
  env: NodeJS.ProcessEnv = process.env,
  client: GrokCliClient = createGrokCli(env),
): { enabled: boolean; available?: boolean; authenticated?: boolean } {
  if (!selfHosted(env)) {
    return { enabled: false };
  }
  const status = client.status();
  return {
    enabled: status.enabled,
    available: status.available,
    authenticated: status.authenticated,
  };
}

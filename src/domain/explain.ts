import { redactText } from "../boundary/redact.ts";
import { scrubText, type GrokUse } from "./byok.ts";
import { grokCliEnabled } from "./deployment.ts";
import { createGrokCli, jsonFromGrokCliText, type GrokCliClient } from "./grok-cli.ts";
import type { Explanation, OwaspTags, Severity } from "./model.ts";
import { DEFAULT_GROK_MODEL, resolveGrokModel } from "./models.ts";

export type ExplainInput = {
  id: string;
  title: string;
  message: string;
  path: string;
  startLine: number;
  severity: Severity;
  rules: string[];
  owasp: OwaspTags;
  fixHint: string;
  snippet: string;
};

const FIX_BY_TOP10: Record<string, string> = {
  "A01:2021": "Remove the broad permission. Name the exact command, path, or role that is required.",
  "A02:2021": "Delete the committed secret, rotate it, and read it from the environment outside the repository.",
  "A03:2021": "Stop passing constructed strings to a shell, eval, or exec. Use a fixed command and separate arguments.",
  "A04:2021": "Keep untrusted text out of instruction files and system prompts.",
  "A05:2021": "Turn the setting back to the tool's secure default and commit that configuration.",
  "A06:2021": "Upgrade the package to a version that contains the fix, then refresh the lockfile.",
  "A07:2021": "Remove embedded credentials and require a short-lived authenticated identity.",
  "A08:2021": "Pin the dependency or action by digest, and run code that is already in the repository.",
  "A09:2021": "Add an audit log for the privileged action and alert on it.",
  "A10:2021": "Allow only HTTPS URLs on hosts you listed. Refuse loopback, link-local, and raw IP addresses.",
};

function fixFor(input: ExplainInput): string {
  if (input.fixHint.trim().length > 0) {
    return input.fixHint.trim();
  }
  const primary = input.owasp.top10[0];
  const prefix = /^A\d{2}:2021/.exec(primary)?.[0];
  if (prefix !== undefined && FIX_BY_TOP10[prefix] !== undefined) {
    return FIX_BY_TOP10[prefix];
  }
  return "Change the flagged line so the dangerous default is no longer present, then scan again.";
}

export function fallbackExplanation(input: ExplainInput): Explanation {
  const line = input.startLine > 0 ? String(input.startLine) : "1";
  const impact = [
    input.message,
    `This is in ${input.path} at line ${line}.`,
    `It maps to ${[input.owasp.top10[0], ...input.owasp.llm, ...input.owasp.mcp].join(", ")}.`,
  ].join(" ");
  return {
    source: "fallback",
    impact,
    fix: fixFor(input),
  };
}

type ModelItem = { id?: unknown; impact?: unknown; fix?: unknown };

function itemsFromModel(payload: unknown): ModelItem[] {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return [];
  }
  const items = (payload as Record<string, unknown>).items;
  return Array.isArray(items) ? items.filter((item): item is ModelItem => typeof item === "object" && item !== null) : [];
}

export function explanationsFromModel(text: string, inputs: ExplainInput[], tolerant = false): Map<string, Explanation> {
  const stripped = text.trim().replace(/^```(?:json)?/i, "").replace(/```$/, "").trim();
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripped) as unknown;
  } catch {
    parsed = tolerant ? jsonFromGrokCliText(text) : undefined;
    if (parsed === undefined) {
      return new Map();
    }
  }
  const byId = new Map<string, Explanation>();
  const known = new Set(inputs.map((input) => input.id));
  for (const item of itemsFromModel(parsed)) {
    if (typeof item.id !== "string" || !known.has(item.id)) {
      continue;
    }
    if (typeof item.impact !== "string" || typeof item.fix !== "string") {
      continue;
    }
    const impact = redactText(item.impact).trim();
    const fix = redactText(item.fix).trim();
    if (impact.length === 0 || fix.length === 0) {
      continue;
    }
    byId.set(item.id, { source: "grok", impact, fix });
  }
  return byId;
}

function alreadyRedactedSnippet(snippet: string): boolean {
  return snippet.split("\n").every((line) => line.length === 0 || /^\s*\d+\s\s/.test(line));
}

function modelBody(inputs: ExplainInput[], model: string): string {
  const findings = inputs.map((input) => ({
    id: input.id,
    severity: input.severity,
    path: input.path,
    line: input.startLine,
    rules: input.rules,
    title: input.title,
    message: redactText(input.message).slice(0, 500),
    owasp: input.owasp,
    snippet: alreadyRedactedSnippet(input.snippet) ? input.snippet.slice(0, 400) : redactText(input.snippet).slice(0, 400),
    fixHint: input.fixHint.slice(0, 300),
  }));
  return JSON.stringify({
    model,
    temperature: 0,
    response_format: { type: "json_object" },
    messages: [
      {
        role: "system",
        content:
          "You explain static-analysis findings for a developer who has not opened the repository. " +
          "Return JSON only, shaped as {\"items\":[{\"id\":\"...\",\"impact\":\"...\",\"fix\":\"...\"}]}. " +
          "impact is plain English, names the file path and line, names the OWASP categories that apply, and describes the effect of opening or running the repo. " +
          "fix is a concrete edit. Do not include exploit steps, payloads, or commands that attack a system.",
      },
      { role: "user", content: JSON.stringify({ findings }) },
    ],
  });
}

export type ExplainOptions = {
  byok?: boolean;
  apiKey?: string;
  maxFindings?: number;
  timeoutMs?: number;
  maxCalls?: number;
  signal?: AbortSignal;
  model?: string;
  grokCli?: GrokCliClient;
};

export type ExplainOutcome = {
  byId: Map<string, Explanation>;
  use: GrokUse;
};

type GrokFailure = "rejected" | "rate-limited" | "unavailable" | "capped";

const SERVER_MAX_FINDINGS = 30;
const SERVER_LLM_TIMEOUT_MS = 25_000;

function failureForStatus(status: number): GrokFailure {
  if (status === 401 || status === 403) {
    return "rejected";
  }
  if (status === 429) {
    return "rate-limited";
  }
  return "unavailable";
}

function contentFromBody(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null) {
    return undefined;
  }
  const choices = (body as Record<string, unknown>).choices;
  const first = Array.isArray(choices) ? choices[0] : undefined;
  if (typeof first !== "object" || first === null) {
    return undefined;
  }
  const message = (first as Record<string, unknown>).message;
  if (typeof message !== "object" || message === null) {
    return undefined;
  }
  const content = (message as Record<string, unknown>).content;
  return typeof content === "string" ? content : undefined;
}

async function grokExplain(
  inputs: ExplainInput[],
  apiKey: string,
  model: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<{ map: Map<string, Explanation>; failure?: GrokFailure }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const abortFromParent = () => controller.abort();
  signal?.addEventListener("abort", abortFromParent, { once: true });
  try {
    if (signal?.aborted) {
      return { map: new Map(), failure: "capped" };
    }
    const response = await fetchImpl("https://api.x.ai/v1/chat/completions", {
      method: "POST",
      headers: {
        authorization: `Bearer ${apiKey}`,
        "content-type": "application/json",
      },
      body: modelBody(inputs, model),
      signal: controller.signal,
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return { map: new Map(), failure: failureForStatus(response.status) };
    }
    const raw = await response.text();
    const safe = scrubText(raw, apiKey);
    let body: unknown;
    try {
      body = JSON.parse(safe) as unknown;
    } catch {
      return { map: new Map(), failure: "unavailable" };
    }
    const content = contentFromBody(body);
    return { map: typeof content === "string" ? explanationsFromModel(scrubText(content, apiKey), inputs) : new Map() };
  } catch {
    return { map: new Map(), failure: signal?.aborted ? "capped" : "unavailable" };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abortFromParent);
  }
}

function explainCliPrompt(inputs: ExplainInput[]): string {
  const findings = inputs.map((input) => ({
    id: input.id,
    severity: input.severity,
    path: input.path,
    line: input.startLine,
    rules: input.rules,
    title: input.title,
    message: redactText(input.message).slice(0, 500),
    owasp: input.owasp,
    snippet: alreadyRedactedSnippet(input.snippet) ? input.snippet.slice(0, 400) : redactText(input.snippet).slice(0, 400),
    fixHint: input.fixHint.slice(0, 300),
  }));
  return [
    "You explain static-analysis findings for a developer who has not opened the repository.",
    "Return ONLY a single strict JSON object with no markdown fences, shaped as {\"items\":[{\"id\":\"...\",\"impact\":\"...\",\"fix\":\"...\"}]}.",
    "impact is plain English, names the file path and line, names the OWASP categories that apply, and describes the effect of opening or running the repo.",
    "fix is a concrete edit. Do not include exploit steps, payloads, or commands that attack a system.",
    JSON.stringify({ findings }),
  ].join(" ");
}

async function grokCliExplain(
  inputs: ExplainInput[],
  client: GrokCliClient,
  timeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<Map<string, Explanation>> {
  const completed = await client.complete(explainCliPrompt(inputs), timeoutMs, signal);
  if (!completed.ok) {
    return new Map();
  }
  return explanationsFromModel(completed.text, inputs, true);
}

function seal(explanation: Explanation, secret: string | undefined): Explanation {
  return {
    source: explanation.source,
    impact: scrubText(explanation.impact, secret),
    fix: scrubText(explanation.fix, secret),
  };
}

export async function explainFindings(
  inputs: ExplainInput[],
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl: typeof fetch = fetch,
  options: ExplainOptions = {},
): Promise<ExplainOutcome> {
  const result = new Map<string, Explanation>();
  const byok = options.byok === true;
  const disabled = env.AGENTGUARD_DISABLE_GROK === "1";
  const serverKey = disabled ? undefined : env.XAI_API_KEY?.trim();
  const visitorKey = options.apiKey?.trim();
  const apiKey = byok ? visitorKey : serverKey;
  const secret = apiKey && apiKey.length > 0 ? apiKey : undefined;
  const model = resolveGrokModel(
    options.model && options.model.trim().length > 0
      ? options.model.trim()
      : env.XAI_MODEL && env.XAI_MODEL.trim().length > 0
        ? env.XAI_MODEL.trim()
        : DEFAULT_GROK_MODEL,
  );
  const maxFindings = options.maxFindings ?? SERVER_MAX_FINDINGS;
  const timeoutMs = options.timeoutMs ?? SERVER_LLM_TIMEOUT_MS;
  const maxCalls = options.maxCalls ?? 1;
  const ranked = [...inputs].sort((left, right) => left.id < right.id ? -1 : 1);
  const grokInputs = secret ? ranked.slice(0, maxFindings) : [];
  let failure: GrokFailure | undefined;
  let usedCli = false;
  if (byok && !secret) {
    failure = "capped";
  } else if (grokInputs.length > 0 && maxCalls < 1) {
    failure = "capped";
  } else if (grokInputs.length > 0 && secret) {
    const grok = await grokExplain(grokInputs, secret, model, fetchImpl, timeoutMs, options.signal);
    failure = grok.failure ?? (grok.map.size === 0 ? "unavailable" : undefined);
    for (const [id, explanation] of grok.map) {
      result.set(id, seal(explanation, secret));
    }
  } else if (!byok && !secret && grokCliEnabled(env) && !disabled && maxCalls >= 1) {
    const cliInputs = ranked.slice(0, maxFindings);
    if (cliInputs.length > 0) {
      const client = options.grokCli ?? createGrokCli(env);
      const mapped = await grokCliExplain(cliInputs, client, timeoutMs, options.signal);
      usedCli = mapped.size > 0;
      for (const [id, explanation] of mapped) {
        result.set(id, seal(explanation, undefined));
      }
    }
  }
  for (const input of inputs) {
    const existing = result.get(input.id);
    result.set(input.id, existing ?? seal(fallbackExplanation(input), secret));
  }
  if (byok) {
    return { byId: result, use: { mode: "byok", outcome: failure ?? "ok" } };
  }
  if (usedCli) {
    return { byId: result, use: { mode: "cli" } };
  }
  if (!secret) {
    return { byId: result, use: { mode: "fallback" } };
  }
  return { byId: result, use: { mode: "server" } };
}

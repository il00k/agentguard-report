import { redactText } from "../boundary/redact.ts";
import type { Explanation, OwaspTags, Severity } from "./model.ts";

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
    `It maps to ${input.owasp.top10[0]}, ${input.owasp.llm[0]}, and ${input.owasp.mcp[0]}.`,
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

export function explanationsFromModel(text: string, inputs: ExplainInput[]): Map<string, Explanation> {
  const stripped = text.trim().replace(/^```(?:json)?/i, "").replace(/```$/, "").trim();
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripped) as unknown;
  } catch {
    return new Map();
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
    snippet: redactText(input.snippet).slice(0, 400),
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
          "impact is plain English, names the file path and line, names the three OWASP categories, and describes the effect of opening or running the repo. " +
          "fix is a concrete edit. Do not include exploit steps, payloads, or commands that attack a system.",
      },
      { role: "user", content: JSON.stringify({ findings }) },
    ],
  });
}

async function grokExplain(
  inputs: ExplainInput[],
  apiKey: string,
  model: string,
  fetchImpl: typeof fetch,
): Promise<Map<string, Explanation>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);
  try {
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
      return new Map();
    }
    const body = (await response.json()) as unknown;
    if (typeof body !== "object" || body === null) {
      return new Map();
    }
    const choices = (body as Record<string, unknown>).choices;
    const first = Array.isArray(choices) ? choices[0] : undefined;
    if (typeof first !== "object" || first === null) {
      return new Map();
    }
    const message = (first as Record<string, unknown>).message;
    if (typeof message !== "object" || message === null) {
      return new Map();
    }
    const content = (message as Record<string, unknown>).content;
    return typeof content === "string" ? explanationsFromModel(content, inputs) : new Map();
  } catch {
    return new Map();
  } finally {
    clearTimeout(timer);
  }
}

export async function explainFindings(
  inputs: ExplainInput[],
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl: typeof fetch = fetch,
): Promise<Map<string, Explanation>> {
  const result = new Map<string, Explanation>();
  const apiKey = env.XAI_API_KEY;
  const disabled = env.AGENTGUARD_DISABLE_GROK === "1";
  const model = env.XAI_MODEL && env.XAI_MODEL.trim().length > 0 ? env.XAI_MODEL.trim() : "grok-4-fast";
  const ranked = [...inputs].sort((left, right) => left.id < right.id ? -1 : 1);
  const grokInputs = !disabled && apiKey && apiKey.trim().length > 0 ? ranked.slice(0, 30) : [];
  const grok = grokInputs.length > 0 ? await grokExplain(grokInputs, apiKey ?? "", model, fetchImpl) : new Map<string, Explanation>();
  for (const input of inputs) {
    result.set(input.id, grok.get(input.id) ?? fallbackExplanation(input));
  }
  return result;
}

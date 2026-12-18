declare const xaiKeyBrand: unique symbol;

export type XaiApiKey = string & { readonly [xaiKeyBrand]: "XaiApiKey" };

export const BYOK_HEADER = "x-agentguard-xai-key";

export const BYOK_CAPS = {
  runTimeoutMs: 120_000,
  llmTimeoutMs: 20_000,
  maxFindings: 8,
  maxLlmCalls: 1,
  maxRunsPerIp: 4,
  ipWindowMs: 60 * 60 * 1000,
  minKeyLength: 20,
  maxKeyLength: 200,
} as const;

export type ByokCaps = typeof BYOK_CAPS;

const KEY_PATTERN = /^[A-Za-z0-9_-]+$/;

const SECRET_NAMES = new Set([
  "apikey",
  "api_key",
  "api-key",
  "xaiapikey",
  "xai_api_key",
  "xai-api-key",
  "xai_key",
  "token",
  "key",
  "x-agentguard-xai-key",
]);

export type KeyLease = {
  read(): XaiApiKey | undefined;
  release(): void;
};

export type GrokUse =
  | { mode: "fallback" }
  | { mode: "server" }
  | { mode: "byok"; outcome: "ok" | "rejected" | "rate-limited" | "unavailable" | "capped" };

export class ByokRunCanceled extends Error {
  constructor() {
    super(byokTimeoutMessage());
    this.name = "ByokRunCanceled";
  }
}

export class ByokLimited extends Error {
  constructor() {
    super(byokRateMessage());
    this.name = "ByokLimited";
  }
}

export class ByokTableFull extends Error {
  constructor() {
    super(byokTableMessage());
    this.name = "ByokTableFull";
  }
}

export function byokCapSentence(caps: ByokCaps = BYOK_CAPS): string {
  const runSeconds = Math.round(caps.runTimeoutMs / 1000);
  const llmSeconds = Math.round(caps.llmTimeoutMs / 1000);
  const hours = Math.round(caps.ipWindowMs / 3_600_000);
  return `A run stops at ${String(runSeconds)} seconds. The Grok call stops at ${String(llmSeconds)} seconds. The server sends at most ${String(caps.maxFindings)} findings in ${String(caps.maxLlmCalls)} Grok request. One address can start ${String(caps.maxRunsPerIp)} of these scans in ${String(hours)} hour.`;
}

export function byokCopy(caps: ByokCaps = BYOK_CAPS): { how: string; scope: string; wipe: string } {
  return {
    how: "Paste an xAI API key from the xAI console when you want Grok to write this scan. The field is optional. Leave it blank and the scan uses the server key when one is set, or the built-in explanation.",
    scope: "The key lasts for this run only. The server uses it for this scan's Grok explanations and fix prompts. The next scan does not receive it.",
    wipe: `The server holds the key in memory for this run and drops that reference in a finally block when the run finishes, fails, or hits a cap. It is not written to SQLite, disk, the response, the HTML, or logs. This browser does not put it in localStorage, sessionStorage, or cookies, and the field is cleared when the request is sent. ${byokCapSentence(caps)}`,
  };
}

export function byokShapeMessage(): string {
  return "That xAI key is not a usable shape. Leave the field blank to scan without one.";
}

export function byokHeaderOnlyMessage(): string {
  return "Send the xAI key in the X-AgentGuard-XAI-Key header. The URL and the JSON body are refused.";
}

export function byokRateMessage(caps: ByokCaps = BYOK_CAPS): string {
  const hours = Math.round(caps.ipWindowMs / 3_600_000);
  return `This address has used ${String(caps.maxRunsPerIp)} bring-your-own-key scans in ${String(hours)} hour. Scan without a key, or wait for the hour to pass.`;
}

export function byokTableMessage(): string {
  return "Bring-your-own-key scans are at capacity. Scan without a key, or try again later.";
}

export function byokTimeoutMessage(caps: ByokCaps = BYOK_CAPS): string {
  const seconds = Math.round(caps.runTimeoutMs / 1000);
  return `This scan hit the ${String(seconds)} second limit. No report was saved, and the key was dropped.`;
}

export function byokRejectedNote(): string {
  return "That xAI key was rejected. This report uses the built-in explanation.";
}

export function byokLimitedNote(): string {
  return "xAI rate-limited that key. This report uses the built-in explanation.";
}

export function byokUnavailableNote(): string {
  return "The xAI request did not finish. This report uses the built-in explanation.";
}

export function byokNotes(): readonly string[] {
  return [byokRejectedNote(), byokLimitedNote(), byokUnavailableNote()];
}

export function isByokNote(value: string): boolean {
  return (byokNotes() as readonly string[]).includes(value);
}

export function noteForByokUse(use: GrokUse | undefined): string | undefined {
  if (use?.mode !== "byok" || use.outcome === "ok") {
    return undefined;
  }
  if (use.outcome === "rejected") {
    return byokRejectedNote();
  }
  if (use.outcome === "rate-limited") {
    return byokLimitedNote();
  }
  return byokUnavailableNote();
}

export function parseXaiKey(raw: string): { ok: true; key: XaiApiKey } | { ok: false } {
  const value = raw.trim();
  if (value.length < BYOK_CAPS.minKeyLength || value.length > BYOK_CAPS.maxKeyLength) {
    return { ok: false };
  }
  if (!KEY_PATTERN.test(value)) {
    return { ok: false };
  }
  return { ok: true, key: value as XaiApiKey };
}

export function leaseKey(key: XaiApiKey): KeyLease {
  let current: XaiApiKey | undefined = key;
  return {
    read() {
      return current;
    },
    release() {
      current = undefined;
    },
  };
}

export function readByokHeader(value: string | string[] | undefined):
  | { state: "absent" }
  | { state: "invalid" }
  | { state: "present"; lease: KeyLease } {
  if (Array.isArray(value)) {
    return { state: "invalid" };
  }
  if (value === undefined || value.trim().length === 0) {
    return { state: "absent" };
  }
  const parsed = parseXaiKey(value);
  if (!parsed.ok) {
    return { state: "invalid" };
  }
  return { state: "present", lease: leaseKey(parsed.key) };
}

function isSecretName(name: string): boolean {
  return SECRET_NAMES.has(name.toLowerCase());
}

export function queryCarriesSecret(url: URL): boolean {
  for (const name of url.searchParams.keys()) {
    if (isSecretName(name)) {
      return true;
    }
  }
  return false;
}

export function recordCarriesSecret(value: Record<string, unknown>): boolean {
  return Object.keys(value).some((name) => isSecretName(name));
}

export function scrubText(value: string, secret: string | undefined): string {
  if (secret === undefined || secret.length === 0 || !value.includes(secret)) {
    return value;
  }
  return value.split(secret).join("[redacted]");
}

export function scrubError(error: unknown, secret: string | undefined): unknown {
  if (secret === undefined || !(error instanceof Error)) {
    return error;
  }
  const stack = error.stack ?? "";
  if (!error.message.includes(secret) && !stack.includes(secret)) {
    return error;
  }
  const cleaned = new Error(scrubText(error.message, secret));
  cleaned.name = error.name;
  const nextStack = scrubText(stack, secret);
  if (nextStack.length > 0) {
    cleaned.stack = nextStack;
  }
  return cleaned;
}

export function clientAddress(remote: string | undefined): string {
  if (remote === undefined || remote.length === 0) {
    return "unknown";
  }
  const mapped = remote.startsWith("::ffff:") ? remote.slice("::ffff:".length) : remote;
  return mapped.length > 128 ? "unknown" : mapped;
}

export type ByokAdmission = "allow" | "address" | "table";

export type ByokRateGate = {
  allow(ip: string, now: number): ByokAdmission;
};

export function createByokRateGate(caps: ByokCaps = BYOK_CAPS, maxAddresses = 4096): ByokRateGate {
  const hits = new Map<string, number[]>();
  const liveStamps = (stamps: number[], windowStart: number) => stamps.filter((stamp) => stamp > windowStart);
  return {
    allow(ip: string, now: number): ByokAdmission {
      const windowStart = now - caps.ipWindowMs;
      const recent = liveStamps(hits.get(ip) ?? [], windowStart);
      if (recent.length >= caps.maxRunsPerIp) {
        hits.set(ip, recent);
        return "address";
      }
      if (!hits.has(ip) && hits.size >= maxAddresses) {
        for (const [address, stamps] of hits) {
          const live = liveStamps(stamps, windowStart);
          if (live.length === 0) {
            hits.delete(address);
          } else {
            hits.set(address, live);
          }
        }
      }
      if (!hits.has(ip) && hits.size >= maxAddresses) {
        return "table";
      }
      recent.push(now);
      hits.set(ip, recent);
      return "allow";
    },
  };
}

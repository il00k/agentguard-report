const BLOCKED_FIELDS = new Set([
  "authorization",
  "headers",
  "header",
  "request",
  "req",
  "x-agentguard-xai-key",
  "x-agentguard-challenge-key",
  "x-agentguard-fix-key",
  "xai_api_key",
  "api_key",
  "apikey",
  "x-api-key",
  "x-goog-api-key",
]);

export function log(event: string, fields: Record<string, string | number | boolean> = {}): void {
  const safe: Record<string, string | number | boolean> = {};
  for (const [name, value] of Object.entries(fields)) {
    if (BLOCKED_FIELDS.has(name.toLowerCase())) {
      continue;
    }
    safe[name] = value;
  }
  process.stderr.write(`${JSON.stringify({ event, ...safe, at: new Date().toISOString() })}\n`);
}

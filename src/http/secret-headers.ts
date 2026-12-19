const SECRET_HEADERS = new Set(["x-agentguard-xai-key", "authorization"]);

export function isSecretHeader(name: string): boolean {
  return SECRET_HEADERS.has(name.toLowerCase());
}

export function redactSecretHeaders<T extends Record<string, unknown>>(headers: T): T {
  const next = { ...headers };
  for (const name of Object.keys(next)) {
    if (isSecretHeader(name)) {
      next[name as keyof T] = "[redacted]" as T[keyof T];
    }
  }
  return next;
}

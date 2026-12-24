export const DEFAULT_GROK_MODEL = "grok-4.7";

const RETIRED_GROK_MODELS = new Set([
  "grok-4-fast",
  "grok-4-fast-reasoning",
  "grok-4-fast-non-reasoning",
  "grok-4-1-fast-reasoning",
  "grok-4-1-fast-non-reasoning",
  "grok-4-0709",
  "grok-3",
  "grok-code-fast-1",
]);

export function resolveGrokModel(value: string | undefined): string {
  const trimmed = value?.trim() ?? "";
  if (trimmed.length === 0 || RETIRED_GROK_MODELS.has(trimmed)) {
    return DEFAULT_GROK_MODEL;
  }
  return trimmed;
}

export function isRetiredGrokModel(value: string): boolean {
  return RETIRED_GROK_MODELS.has(value.trim());
}

export const CHALLENGE_HEADER = "x-agentguard-challenge-key";
export const FIX_HEADER = "x-agentguard-fix-key";

export const CHALLENGE_PROVIDERS = ["openai", "gemini", "xai"] as const;
export type ChallengeProvider = (typeof CHALLENGE_PROVIDERS)[number];

export const REMEDIATION_TARGETS = ["claude-opus-5-5", "codex"] as const;
export type RemediationTarget = (typeof REMEDIATION_TARGETS)[number];

export const VERDICTS = ["confirmed", "likely_false_positive", "uncertain"] as const;
export type ChallengeVerdictKind = (typeof VERDICTS)[number];

export const CONFIDENCES = ["high", "medium", "low"] as const;
export type ChallengeConfidence = (typeof CONFIDENCES)[number];

export const PATCH_REVIEW_NOTE =
  "Every AI-generated patch is a candidate that must be re-scanned, tested, and human-reviewed before shipping.";

export function isChallengeProvider(value: string): value is ChallengeProvider {
  return (CHALLENGE_PROVIDERS as readonly string[]).includes(value);
}

export function isRemediationTarget(value: string): value is RemediationTarget {
  return (REMEDIATION_TARGETS as readonly string[]).includes(value);
}

export function isChallengeVerdictKind(value: string): value is ChallengeVerdictKind {
  return (VERDICTS as readonly string[]).includes(value);
}

export function isChallengeConfidence(value: string): value is ChallengeConfidence {
  return (CONFIDENCES as readonly string[]).includes(value);
}

export function verdictLabel(verdict: ChallengeVerdictKind): string {
  if (verdict === "confirmed") {
    return "Confirmed";
  }
  if (verdict === "likely_false_positive") {
    return "Likely false positive";
  }
  return "Uncertain";
}

export function challengeRejectedNote(): string {
  return "That challenge key was rejected. Findings stay visible with an uncertain challenge verdict.";
}

export function challengeLimitedNote(): string {
  return "The challenge provider rate-limited that key. Findings stay visible with an uncertain challenge verdict.";
}

export function challengeUnavailableNote(): string {
  return "The challenge request did not finish. Findings stay visible with an uncertain challenge verdict.";
}

export function challengeCappedNote(): string {
  return "The challenge pass reviewed Opengrep findings first, then kept every other engine in the budget. Remaining findings stay visible with an uncertain challenge verdict.";
}

export function isChallengeNote(value: string): boolean {
  return (
    value === challengeRejectedNote() ||
    value === challengeLimitedNote() ||
    value === challengeUnavailableNote() ||
    value === challengeCappedNote()
  );
}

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
  return "The AI challenge pass did not run because that challenge key was rejected. Findings were not verified or cleared.";
}

export function challengeLimitedNote(): string {
  return "The AI challenge pass did not run because the provider rate-limited that key. Findings were not verified or cleared.";
}

export function challengeUnavailableNote(): string {
  return "The AI challenge pass did not finish. Findings were not verified or cleared.";
}

export function challengeCappedNote(): string {
  return "The challenge pass reviewed a capped subset of findings. Remaining findings stay visible and were not verified or cleared.";
}

export function challengeUnreviewedCapNote(): string {
  return "The AI challenge pass did not review any findings. Findings were not verified or cleared.";
}

export function challengePartialNote(reviewed: number, total: number): string {
  return `The AI challenge pass reviewed ${String(reviewed)} of ${String(total)} findings. The rest were not verified or cleared.`;
}

export function challengeSkippedNote(reason: "missing-key" | "disabled" | "no-findings" = "missing-key"): string {
  if (reason === "disabled") {
    return "The AI challenge pass did not run because it is disabled in this environment. Findings were not verified or cleared.";
  }
  if (reason === "no-findings") {
    return "The AI challenge pass did not run because there were no findings. This is not an all-clear.";
  }
  return "The AI challenge pass did not run because no challenge key was provided. Findings were not verified or cleared.";
}

const PARTIAL_NOTE = /^The AI challenge pass reviewed \d+ of \d+ findings\. The rest were not verified or cleared\.$/;

export function isChallengeNote(value: string): boolean {
  return (
    value === challengeRejectedNote() ||
    value === challengeLimitedNote() ||
    value === challengeUnavailableNote() ||
    value === challengeCappedNote() ||
    value === challengeUnreviewedCapNote() ||
    value === challengeSkippedNote("missing-key") ||
    value === challengeSkippedNote("disabled") ||
    value === challengeSkippedNote("no-findings") ||
    PARTIAL_NOTE.test(value)
  );
}

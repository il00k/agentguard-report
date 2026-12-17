import type { Risk, Severity } from "./model.ts";

const WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 1,
  info: 0,
};

export function scoreRisk(severities: Severity[]): Risk {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  let score = 0;
  for (const severity of severities) {
    counts[severity] += 1;
    score += WEIGHT[severity];
  }
  score = Math.min(100, score);
  let label: Risk["label"] = "clean";
  if (score >= 70) {
    label = "critical";
  } else if (score >= 40) {
    label = "high";
  } else if (score >= 15) {
    label = "medium";
  } else if (score > 0 || severities.length > 0) {
    label = "low";
  }
  return { score, label, counts };
}

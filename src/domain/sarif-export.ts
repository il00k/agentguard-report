import type { Finding, Report } from "./model.ts";

function level(severity: Finding["severity"]): string {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

export function reportToSarif(report: Report): unknown {
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const finding of report.findings) {
    for (const ruleId of finding.rules) {
      if (!rules.has(ruleId)) {
        rules.set(ruleId, { id: ruleId, shortDescription: { text: finding.title } });
      }
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentGuard Report",
            version: "1.0.0",
            informationUri: "https://github.com/il00k/agentguard-report",
            rules: [...rules.values()],
          },
        },
        properties: {
          challenge: report.challenge,
          aiConfig: report.aiConfig,
          remediationTarget: report.remediationTarget,
        },
        results: report.findings.map((finding) => ({
          ruleId: finding.rules[0],
          level: level(finding.severity),
          message: {
            text: `${finding.explanation.impact}\n\nFix: ${finding.explanation.fix}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: finding.path },
                region: {
                  startLine: Math.max(1, finding.startLine),
                  endLine: Math.max(1, finding.endLine),
                },
              },
            },
          ],
          properties: {
            engines: finding.engines,
            severity: finding.severity,
            owasp: finding.owasp,
            signal: finding.signal,
            cveCount: finding.cveCount,
            groupedCves: finding.groupedCves,
            explanationSource: finding.explanation.source,
            challenge: finding.challenge,
            candidatePatch: finding.candidatePatch,
          },
        })),
      },
    ],
  };
}

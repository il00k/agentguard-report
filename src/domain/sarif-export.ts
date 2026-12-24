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

function advisoryRuleId(cve: { id: string; packageName: string; version: string }): string {
  return `${cve.id} (${cve.packageName} ${cve.version})`;
}

function sarifResult(
  finding: Finding,
  ruleId: string,
  title: string,
  severity: Finding["severity"],
  fix: string,
  cve?: { packageName: string; version: string },
): Record<string, unknown> {
  return {
    ruleId,
    level: level(severity),
    message: { text: title },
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
      severity,
      owasp: finding.owasp,
      signal: finding.signal,
      cveCount: finding.cveCount,
      uniqueCveCount: finding.uniqueCveCount,
      packageName: cve?.packageName,
      version: cve?.version,
      explanationSource: finding.explanation.source,
      challenge: finding.challenge,
      candidatePatch: finding.candidatePatch,
    },
  };
}

export function reportToSarif(report: Report): unknown {
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const finding of report.findings) {
    for (const ruleId of finding.rules) {
      if (!rules.has(ruleId)) {
        rules.set(ruleId, { id: ruleId, shortDescription: { text: finding.title } });
      }
    }
    for (const cve of finding.groupedCves ?? []) {
      const ruleId = advisoryRuleId(cve);
      rules.set(ruleId, { id: ruleId, shortDescription: { text: cve.title } });
    }
    if ((finding.cveCount ?? 0) > (finding.groupedCves?.length ?? 0)) {
      rules.set("agentguard/advisory-list-truncated", {
        id: "agentguard/advisory-list-truncated",
        shortDescription: { text: "Advisory list truncated" },
      });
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
        results: report.findings.flatMap((finding) => {
          const advisories = finding.groupedCves ?? [];
          if (advisories.length === 0) {
            return [sarifResult(
              finding,
              finding.rules[0] ?? "finding",
              `${finding.message}\n\n${finding.explanation.impact}\n\nFix: ${finding.explanation.fix}`,
              finding.severity,
              finding.explanation.fix,
            )];
          }
          const results = advisories.map((cve) => sarifResult(
            finding,
            advisoryRuleId(cve),
            `${cve.title}. ${cve.description}\n\nFix: ${cve.fixHint}`,
            cve.severity,
            cve.fixHint,
            cve,
          ));
          if ((finding.cveCount ?? advisories.length) > advisories.length) {
            results.push(sarifResult(
              finding,
              "agentguard/advisory-list-truncated",
              `Showing ${String(advisories.length)} of ${String(finding.cveCount)} advisories.`,
              finding.severity,
              finding.explanation.fix,
            ));
          }
          return results;
        }),
      },
    ],
  };
}

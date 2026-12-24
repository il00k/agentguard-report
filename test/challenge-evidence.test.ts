import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { readSnippet } from "../src/boundary/snippet.ts";
import { challengeFindings, contextForFinding } from "../src/domain/challenge.ts";
import type { Finding } from "../src/domain/model.ts";
import { normalizeFindings } from "../src/domain/normalize.ts";
import { parseTrivy } from "../src/scanners/parsers.ts";

const KEY = "challenge-fixture-key-0001";
const EVIDENCE_CAP = 120_000;

function tempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-evidence-"));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

function trivyFindings(repoDir: string, target: string, vulns: { pkg: string; version: string; id: string; title: string }[]): Finding[] {
  const stdout = JSON.stringify({
    Results: [{
      Target: target,
      Vulnerabilities: vulns.map((item) => ({
        VulnerabilityID: item.id,
        PkgName: item.pkg,
        InstalledVersion: item.version,
        Title: item.title,
        Severity: "HIGH",
      })),
    }],
  });
  const raw = parseTrivy(stdout, repoDir);
  assert.ok(raw);
  return normalizeFindings(repoDir, raw).findings.map((pending) => ({
    ...pending,
        signal: "high-signal",
    explanation: { source: "fallback", impact: pending.message, fix: pending.fixHint },
  }));
}

function findingAt(pathName: string, line: number, rule: string): Finding {
  return {
    id: `wf-${String(line)}`,
    engines: ["zizmor"],
    rules: [rule],
    title: rule,
    message: "A workflow rule matched.",
    severity: "high",
    path: pathName,
    startLine: line,
    endLine: line,
    snippet: "",
    owasp: {
      top10: ["A08:2021 Software and Data Integrity Failures"],
      llm: ["LLM03:2025 Supply Chain"],
      mcp: ["MCP04:2025 Software Supply Chain Attacks & Dependency Tampering"],
    },
        signal: "high-signal",
    explanation: { source: "fallback", impact: "Impact.", fix: "Fix." },
  };
}

function pnpmLock(fillerPackages: number): string {
  const lines = [
    "lockfileVersion: '9.0'",
    "",
    "settings:",
    "  autoInstallPeers: true",
    "  excludeLinksFromLockfile: false",
    "",
    "importers:",
    "",
    "  .:",
    "    dependencies:",
    "      seroval:",
    "        specifier: ^1.0.0",
    "        version: 1.0.4",
    "",
    "packages:",
    "",
  ];
  for (let index = 0; index < fillerPackages; index += 1) {
    lines.push(`  filler-${String(index)}@2.0.0:`, `    resolution: {integrity: sha512-filler${String(index)}}`, "");
    if (index === Math.floor(fillerPackages / 2)) {
      lines.push("  seroval@1.0.4:", "    resolution: {integrity: sha512-serovalhash}", "    engines: {node: '>=10'}", "");
    }
  }
  lines.push("  cookie@0.4.0:", "    resolution: {integrity: sha512-cookiehash}", "");
  return lines.join("\n");
}

function goSum(fillerModules: number): string {
  const lines: string[] = [];
  for (let index = 0; index < fillerModules; index += 1) {
    lines.push(`example.com/filler${String(index)} v1.0.0 h1:fillerhash${String(index)}=`);
    if (index === Math.floor(fillerModules / 2)) {
      lines.push("golang.org/x/text v0.3.7 h1:textmodulehash=", "golang.org/x/text v0.3.7/go.mod h1:textgomodhash=");
    }
  }
  return `${lines.join("\n")}\n`;
}

test("a small lockfile is sent whole so a CVE past the header is visible, and the report snippet keeps 12 lines", () => {
  const repoDir = tempRepo({ "pnpm-lock.yaml": pnpmLock(8) });
  try {
    const [finding] = trivyFindings(repoDir, "pnpm-lock.yaml", [
      { pkg: "seroval", version: "1.0.4", id: "CVE-2024-0001", title: "seroval: prototype pollution" },
    ]);
    assert.ok(finding);
    assert.equal(finding.startLine, 1);
    assert.doesNotMatch(finding.snippet, /seroval@1\.0\.4/);
    assert.equal(finding.snippet.split("\n").length, 12);
    const evidence = contextForFinding(repoDir, finding);
    assert.match(evidence, /^ {3}1 {2}lockfileVersion: '9\.0'$/m);
    assert.match(evidence, /^\s*\d+ {4}seroval@1\.0\.4:$/m);
    assert.match(evidence, /sha512-serovalhash/);
    assert.match(evidence, /cookie@0\.4\.0/);
    assert.doesNotMatch(evidence, /…/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a lockfile just over 60,000 numbered characters is still sent whole", () => {
  const repoDir = tempRepo({ "pnpm-lock.yaml": pnpmLock(900) });
  try {
    const [finding] = trivyFindings(repoDir, "pnpm-lock.yaml", [
      { pkg: "seroval", version: "1.0.4", id: "CVE-2024-0001", title: "seroval: prototype pollution" },
    ]);
    assert.ok(finding);
    const numbered = contextForFinding(repoDir, finding);
    assert.ok(numbered.length > 60_000, String(numbered.length));
    assert.ok(numbered.length <= EVIDENCE_CAP, String(numbered.length));
    assert.match(numbered, /seroval@1\.0\.4/);
    assert.match(numbered, /filler-800@2\.0\.0/);
    assert.doesNotMatch(numbered, /…/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a huge pnpm lockfile keeps the header and every named package block within the cap", () => {
  const repoDir = tempRepo({ "pnpm-lock.yaml": pnpmLock(4_000) });
  try {
    const findings = trivyFindings(repoDir, "pnpm-lock.yaml", [
      { pkg: "seroval", version: "1.0.4", id: "CVE-2024-0001", title: "seroval: prototype pollution" },
      { pkg: "cookie", version: "0.4.0", id: "CVE-2024-0002", title: "cookie: out of bounds characters" },
    ]);
    assert.equal(findings.length, 1);
    const [finding] = findings;
    assert.ok(finding);
    assert.ok(fs.statSync(path.join(repoDir, "pnpm-lock.yaml")).size > EVIDENCE_CAP);
    const evidence = contextForFinding(repoDir, finding);
    assert.ok(evidence.length <= EVIDENCE_CAP, String(evidence.length));
    assert.match(evidence, /lockfileVersion: '9\.0'/);
    assert.match(evidence, /^\s*\d+ {10}version: 1\.0\.4$/m);
    assert.match(evidence, /^\s*\d+ {4}seroval@1\.0\.4:\n\s*\d+ {6}resolution: \{integrity: sha512-serovalhash\}\n\s*\d+ {6}engines/m);
    assert.match(evidence, /^\s*\d+ {4}cookie@0\.4\.0:\n\s*\d+ {6}resolution: \{integrity: sha512-cookiehash\}/m);
    assert.doesNotMatch(evidence, /filler-3000@2\.0\.0/);
    assert.match(evidence, /…/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a huge go.sum keeps the golang.org/x/text lines named in the finding", () => {
  const repoDir = tempRepo({ "go.sum": goSum(3_000) });
  try {
    const [finding] = trivyFindings(repoDir, "go.sum", [
      { pkg: "golang.org/x/text", version: "v0.3.7", id: "CVE-2022-32149", title: "golang.org/x/text/language: ParseAcceptLanguage takes a long time" },
    ]);
    assert.ok(finding);
    assert.ok(fs.statSync(path.join(repoDir, "go.sum")).size > EVIDENCE_CAP);
    const evidence = contextForFinding(repoDir, finding);
    assert.ok(evidence.length <= EVIDENCE_CAP, String(evidence.length));
    assert.match(evidence, /golang\.org\/x\/text v0\.3\.7 h1:textmodulehash=/);
    assert.match(evidence, /golang\.org\/x\/text v0\.3\.7\/go\.mod h1:textgomodhash=/);
    assert.match(evidence, /example\.com\/filler0 v1\.0\.0/);
    assert.doesNotMatch(evidence, /example\.com\/filler2900 /);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

const WORKFLOW = [
  "name: release",
  "on:",
  "  pull_request_target:",
  "    types: [opened]",
  "permissions: write-all",
  "jobs:",
  "  build:",
  "    runs-on: ubuntu-latest",
  "    steps:",
  ...Array.from({ length: 20 }, (_item, index) => `      - run: echo step-${String(index)}`),
  "      - uses: actions/checkout@v4",
  "        with:",
  "          ref: ${{ github.event.pull_request.head.sha }}",
  "      - run: echo ghp_abcdefghijklmnopqrstuvwxyz0123456789",
  "",
].join("\n");

test("a workflow finding sees the whole file with trigger, permissions, and uses context, redacted", () => {
  const repoDir = tempRepo({ ".github/workflows/release.yml": WORKFLOW, ".github/actions/setup/action.yml": WORKFLOW });
  try {
    for (const file of [".github/workflows/release.yml", ".github/actions/setup/action.yml"]) {
      const evidence = contextForFinding(repoDir, findingAt(file, 30, "zizmor/unpinned-uses"));
      assert.match(evidence, /^ {3}3 {4}pull_request_target:$/m);
      assert.match(evidence, /^ {3}5 {2}permissions: write-all$/m);
      assert.match(evidence, /^ {2}30 {8}- uses: actions\/checkout@v4$/m);
      assert.match(evidence, /github\.event\.pull_request\.head\.sha/);
      assert.match(evidence, /\[redacted\]/);
      assert.doesNotMatch(evidence, /ghp_abcdef/);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a huge workflow keeps the header, the finding, and far permissions and uses lines within the cap", () => {
  const steps = Array.from({ length: 3_000 }, (_item, index) => `      - run: echo filler-step-${String(index)} with some padding text`);
  const text = [
    "on:",
    "  pull_request_target:",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    ...steps.slice(0, 1_500),
    "      - uses: actions/cache@v4",
    ...steps.slice(1_500),
    "  publish:",
    "    permissions:",
    "      contents: write",
    "      id-token: write",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: third-party/deploy@main",
    "",
  ].join("\n");
  const repoDir = tempRepo({ ".github/workflows/big.yaml": text });
  try {
    const evidence = contextForFinding(repoDir, findingAt(".github/workflows/big.yaml", 1_507, "zizmor/cache-poisoning"));
    assert.ok(evidence.length <= EVIDENCE_CAP, String(evidence.length));
    assert.match(evidence, /^ {3}2 {4}pull_request_target:$/m);
    assert.match(evidence, /^1507 {8}- uses: actions\/cache@v4$/m);
    assert.match(evidence, /^\s*\d+ {6}permissions:\n\s*\d+ {8}contents: write\n\s*\d+ {8}id-token: write$/m);
    assert.match(evidence, /- uses: third-party\/deploy@main/);
    assert.match(evidence, /…/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("code findings keep the 12-line snippet, and secret stores and checkout escapes stay withheld", () => {
  const code = Array.from({ length: 40 }, (_item, index) => `value_${String(index)} = eval(x)`).join("\n");
  const outside = tempRepo({ "pnpm-lock.yaml": pnpmLock(2) });
  const repoDir = tempRepo({ "src/app.py": code, ".env": "TOKEN=1\n" });
  try {
    fs.symlinkSync(path.join(outside, "pnpm-lock.yaml"), path.join(repoDir, "pnpm-lock.yaml"));
    const python = { ...findingAt("src/app.py", 20, "agentguard.python-eval"), engines: ["opengrep" as const] };
    assert.equal(contextForFinding(repoDir, python), readSnippet(repoDir, "src/app.py", 20, 20));
    assert.equal(contextForFinding(repoDir, python).split("\n").length, 12);
    assert.match(contextForFinding(repoDir, findingAt(".env", 1, "secret:generic")), /withheld because this file looks like a secret store/);
    assert.match(contextForFinding(repoDir, findingAt("pnpm-lock.yaml", 1, "CVE-2024-0001")), /withheld because the path escapes the checkout/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("a clipped merged lockfile finding still excerpts every recorded package block", () => {
  const lines = ["lockfileVersion: '9.0'", "", "packages:", ""];
  const vulns = [];
  for (let index = 0; index < 40; index += 1) {
    const pkg = `pkg-${String(index).padStart(2, "0")}`;
    lines.push(`  ${pkg}@1.0.0:`, `    resolution: {integrity: sha512-${pkg}}`, "");
    vulns.push({
      pkg,
      version: "1.0.0",
      id: `CVE-2024-${String(1000 + index)}`,
      title: `${pkg}: ${"advisory title padding ".repeat(8)}`,
    });
  }
  for (let index = 0; index < 4_000; index += 1) {
    lines.push(`  filler-${String(index)}@2.0.0:`, `    resolution: {integrity: sha512-filler${String(index)}}`, "");
  }
  const repoDir = tempRepo({ "pnpm-lock.yaml": lines.join("\n") });
  try {
    const [finding] = trivyFindings(repoDir, "pnpm-lock.yaml", vulns);
    assert.ok(finding);
    assert.equal(finding.message.includes("pkg-39"), false);
    assert.equal(finding.dependencyRefs?.some((item) => item.name === "pkg-39"), true);
    const evidence = contextForFinding(repoDir, finding);
    assert.match(evidence, /pkg-00@1\.0\.0/);
    assert.match(evidence, /pkg-39@1\.0\.0/);
    assert.match(evidence, /sha512-pkg-39/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a bounded workflow excerpt does not keep private-key body lines", () => {
  const workflow = [
    "on:",
    "  pull_request_target:",
    "permissions: write-all",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - run: |",
    "          -----BEGIN RSA PRIVATE KEY-----",
    "          MIIEowIBAAKCAQEAprivatekeybodymaterial0001",
    ...Array.from({ length: 4_000 }, (_item, index) => `          pad-${String(index)}-${"x".repeat(50)}`),
    "          MIIEowIBAAKCAQEAprivatekeybodymaterial0002",
    "          -----END RSA PRIVATE KEY-----",
    "      - run: echo done",
    "",
  ].join("\n");
  const repoDir = tempRepo({ ".github/workflows/big.yml": workflow });
  try {
    const evidence = contextForFinding(repoDir, findingAt(".github/workflows/big.yml", 8, "zizmor/unpinned-uses"));
    assert.ok(evidence.length <= EVIDENCE_CAP, String(evidence.length));
    assert.match(evidence, /\[redacted\]/);
    assert.doesNotMatch(evidence, /privatekeybodymaterial0001/);
    assert.doesNotMatch(evidence, /BEGIN RSA PRIVATE KEY/);
    assert.doesNotMatch(evidence, /END RSA PRIVATE KEY/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("a large pom excerpt matches a Maven artifact id stored apart from its group id", () => {
  const deps: string[] = [];
  for (let index = 0; index < 2_500; index += 1) {
    deps.push(
      "    <dependency>",
      "      <groupId>com.example</groupId>",
      `      <artifactId>filler-${String(index)}</artifactId>`,
      "      <version>1.0.0</version>",
      "    </dependency>",
    );
  }
  deps.push(
    "    <dependency>",
    "      <groupId>org.apache.logging.log4j</groupId>",
    "      <artifactId>log4j-core</artifactId>",
    "      <version>2.14.1</version>",
    "    </dependency>",
  );
  const repoDir = tempRepo({
    "pom.xml": ["<project>", "  <dependencies>", ...deps, "  </dependencies>", "</project>", ""].join("\n"),
  });
  try {
    const [finding] = trivyFindings(repoDir, "pom.xml", [{
      pkg: "org.apache.logging.log4j:log4j-core",
      version: "2.14.1",
      id: "CVE-2021-44228",
      title: "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
    }]);
    assert.ok(finding);
    const evidence = contextForFinding(repoDir, finding);
    assert.match(evidence, /log4j-core/);
    assert.match(evidence, /org\.apache\.logging\.log4j/);
    assert.match(evidence, /2\.14\.1/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("the challenge request carries the lockfile package block, not just the header", async () => {
  const repoDir = tempRepo({ "pnpm-lock.yaml": pnpmLock(4_000) });
  try {
    const findings = trivyFindings(repoDir, "pnpm-lock.yaml", [
      { pkg: "seroval", version: "1.0.4", id: "CVE-2024-0001", title: "seroval: prototype pollution" },
    ]);
    let sent = "";
    await challengeFindings(findings, async (_url, init) => {
      sent = String(init?.body);
      return Response.json({ choices: [{ message: { content: "{\"verdicts\":[]}" } }] });
    }, { apiKey: KEY, provider: "openai", repoDir });
    assert.match(sent, /seroval@1\.0\.4:/);
    assert.match(sent, /sha512-serovalhash/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

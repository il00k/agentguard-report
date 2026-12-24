import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { resolveBinary } from "../src/process/which.ts";
import { opengrepPlugin } from "../src/scanners/opengrep.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const requireEngines = process.env.AGENTGUARD_REQUIRE_ENGINES === "1";

const SSRF_CASES: { call: string; flagged: boolean }[] = [
  { call: "fetch(`/api/reports/${encodeURIComponent(id)}`, { method: \"DELETE\" });", flagged: false },
  { call: "fetch(`/api/items/${encodeURIComponent(id)}`);", flagged: false },
  { call: "fetch('/api/items/' + id);", flagged: false },
  { call: "fetch(\"/api/items/\" + id, { method: \"POST\" });", flagged: false },
  { call: "fetch(\"/api/health\");", flagged: false },
  { call: "fetch(userUrl);", flagged: true },
  { call: "fetch(`https://${host}/items`);", flagged: true },
  { call: "fetch(`//${host}/items`);", flagged: true },
  { call: "fetch('//' + host + '/items');", flagged: true },
  { call: "fetch('/' + rest);", flagged: true },
  { call: "fetch(`/${rest}`);", flagged: true },
  { call: "fetch('/\\\\' + host);", flagged: true },
];

function ssrfSource(): string {
  return [
    "export async function load(id, userUrl, host, rest) {",
    ...SSRF_CASES.map((item) => `  await ${item.call}`),
    "}",
    "",
  ].join("\n");
}

test("agentguard.js-ssrf-fetch ignores same-origin paths and flags host-controlled URLs", { timeout: 120_000 }, async (t) => {
  if (resolveBinary("opengrep") === undefined) {
    if (requireEngines) {
      assert.fail("opengrep is required in this environment");
    }
    t.skip("opengrep is not installed");
    return;
  }
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ssrf-"));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-ssrf-home-"));
  try {
    fs.writeFileSync(path.join(repoDir, "client.js"), ssrfSource());
    fs.writeFileSync(path.join(repoDir, "client.ts"), ssrfSource());
    const run = await opengrepPlugin.scan({
      repoDir,
      homeDir,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: homeDir,
    });
    assert.equal(run.status.state, "ok", run.status.detail);
    const expected = SSRF_CASES.flatMap((item, index) => (item.flagged ? [index + 2] : []));
    for (const file of ["client.js", "client.ts"]) {
      const flagged = run.findings
        .filter((finding) => finding.ruleId === "agentguard.js-ssrf-fetch" && finding.path === file)
        .map((finding) => finding.startLine)
        .sort((left, right) => left - right);
      assert.deepEqual(flagged, expected, file);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("tightened rules flag unsafe lines and ignore safe literals", { timeout: 120_000 }, async (t) => {
  if (resolveBinary("opengrep") === undefined) {
    if (requireEngines) {
      assert.fail("opengrep is required in this environment");
    }
    t.skip("opengrep is not installed");
    return;
  }
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-tight-"));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-tight-home-"));
  const files: Record<string, string> = {
    "client.go": [
      "package main",
      "func safe(r *http.Request, cache Cache, name, key string) {",
      "  _ = r.Header.Get(name)",
      "  _ = cache.Get(key)",
      "  _, _ = http.Get(\"https://example.com\")",
      "}",
      "func unsafe(url string) {",
      "  _, _ = http.Get(url)",
      "}",
      "func paths(userDir string) {",
      "  _, _ = os.ReadFile(filepath.Join(\"var\", \"config.json\"))",
      "  _, _ = os.ReadFile(filepath.Join(\"var\", \"lib\", \"config.json\"))",
      "  _, _ = os.ReadFile(filepath.Join(userDir, \"config.json\"))",
      "  _, _ = os.ReadFile(filepath.Join(\"var\", userDir, \"config.json\"))",
      "  _, _ = os.ReadFile(filepath.Join(\"var\", \"lib\", userFile))",
      "  _, _ = os.ReadFile(filepath.Join(userDir, filepath.Join(\"config\", \"app.json\")))",
      "  _, _ = os.ReadFile(filepath.Join(filepath.Join(\"a\", \"b\"), userFile))",
      "  _, _ = os.ReadFile(filepath.Join(filepath.Join(\"a\", \"b\"), \"c\"))",
      "  _, _ = os.ReadFile(filepath.Join (userDir, \"config.json\"))",
      "}",
      "",
    ].join("\n"),
    "paths.js": [
      "const path = require('path');",
      "const fs = require('fs');",
      "fs.readFileSync(path.join(__dirname, \"config.json\"));",
      "fs.readFileSync(path.join(process.cwd(), \"config.json\"));",
      "fs.readFileSync(path.join(\"var\", \"config.json\"));",
      "fs.readFileSync(path.join(\"var\", \"lib\", \"config.json\"));",
      "fs.readFileSync(path.join(__dirname, \"config\", \"app.json\"));",
      "fs.readFileSync(path.join(process.cwd(), \"data\", \"seed.json\"));",
      "fs.readFileSync(path.join(path.join(__dirname, \"a\"), \"b\"));",
      "fs.readFileSync(path.join(userDir, \"config.json\"));",
      "fs.readFileSync(path.join(__dirname, userDir, \"config.json\"));",
      "fs.readFileSync(path.join(__dirname, \"sub\", userFile));",
      "fs.readFileSync(path.join(userDir, path.join(\"config\", \"app.json\")));",
      "fs.readFileSync(path.join(userDir, \"config.json\"), () => path.join(\"a\", \"b\"));",
      "fs.readFileSync(path.join(path.join(__dirname, \"uploads\"), userFile));",
      "fs.readFileSync(path.join(userDir, \"config.json\"), () => fs.readFileSync(path.join(\"a\", \"b\")));",
      "fs.readFileSync(path.join (userDir, \"config.json\"));",
      "const password = \"Enter your password\";",
      "const api_key = \"abcd1234secret\";",
      "",
    ].join("\n"),
    "load.py": [
      "import yaml",
      "yaml.load(x, yaml.SafeLoader)",
      "yaml.load(x)",
      "password = \"Enter your password\"",
      "secret = \"abcd1234secret\"",
      "open(os.path.join(\"var\", \"config.json\"))",
      "open(os.path.join(\"var\", \"lib\", \"config.json\"))",
      "open(os.path.join(user_dir, \"config.json\"))",
      "open(os.path.join(\"var\", user_dir, \"config.json\"))",
      "open(os.path.join(\"var\", \"lib\", user_file))",
      "open(os.path.join(user_dir, os.path.join(\"config\", \"app.json\")))",
      "open(os.path.join(os.path.join(\"a\", \"b\"), user_file))",
      "open(os.path.join(os.path.join(\"a\", \"b\"), \"c\"))",
      "open(os.path.join (user_dir, \"config.json\"))",
      "",
    ].join("\n"),
    "comments.rb": [
      "puts `safe comment`",
      "code_between_comments",
      "puts `another safe comment`",
      "puts `echo #{user}`",
      "",
    ].join("\n"),
    "app.rb": [
      "\"plain\".html_safe",
      "user_input.html_safe",
      "User.where(\"id = ?\", x)",
      "User.where(\"id = #{x}\")",
      "redirect_to root_path",
      "redirect_to params[:next], allow_other_host: true",
      "skip_before_action :login",
      "skip_before_action :verify_authenticity_token, only: :create",
      "system(\"ls\", \"-l\")",
      "system(\"echo #{user}\")",
      "",
    ].join("\n"),
    "view.erb": [
      "<%= draw(x) %>",
      "<%= params[:q] %>",
      "<%= raw(user) %>",
      "<%== user %>",
      "",
    ].join("\n"),
  };
  try {
    for (const [name, source] of Object.entries(files)) {
      fs.writeFileSync(path.join(repoDir, name), source);
    }
    const run = await opengrepPlugin.scan({
      repoDir,
      homeDir,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: homeDir,
    });
    assert.equal(run.status.state, "ok", run.status.detail);
    const lines = (ruleId: string, file: string) => run.findings
      .filter((finding) => finding.ruleId === ruleId && finding.path === file)
      .map((finding) => finding.startLine)
      .sort((left, right) => left - right);
    assert.deepEqual(lines("agentguard.go-ssrf", "client.go"), [8]);
    assert.deepEqual(lines("agentguard.go-path-join", "client.go"), [13, 14, 15, 16, 17, 19]);
    assert.deepEqual(lines("agentguard.python-path-open", "load.py"), [8, 9, 10, 11, 12, 14]);
    assert.deepEqual(lines("agentguard.js-path-traversal", "paths.js"), [10, 11, 12, 13, 14, 15, 16, 17]);
    assert.deepEqual(lines("agentguard.js-hardcoded-secret", "paths.js"), [19]);
    assert.deepEqual(lines("agentguard.python-yaml-load", "load.py"), [3]);
    assert.deepEqual(lines("agentguard.python-hardcoded-secret", "load.py"), [5]);
    assert.deepEqual(lines("agentguard.ruby-backticks", "comments.rb"), [4]);
    assert.deepEqual(lines("agentguard.ruby-html-safe", "app.rb"), [2]);
    assert.deepEqual(lines("agentguard.ruby-sql-where-interp", "app.rb"), [4]);
    assert.deepEqual(lines("agentguard.ruby-open-redirect", "app.rb"), [6]);
    assert.deepEqual(lines("agentguard.ruby-skip-csrf", "app.rb"), [8]);
    assert.deepEqual(lines("agentguard.ruby-system", "app.rb"), [10]);
    assert.deepEqual(lines("agentguard.erb-raw", "view.erb"), [3, 4]);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("path-join rules follow import aliases and keep literal joins clean", { timeout: 120_000 }, async (t) => {
  if (resolveBinary("opengrep") === undefined) {
    if (requireEngines) {
      assert.fail("opengrep is required in this environment");
    }
    t.skip("opengrep is not installed");
    return;
  }
  const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-alias-"));
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-alias-home-"));
  const files: Record<string, string> = {
    "alias.js": [
      "import { join } from \"path\";",
      "import fs from \"fs\";",
      "fs.readFileSync(join(userDir, \"config.json\"));",
      "fs.readFileSync(join(\"var\", \"config.json\"));",
      "fs.readFileSync(join(join(\"a\", \"b\"), userFile));",
      "fs.readFileSync(join(join(\"a\", \"b\"), \"c\"));",
      "",
    ].join("\n"),
    "alias.py": [
      "from os import path",
      "open(path.join(user_dir, \"config.json\"))",
      "open(path.join(\"var\", \"config.json\"))",
      "open(path.join(path.join(\"a\", \"b\"), user_file))",
      "open(path.join(path.join(\"a\", \"b\"), \"c\"))",
      "",
    ].join("\n"),
    "alias.go": [
      "package main",
      "import (",
      "  \"os\"",
      "  fp \"path/filepath\"",
      ")",
      "func paths(userDir, userFile string) {",
      "  _, _ = os.ReadFile(fp.Join(userDir, \"config.json\"))",
      "  _, _ = os.ReadFile(fp.Join(\"var\", \"config.json\"))",
      "  _, _ = os.ReadFile(fp.Join(fp.Join(\"a\", \"b\"), userFile))",
      "  _, _ = os.ReadFile(fp.Join(fp.Join(\"a\", \"b\"), \"c\"))",
      "}",
      "",
    ].join("\n"),
  };
  try {
    for (const [name, source] of Object.entries(files)) {
      fs.writeFileSync(path.join(repoDir, name), source);
    }
    const run = await opengrepPlugin.scan({
      repoDir,
      homeDir,
      rulesDir: path.join(root, "rules"),
      trivyCacheDir: homeDir,
    });
    assert.equal(run.status.state, "ok", run.status.detail);
    const lines = (ruleId: string, file: string) => run.findings
      .filter((finding) => finding.ruleId === ruleId && finding.path === file)
      .map((finding) => finding.startLine)
      .sort((left, right) => left - right);
    assert.deepEqual(lines("agentguard.js-path-traversal", "alias.js"), [3, 5]);
    assert.deepEqual(lines("agentguard.python-path-open", "alias.py"), [2, 4]);
    assert.deepEqual(lines("agentguard.go-path-join", "alias.go"), [7, 9]);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

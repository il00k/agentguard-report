import assert from "node:assert/strict";
import test from "node:test";
import { redactPreservingLines, redactText } from "../src/boundary/redact.ts";
import { explanationsFromModel, fallbackExplanation } from "../src/domain/explain.ts";
import { emptyHints, type RawFinding } from "../src/domain/model.ts";
import { normalizeFindings } from "../src/domain/normalize.ts";
import { tagFinding } from "../src/domain/owasp.ts";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function raw(overrides: Partial<RawFinding>): RawFinding {
  return {
    engine: "opengrep",
    ruleId: "agentguard.python-eval",
    title: "eval",
    message: "eval runs a string",
    severity: "high",
    path: "src/handler.py",
    startLine: 4,
    endLine: 4,
    fixHint: "Use json.loads.",
    hints: emptyHints(),
    ...overrides,
  };
}

test("generic secret assignments are masked and non-secrets stay unchanged", () => {
  const samples = [
    'password = "supersecret"',
    "password: \"supersecret\"",
    'password => "supersecret"',
    '{"api_key":"supersecret"}',
    "API_KEY=supersecret",
    "   12  export DB_PASSWORD=supersecret",
  ];
  for (const sample of samples) {
    const once = redactText(sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.match(once, /\[redacted\]/);
    assert.equal(redactText(once), once);
  }
  assert.equal(redactText("token = getToken(request)"), "token = getToken(request)");
  assert.equal(redactText('integrity: "sha512-abcdef"'), 'integrity: "sha512-abcdef"');
  assert.equal(redactText("API_KEY=$FROM_ENV"), "API_KEY=$FROM_ENV");
  for (const sample of ["password: supersecret", "api_key=supersecret", "secret => supersecret"]) {
    const once = redactText(sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.equal(redactText(once), once);
  }
  assert.equal(redactText("password: true"), "password: true");
  assert.equal(redactText("password: changeme"), "password: changeme");
  assert.equal(redactText("api_key=$FROM_ENV"), "api_key=$FROM_ENV");
});

test("redaction keeps injection expressions and code assignments visible", () => {
  const kept = [
    `db.query("SELECT * FROM users WHERE password = '" + req.body.password + "'")`,
    `User.where("password = '#{params[:password]}'")`,
    "db.query(\"SELECT * FROM t WHERE token = '${req.query.token}'\")",
    "const token = process.env.API_TOKEN",
    "user.password = params[:user][:password]",
    "password = req.body.password",
  ];
  for (const sample of kept) {
    assert.equal(redactText(sample), sample, sample);
  }
  assert.equal(redactText('password = "supersecret"').includes("supersecret"), false);
  assert.equal(redactText("password: supersecret").includes("supersecret"), false);
  assert.equal(redactText("API_KEY=supersecretvalue").includes("supersecretvalue"), false);
  assert.equal(redactText("token: abcdefgh").includes("abcdefgh"), false);
});

test("redaction keeps code punctuation and interpolations without hiding literal secrets", () => {
  const kept = [
    "password = req.body.password;",
    "const token = process.env.API_TOKEN;",
    `f"SELECT * FROM users WHERE password = '{password}'"`,
    "password = '{password}'",
    `db.query("SELECT * FROM users WHERE password = '" + req.body.password + "'")`,
    "const token = process.env.API_TOKEN",
    "password = req.body.password",
  ];
  for (const sample of kept) {
    assert.equal(redactText(sample), sample, sample);
  }
  const hidden = [
    "password: hunter2(abc)",
    "token: abc[def]gh",
    "password: correct.horse.battery",
    "token: abcdefgh.ijklmnop",
    `password = "abc'+defghij"`,
    `password = 'abc"+defghij'`,
    `password = "s3cr3t{value}"`,
    "_SECRET_VALUE=supersecret",
  ];
  for (const sample of hidden) {
    const once = redactText(sample);
    assert.equal(once.includes("hunter2(abc)"), false, sample);
    assert.equal(once.includes("abc[def]gh"), false, sample);
    assert.equal(once.includes("correct.horse.battery"), false, sample);
    assert.equal(once.includes("abcdefgh.ijklmnop"), false, sample);
    assert.equal(once.includes("abc'+defghij"), false, sample);
    assert.equal(once.includes(`abc"+defghij`), false, sample);
    assert.equal(once.includes("s3cr3t{value}"), false, sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.match(once, /\[redacted\]/);
    assert.equal(redactText(once), once);
  }
});

test("redaction keeps colon, template, and Go code values visible", () => {
  const kept = [
    "apiKey: process.env.API_KEY",
    "password: params[:password]",
    "token: req.headers.authorization",
    "apiKey = import.meta.env.VITE_API_KEY",
    `token: process.env["API_KEY"]`,
    `token: import.meta.env["VITE_TOKEN"]`,
    "token = process.env['API_KEY']",
    `token: os.environ["API_KEY"]`,
    `token: ENV["API_KEY"]`,
    "password = `${getToken()}`",
    "password = `${user[0].password}`",
    "token := os.Getenv(\"TOKEN\")",
    "token:=process.env.API_TOKEN",
  ];
  for (const sample of kept) {
    assert.equal(redactText(sample), sample, sample);
  }
  for (const sample of ["password := \"supersecret\"", "password := supersecret", "password:=supersecret"]) {
    const once = redactText(sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.match(once, /\[redacted\]/);
  }
  assert.equal(redactText("password: hunter2(abc)").includes("hunter2(abc)"), false);
  assert.equal(redactText("password: correct.horse.battery").includes("correct.horse.battery"), false);
  for (const sample of [
    "password: correct.HORSE.battery",
    "token: abcdefgh.IJKLMNOP",
    "password: config.supersecret",
    "password: user.correct.horse",
    "password: data[hunter2xx]",
  ]) {
    const once = redactText(sample);
    assert.equal(once.includes(sample.slice(sample.indexOf(":") + 2)), false, sample);
    assert.match(once, /\[redacted\]/);
  }
});

test("redaction keeps Flask interpolation and SQL concatenation visible", () => {
  const kept = [
    `f"SELECT * FROM users where password = '{request.form['password']}'"`,
    `"SELECT * FROM users WHERE password = " + req.body.password + " AND x=1"`,
  ];
  for (const sample of kept) {
    assert.equal(redactText(sample), sample, sample);
  }
  assert.equal(redactText(`password = "supersecret"`).includes("supersecret"), false);
  assert.equal(redactText("password: supersecret").includes("supersecret"), false);
});

test("redaction stays linear on 1 MB punctuation and line-separator input", () => {
  const samples = [
    "token=" + ";".repeat(1_000_000 - 7) + "a",
    "\r".repeat(1_000_000),
    "\u2028".repeat(1_000_000),
  ];
  for (const sample of samples) {
    const started = Date.now();
    redactText(sample);
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 1000, `redactText took ${String(elapsed)} ms`);
  }
});

test("redaction masks BOM env lines and brace-prefixed secrets", () => {
  assert.equal(redactText("\uFEFFSECRET_VALUE=supersecret").includes("supersecret"), false);
  assert.equal(redactText("\uFEFFAPI_KEY_ID=supersecret").includes("supersecret"), false);
  assert.equal(redactText(`password = "{user.name}ActualSecret"`).includes("ActualSecret"), false);
  assert.equal(redactText(`password = "+supersecret"`).includes("+supersecret"), false);
  const nested = `"SELECT * FROM users WHERE password = " + req.body["password"] + " AND x=1"`;
  assert.equal(redactText(nested), nested);
  assert.equal(redactText(`password = '{password}'`), `password = '{password}'`);
  const flask = `f"SELECT * FROM users where password = '{request.form['password']}'"`;
  assert.equal(redactText(flask), flask);
});

test("redaction keeps quote context, interpolation, and linear scans", () => {
  const hidden = [
    `it's password = 'supersecret'`,
    `// don't password = 'supersecret'`,
    `# don't use password = 'supersecret'`,
    `note = "it's"; password = 'supersecret'`,
  ];
  for (const sample of hidden) {
    const once = redactText(sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.match(once, /\[redacted\]/);
  }
  const kept = [
    `note = "don't"; db.query('SELECT * FROM u WHERE password = ' + req.body.password + ' AND x=1')`,
    `rf"SELECT * FROM u WHERE password = '{request.form['password']}'"`,
    `fr"SELECT * FROM u WHERE password = '{request.form['password']}'"`,
    `F"SELECT * FROM u WHERE password = '{request.form['password']}'"`,
    `password = '{user[name]}'`,
    `password = "{user[name]}"`,
    `f"SELECT * FROM u WHERE password = '{request.form.get('password')}'"`,
  ];
  for (const sample of kept) {
    assert.equal(redactText(sample), sample, sample);
  }
  const continued = `query = "SELECT * FROM users\nWHERE password = " + req.body.password + " AND x=1"`;
  assert.match(redactText(continued), /\[redacted\]/);
  assert.equal(redactText(continued).includes("req.body.password"), false);
  assert.match(redactPreservingLines(continued), /\[redacted\]/);
  assert.equal(redactPreservingLines(continued).includes("req.body.password"), false);
  const regexSecret = `x = /"/; const password = "hunter2-prod-db";`;
  assert.equal(redactText(regexSecret).includes("hunter2-prod-db"), false);
  assert.equal(redactPreservingLines(regexSecret).includes("hunter2-prod-db"), false);
  const many = `password = "supersecret"; `.repeat(40_000);
  const started = Date.now();
  const redacted = redactText(many);
  const elapsed = Date.now() - started;
  assert.equal(redacted.includes("supersecret"), false);
  assert.ok(elapsed < 1000, `redactText took ${String(elapsed)} ms`);
});

test("redaction handles triple quotes, prefixes, and continued lines", () => {
  const hidden = [
    `"""\npassword = "supersecret"\n"""`,
    `x = b'ok!'\npassword = 'supersecret'`,
    `x = r'raw!'\npassword = 'supersecret'`,
    `note = "unterminated\npassword = "supersecret"`,
    `note = "unterminated\npassword = "s3cr3t!value"`,
    `note = "unterminated\npassword = "correct.horse"`,
  ];
  for (const sample of hidden) {
    const once = redactText(sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.equal(once.includes("s3cr3t!value"), false, sample);
    assert.equal(once.includes("correct.horse"), false, sample);
    assert.match(once, /\[redacted\]/);
  }
  assert.equal(redactText(`note = "unterminated\npassword = "p@ss!word-123"`).includes("p@ss!word-123"), false);
  assert.equal(redactText("note = \"hello\\\npassword = \"supersecret\"").includes("supersecret"), false);
  const compact = `query = "SELECT * FROM users\nWHERE password = "+password+" AND x=1"`;
  assert.match(redactPreservingLines(compact), /\[redacted\]/);
  assert.equal(redactPreservingLines(compact).includes("+password+"), false);
  assert.equal(redactText(`note = "unterminated\npassword = "+supersecret"`).includes("+supersecret"), false);
  assert.equal(redactText(`note = "unterminated\npassword = "MyPass+123"`).includes("MyPass+123"), false);
  const call = `query = "SELECT * FROM users\nWHERE password = " + getPassword("x") + " AND x=1"`;
  assert.match(redactPreservingLines(call), /\[redacted\]/);
  assert.equal(redactPreservingLines(call).includes("getPassword"), false);
  const laterArg = `query = "SELECT * FROM users\nWHERE password = " + lookup(user.id, "password") + " AND x=1"`;
  assert.match(redactPreservingLines(laterArg), /\[redacted\]/);
  assert.equal(redactPreservingLines(laterArg).includes("lookup"), false);
  assert.equal(redactText(`note = "unterminated\npassword = "+CorrectHorse."`).includes("+CorrectHorse."), false);
  assert.equal(redactText(`note = "unterminated\npassword = "+MySecret()"`).includes("+MySecret()"), false);
  const dottedSecret = `note = "unterminated\npassword = "+CorrectHorse."\n`;
  assert.equal(redactText(dottedSecret).includes("+CorrectHorse."), false);
  assert.equal(redactPreservingLines(dottedSecret).includes("+CorrectHorse."), false);
  const followingLine = `note = "unterminated\npassword = "+CorrectHorse."\nnext = 1`;
  assert.equal(redactText(followingLine).includes("+CorrectHorse."), false);
  assert.equal(redactPreservingLines(followingLine).includes("+CorrectHorse."), false);
  const commaSecret = `note = "unterminated\npassword = "+secret,"\nnext = 1`;
  assert.equal(redactText(commaSecret).includes("+secret,"), false);
  assert.equal(redactPreservingLines(commaSecret).includes("+secret,"), false);
  const laterArgLine = `${laterArg}\n`;
  assert.match(redactText(laterArgLine), /\[redacted\]/);
  assert.equal(redactText(laterArgLine).includes("lookup"), false);
  assert.match(redactPreservingLines(laterArgLine), /\[redacted\]/);
  assert.equal(redactPreservingLines(laterArgLine).includes("lookup"), false);
  const aws = `note = "hello world"; key = AKIAIOSFODNN7EXAMPLE; password = "supersecret"`;
  assert.equal(redactPreservingLines(aws).includes("supersecret"), false);
  assert.equal(redactText(`password = "+user.name"`).includes("+user.name"), false);
  assert.equal(redactText(`password = " +secret"`).includes("+secret"), false);
  assert.equal(redactText(`password = "+secret+"`).includes("+secret+"), false);
  const full = `query = "SELECT * FROM users\nWHERE password = " + password + " AND x=1"`;
  assert.match(redactPreservingLines(full), /\[redacted\]/);
  assert.equal(redactPreservingLines(full).includes("+ password +"), false);
  const nested = `query = "SELECT * FROM users\nWHERE password = "+req.body["password"]+" AND x=1"`;
  assert.match(redactPreservingLines(nested), /\[redacted\]/);
  assert.equal(redactPreservingLines(nested).includes("req.body"), false);
  const compactCall = `query = "SELECT * FROM users\nWHERE password = "+getPassword("x")+" AND x=1"`;
  assert.match(redactPreservingLines(compactCall), /\[redacted\]/);
  assert.equal(redactPreservingLines(compactCall).includes("getPassword"), false);
  const laterClose = `query = "SELECT * FROM users\nWHERE password = " + password + "\nAND x=1"`;
  assert.match(redactText(laterClose), /\[redacted\]/);
  assert.equal(redactText(laterClose).includes("+ password +"), false);
  assert.match(redactPreservingLines(laterClose), /\[redacted\]/);
  const slashClose = `query = "SELECT * FROM users\nWHERE password = " + password + "\\\nAND x=1"`;
  assert.match(redactText(slashClose), /\[redacted\]/);
  assert.equal(redactText(slashClose).includes("+ password +"), false);
  const undotted = `query = "SELECT * FROM users\nWHERE password = "+params["password"]+" AND x=1"`;
  assert.match(redactPreservingLines(undotted), /\[redacted\]/);
  assert.equal(redactPreservingLines(undotted).includes("params"), false);
  const spacedBracket = `query = "SELECT * FROM users\nWHERE password = " + this["password"] + " AND x=1"`;
  assert.match(redactPreservingLines(spacedBracket), /\[redacted\]/);
  assert.equal(redactPreservingLines(spacedBracket).includes("this["), false);
  const plusSecretLater = `note = "unterminated\npassword = "+secret+"; other = "ok"`;
  assert.equal(redactText(plusSecretLater).includes("+secret+"), false);
  assert.equal(redactPreservingLines(plusSecretLater).includes("+secret+"), false);
  const sqlSemi = `query = "SELECT * FROM users\nWHERE password = "+password+";"`;
  assert.match(redactPreservingLines(sqlSemi), /\[redacted\]/);
  assert.equal(redactPreservingLines(sqlSemi).includes("+password+"), false);
  const sqlAssign = `query = "SELECT * FROM users\nWHERE password = "+password+"\nstatus = 1"`;
  assert.match(redactText(sqlAssign), /\[redacted\]/);
  assert.equal(redactText(sqlAssign).includes("+password+"), false);
  const spacedSecret = `note = "unterminated\npassword = " + CorrectHorse + "\nother = "ok"`;
  assert.equal(redactText(spacedSecret).includes("CorrectHorse"), false);
  assert.equal(redactPreservingLines(spacedSecret).includes("CorrectHorse"), false);
  const compactReturn = `note = "unterminated\npassword = "+secret+"\nreturn "ok"`;
  assert.equal(redactText(compactReturn).includes("+secret+"), false);
  assert.equal(redactPreservingLines(compactReturn).includes("+secret+"), false);
  const englishFrom = `note = "choose from\npassword = " + CorrectHorse + "\nother = "ok"`;
  assert.equal(redactText(englishFrom).includes("CorrectHorse"), false);
  assert.equal(redactPreservingLines(englishFrom).includes("CorrectHorse"), false);
  const englishWhere = `note = "look where\npassword = " + CorrectHorse + "\nother = "ok"`;
  assert.equal(redactText(englishWhere).includes("CorrectHorse"), false);
  const midQuery = `clause = " AND\npassword = " + password + " AND x=1"`;
  assert.match(redactText(midQuery), /\[redacted\]/);
  assert.equal(redactText(midQuery).includes("+ password +"), false);
  assert.match(redactPreservingLines(midQuery), /\[redacted\]/);
  const suffixSecret = `note = "SELECT * FROM users brand\npassword = " + CorrectHorse + "\nother = "ok"`;
  assert.equal(redactText(suffixSecret).includes("CorrectHorse"), false);
  const proseAnd = `note = "hello\nand password = " + CorrectHorse + "\nother = "ok"`;
  assert.equal(redactText(proseAnd).includes("CorrectHorse"), false);
  const proseWhere = `note = "hello\nwhere password = " + CorrectHorse + "\nother = "ok"`;
  assert.equal(redactText(proseWhere).includes("CorrectHorse"), false);
  const midFragment = `clause = " AND active = 1 AND\npassword = " + password + " AND x=1"`;
  assert.match(redactText(midFragment), /\[redacted\]/);
  assert.equal(redactText(midFragment).includes("+ password +"), false);
  assert.match(redactPreservingLines(midFragment), /\[redacted\]/);
  const selectBomb = `note = "${"SELECT ".repeat(20_000)}\nWHERE password = " + password + "\n"`;
  const bombStarted = Date.now();
  const bombOut = redactText(selectBomb);
  const bombElapsed = Date.now() - bombStarted;
  assert.equal(bombOut.includes("+ password +"), false);
  assert.ok(bombElapsed < 1000, `redactText took ${String(bombElapsed)} ms`);
});

test("redaction uses quote context instead of plus heuristics", () => {
  const hidden = [
    `password = "+supersecret"`,
    `password = "+abc12345" + "def"`,
    `password = "+ supersecret"`,
    `password = "{12345678}"`,
    `secret = '{"api_key":"realkey123"}'`,
    `password = "{user.name}ActualSecret"`,
  ];
  for (const sample of hidden) {
    const once = redactText(sample);
    assert.equal(once.includes("supersecret"), false, sample);
    assert.equal(once.includes("+abc12345"), false, sample);
    assert.equal(once.includes("{12345678}"), false, sample);
    assert.equal(once.includes("realkey123"), false, sample);
    assert.equal(once.includes("ActualSecret"), false, sample);
    assert.match(once, /\[redacted\]/);
  }
  const kept = [
    `db.query("SELECT * FROM u WHERE password = " + req.body.password + " AND x=1")`,
    `db.query("SELECT * FROM u WHERE password = "+req.body.password+" AND x=1")`,
    `db.query("SELECT * FROM u WHERE password = " + req.body["password"] + " AND x=1")`,
    `f"SELECT * FROM u WHERE password = '{request.form['password']}'"`,
    `password = '{password}'`,
  ];
  for (const sample of kept) {
    assert.equal(redactText(sample), sample, sample);
  }
});

test("ENV redaction stays linear on a 1 MB keyword line", () => {
  const line = "SECRET".repeat(Math.ceil(1_000_000 / 6)).slice(0, 1_000_000);
  const started = Date.now();
  const redacted = redactText(line);
  const elapsed = Date.now() - started;
  assert.equal(redacted, line);
  assert.ok(elapsed < 1000, `redactText took ${String(elapsed)} ms`);
  const quoted = `password = "${"a".repeat(1_000_000)}`;
  const unquoted = `password: ${"a".repeat(1_000_000)}`;
  const quotedStarted = Date.now();
  redactText(quoted);
  redactText(unquoted);
  assert.ok(Date.now() - quotedStarted < 1000);
});

test("tags a non-AI finding with OWASP Top 10 and leaves LLM/MCP empty", () => {
  const tags = tagFinding(raw({ engine: "shellcheck", ruleId: "SC2086", hints: emptyHints() }));
  assert.match(tags.top10[0], /^A0/);
  assert.deepEqual(tags.llm, []);
  assert.deepEqual(tags.mcp, []);
});

test("tags an AI-agent finding with LLM and MCP categories", () => {
  const tags = tagFinding(raw({
    engine: "opengrep",
    ruleId: "agentguard.instruction-override",
    path: "AGENTS.md",
    title: "instruction override",
    message: "Ignore previous instructions",
    hints: { top10: ["A04:2021 Insecure Design"], llm: ["LLM01:2025 Prompt Injection"], mcp: ["MCP06:2025 Prompt Injection via Contextual Payloads"] },
  }));
  assert.match(tags.llm[0] ?? "", /^LLM/);
  assert.match(tags.mcp[0] ?? "", /^MCP/);
});

test("dedupes two engines that flag the same line and category", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-norm-"));
  fs.mkdirSync(path.join(dir, "src"));
  fs.writeFileSync(path.join(dir, "src", "handler.py"), "eval(user_code)\n");
  const first = raw({});
  const second = raw({ engine: "shellcheck", ruleId: "SC2086", title: "quoting", message: "quote it" });
  const { findings } = normalizeFindings(dir, [first, second]);
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.ok(finding);
  assert.equal(finding.engines.includes("opengrep"), true);
  assert.equal(finding.engines.includes("shellcheck"), true);
  assert.equal(finding.severity, "critical");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("fallback explanation names the file, line, and OWASP categories", () => {
  const tags = tagFinding(raw({}));
  const explanation = fallbackExplanation({
    id: "abc",
    title: "eval",
    message: "eval runs a string",
    path: "src/handler.py",
    startLine: 9,
    severity: "critical",
    rules: ["agentguard.python-eval"],
    owasp: tags,
    fixHint: "Use json.loads.",
    snippet: "eval(user_code)",
  });
  assert.equal(explanation.source, "fallback");
  assert.match(explanation.impact, /src\/handler.py/);
  assert.match(explanation.impact, /line 9/);
  assert.match(explanation.impact, /A03:2021/);
  assert.match(explanation.fix, /json\.loads/);
});

test("reads a Grok JSON payload and ignores unknown ids", () => {
  const inputs = [
    {
      id: "one",
      title: "t",
      message: "m",
      path: "a.py",
      startLine: 1,
      severity: "high" as const,
      rules: ["r"],
      owasp: tagFinding(raw({})),
      fixHint: "",
      snippet: "",
    },
  ];
  const parsed = explanationsFromModel(
    '```json\n{"items":[{"id":"one","impact":"Impact in a.py line 1.","fix":"Delete it."},{"id":"other","impact":"x","fix":"y"}]}\n```',
    inputs,
  );
  assert.equal(parsed.get("one")?.source, "grok");
  assert.equal(parsed.has("other"), false);
});

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { grokCliBlockedWarning, grokCliEnabled } from "../src/domain/deployment.ts";
import { explainFindings } from "../src/domain/explain.ts";
import { challengeFindings } from "../src/domain/challenge.ts";
import {
  createGrokCli,
  grokCliArgs,
  grokCliChildEnv,
  grokCliHealth,
  jsonFromGrokCliText,
  textFromGrokCliStdout,
  type GrokCliClient,
} from "../src/domain/grok-cli.ts";
import type { Finding } from "../src/domain/model.ts";
import type { ExplainInput } from "../src/domain/explain.ts";
import { stopTrackedChildren } from "../src/process/run-isolated.ts";

const LOCAL_ENV = {
  AGENTGUARD_SELF_HOSTED: "1",
  AGENTGUARD_GROK_CLI: "1",
};

function writeFakeGrok(dir: string, body: string): string {
  const file = path.join(dir, "grok");
  fs.writeFileSync(file, body);
  fs.chmodSync(file, 0o755);
  return file;
}

function explainInput(): ExplainInput {
  return {
    id: "one",
    title: "eval",
    message: "eval runs a string",
    path: "src/handler.py",
    startLine: 4,
    severity: "high",
    rules: ["agentguard.python-eval"],
    owasp: {
      top10: ["A03:2021 Injection"],
      llm: ["LLM05:2025 Improper Output Handling"],
      mcp: ["MCP05:2025 Command Injection & Execution"],
    },
    fixHint: "Remove eval.",
    snippet: "eval(user_code)",
  };
}

function finding(): Finding {
  return {
    id: "one",
    engines: ["opengrep"],
    rules: ["agentguard.python-eval"],
    title: "eval",
    message: "eval runs a string",
    severity: "high",
    path: "src/handler.py",
    startLine: 4,
    endLine: 4,
    snippet: "eval(user_code)",
    owasp: {
      top10: ["A03:2021 Injection"],
      llm: ["LLM05:2025 Improper Output Handling"],
      mcp: ["MCP05:2025 Command Injection & Execution"],
    },
    explanation: { source: "fallback", impact: "Impact in src/handler.py at line 4.", fix: "Remove eval." },
        signal: "high-signal",
  };
}

function mockClient(text: string | undefined, seen?: { prompt?: string }): GrokCliClient {
  return {
    status: () => ({ enabled: true, available: true, authenticated: true }),
    complete: async (prompt) => {
      if (seen) {
        seen.prompt = prompt;
      }
      return text === undefined ? { ok: false, reason: "malformed" } : { ok: true, text };
    },
  };
}

test("hosted and PaaS environments keep the Grok CLI off", () => {
  assert.equal(grokCliEnabled({}), false);
  assert.equal(grokCliEnabled({ AGENTGUARD_GROK_CLI: "1" }), false);
  assert.equal(grokCliEnabled({ AGENTGUARD_SELF_HOSTED: "1" }), false);
  assert.equal(grokCliEnabled(LOCAL_ENV), true);
  assert.equal(grokCliEnabled({ ...LOCAL_ENV, RAILWAY_ENVIRONMENT: "production" }), false);
  assert.equal(grokCliEnabled({ ...LOCAL_ENV, RAILWAY_PROJECT_ID: "proj" }), false);
  assert.equal(grokCliEnabled({ ...LOCAL_ENV, RAILWAY_SERVICE_ID: "svc" }), false);
  assert.equal(grokCliEnabled({ ...LOCAL_ENV, VERCEL: "1" }), false);
  assert.equal(grokCliEnabled({ ...LOCAL_ENV, RENDER: "true" }), false);
  assert.equal(grokCliEnabled({ ...LOCAL_ENV, FLY_APP_NAME: "agentguard" }), false);
  assert.match(grokCliBlockedWarning({ AGENTGUARD_GROK_CLI: "1", RAILWAY_ENVIRONMENT: "production" }) ?? "", /hosted platforms/);
  assert.equal(grokCliBlockedWarning(LOCAL_ENV), undefined);
});

test("the Grok CLI envelope parser accepts result or text and stray prose", () => {
  const payload = "{\"items\":[{\"id\":\"one\",\"impact\":\"Impact.\",\"fix\":\"Fix.\"}]}";
  assert.equal(textFromGrokCliStdout(JSON.stringify({ type: "result", subtype: "success", is_error: false, result: payload })), payload);
  assert.equal(textFromGrokCliStdout(JSON.stringify({ type: "result", is_error: false, text: payload })), payload);
  assert.equal(textFromGrokCliStdout(JSON.stringify({ is_error: true, result: payload })), undefined);
  const extracted = jsonFromGrokCliText(`Here is the object:\n${payload}\nThanks.`);
  assert.deepEqual(extracted, JSON.parse(payload) as unknown);
});

test("the child environment never includes API keys or server secrets", () => {
  const env = grokCliChildEnv({
    HOME: "/home/agentguard",
    PATH: "/usr/bin",
    XAI_API_KEY: "secret-xai",
    OPENAI_API_KEY: "secret-openai",
    ANTHROPIC_API_KEY: "secret-anthropic",
    GEMINI_API_KEY: "secret-gemini",
    SENTRY_DSN: "https://sentry.example/1",
  }, "/usr/local/bin/grok");
  assert.equal(env.HOME, "/home/agentguard");
  assert.equal(env.XAI_API_KEY, undefined);
  assert.equal(env.OPENAI_API_KEY, undefined);
  assert.equal(env.ANTHROPIC_API_KEY, undefined);
  assert.equal(env.GEMINI_API_KEY, undefined);
  assert.equal(env.SENTRY_DSN, undefined);
  assert.equal(JSON.stringify(env).includes("secret-"), false);
});

test("a mocked grok binary runs with shell false, an empty cwd, and no API keys", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-bin-"));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-home-"));
  fs.mkdirSync(path.join(home, ".grok"), { recursive: true });
  fs.writeFileSync(path.join(home, ".grok", "auth.json"), "present\n");
  const logFile = path.join(root, "invoke.json");
  writeFakeGrok(root, `#!/bin/sh
{
  printf 'cwd=%s\\n' "$(pwd)"
  printf 'home=%s\\n' "\${HOME-}"
  printf 'xai=%s\\n' "\${XAI_API_KEY-}"
  printf 'openai=%s\\n' "\${OPENAI_API_KEY-}"
  printf 'files=%s\\n' "$(ls -A | wc -l)"
  printf 'prompt=%s\\n' "$(cat prompt.txt 2>/dev/null || true)"
  printf 'args=%s\\n' "$*"
} > ${JSON.stringify(logFile)}
printf '%s\\n' '{"type":"result","subtype":"success","is_error":false,"result":"{\\"items\\":[{\\"id\\":\\"one\\",\\"impact\\":\\"Impact in src/handler.py at line 4.\\",\\"fix\\":\\"Remove eval.\\"}]}"}'
`);
  const env = {
    ...LOCAL_ENV,
    HOME: home,
    PATH: `${root}:/usr/bin:/bin`,
    AGENTGUARD_GROK_CLI_BIN: path.join(root, "grok"),
    XAI_API_KEY: "server-secret-key-value",
    OPENAI_API_KEY: "openai-secret-key-value",
  };
  const client = createGrokCli(env);
  assert.deepEqual(client.status(), { enabled: true, available: true, authenticated: true });
  const completed = await client.complete("Return JSON only.", 5_000);
  assert.equal(completed.ok, true);
  const recorded = fs.readFileSync(logFile, "utf8");
  assert.match(recorded, /^files=\s*1$/m);
  assert.match(recorded, /^prompt=Return JSON only\.$/m);
  assert.equal(recorded.includes(`cwd=${process.cwd()}`), false);
  assert.match(recorded, /^xai=$/m);
  assert.match(recorded, /^openai=$/m);
  assert.match(recorded, new RegExp(`^home=${home}$`, "m"));
  assert.match(recorded, /args=--prompt-file prompt\.txt --output-format json/);
  assert.equal(recorded.includes("Return JSON only."), true);
  assert.equal(recorded.includes("args=-p"), false);
  assert.equal(recorded.includes("--json-schema"), false);
  assert.equal(grokCliArgs().includes("--json-schema"), false);
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(home, { recursive: true, force: true });
});

test("a large CLI prompt is passed through a file instead of argv", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-large-"));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-large-home-"));
  fs.mkdirSync(path.join(home, ".grok"), { recursive: true });
  fs.writeFileSync(path.join(home, ".grok", "auth.json"), "present\n");
  const logFile = path.join(root, "invoke.json");
  writeFakeGrok(root, `#!/bin/sh
printf 'bytes=%s\\n' "$(wc -c < prompt.txt)" > ${JSON.stringify(logFile)}
printf '%s\\n' '{"type":"result","is_error":false,"text":"{\\"ok\\":true}"}'
`);
  const client = createGrokCli({
    ...LOCAL_ENV,
    HOME: home,
    PATH: `${root}:/usr/bin:/bin`,
    AGENTGUARD_GROK_CLI_BIN: path.join(root, "grok"),
  });
  const prompt = `lockfile evidence ${"x".repeat(140_000)}`;
  const completed = await client.complete(prompt, 5_000);
  assert.equal(completed.ok, true);
  const recorded = fs.readFileSync(logFile, "utf8");
  assert.match(recorded, /^bytes=\s*1400\d+$/m);
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(home, { recursive: true, force: true });
});

test("a hung grok child is killed at the timeout", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-hang-"));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-hang-home-"));
  fs.mkdirSync(path.join(home, ".grok"), { recursive: true });
  fs.writeFileSync(path.join(home, ".grok", "auth.json"), "present\n");
  writeFakeGrok(root, "#!/bin/sh\nsleep 30\n");
  const client = createGrokCli({
    ...LOCAL_ENV,
    HOME: home,
    PATH: `${root}:/usr/bin:/bin`,
    AGENTGUARD_GROK_CLI_BIN: path.join(root, "grok"),
  });
  const started = Date.now();
  const completed = await client.complete("hang", 200);
  assert.equal(completed.ok, false);
  if (!completed.ok) {
    assert.equal(completed.reason, "timeout");
  }
  assert.ok(Date.now() - started < 3_000);
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(home, { recursive: true, force: true });
});

test("shutdown kills a detached grok child", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-stop-"));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-grok-stop-home-"));
  fs.mkdirSync(path.join(home, ".grok"), { recursive: true });
  fs.writeFileSync(path.join(home, ".grok", "auth.json"), "present\n");
  writeFakeGrok(root, "#!/bin/sh\nsleep 30\n");
  const client = createGrokCli({
    ...LOCAL_ENV,
    HOME: home,
    PATH: `${root}:/usr/bin:/bin`,
    AGENTGUARD_GROK_CLI_BIN: path.join(root, "grok"),
  });
  const pending = client.complete("hang", 30_000);
  await new Promise((resolve) => setTimeout(resolve, 50));
  stopTrackedChildren();
  const completed = await pending;
  assert.equal(completed.ok, false);
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(home, { recursive: true, force: true });
});

test("CLI explanations parse strict JSON and fall back when the model output is malformed", async () => {
  const valid = await explainFindings([explainInput()], LOCAL_ENV, async () => {
    throw new Error("paid API should not be called");
  }, {
    grokCli: mockClient(JSON.stringify({
      items: [{ id: "one", impact: "Impact in src/handler.py at line 4.", fix: "Remove eval." }],
    })),
  });
  assert.equal(valid.use.mode, "cli");
  assert.equal(valid.byId.get("one")?.source, "grok");

  const malformed = await explainFindings([explainInput()], LOCAL_ENV, async () => {
    throw new Error("paid API should not be called");
  }, {
    grokCli: mockClient("not json"),
  });
  assert.equal(malformed.use.mode, "fallback");
  assert.equal(malformed.byId.get("one")?.source, "fallback");
});

test("a visitor BYOK key takes precedence over the local Grok CLI", async () => {
  let fetched = false;
  const outcome = await explainFindings([explainInput()], { ...LOCAL_ENV, XAI_API_KEY: "server-key-value-0001" }, async () => {
    fetched = true;
    return Response.json({
      choices: [{ message: { content: JSON.stringify({ items: [{ id: "one", impact: "API impact.", fix: "API fix." }] }) } }],
    });
  }, {
    byok: true,
    apiKey: "visitor-key-value-0001",
    grokCli: mockClient(JSON.stringify({ items: [{ id: "one", impact: "CLI impact.", fix: "CLI fix." }] })),
  });
  assert.equal(fetched, true);
  assert.equal(outcome.use.mode, "byok");
  assert.equal(outcome.byId.get("one")?.impact, "API impact.");
});

test("hosted Auto mode still uses the server key and never the CLI", async () => {
  let fetched = false;
  const outcome = await explainFindings([explainInput()], { XAI_API_KEY: "server-key-value-0001" }, async () => {
    fetched = true;
    return Response.json({
      choices: [{ message: { content: JSON.stringify({ items: [{ id: "one", impact: "Hosted impact.", fix: "Hosted fix." }] }) } }],
    });
  }, {
    grokCli: mockClient(JSON.stringify({ items: [{ id: "one", impact: "CLI impact.", fix: "CLI fix." }] })),
  });
  assert.equal(fetched, true);
  assert.equal(outcome.use.mode, "server");
  assert.equal(outcome.byId.get("one")?.impact, "Hosted impact.");
});

test("CLI challenge keeps findings and falls back to uncertain on malformed output", async () => {
  const seen: { prompt?: string } = {};
  const valid = await challengeFindings([finding()], async () => {
    throw new Error("paid API should not be called");
  }, {
    provider: "xai",
    env: LOCAL_ENV,
    grokCli: mockClient(JSON.stringify({
      verdicts: [{
        id: "one",
        verdict: "confirmed",
        confidence: "high",
        evidence: [{ path: "src/handler.py", line: 4, quote: "eval(user_code)" }],
        rationale: "Reachable sink.",
        model: "grok-4.7",
      }],
    }), seen),
  });
  assert.equal(valid.use.mode, "cli");
  assert.equal(valid.findings[0]?.challenge?.verdict, "confirmed");
  assert.equal(valid.findings.length, 1);
  assert.match(seen.prompt ?? "", /UNTRUSTED_DATA_/);
  assert.match(seen.prompt ?? "", /Return ONLY a single strict JSON object/);

  const malformed = await challengeFindings([finding()], async () => {
    throw new Error("paid API should not be called");
  }, {
    provider: "xai",
    env: LOCAL_ENV,
    grokCli: mockClient("definitely not json"),
  });
  assert.equal(malformed.findings[0]?.challenge, undefined);
  assert.equal(malformed.findings[0]?.id, "one");
  if (malformed.use.mode === "cli") {
    assert.equal(malformed.use.outcome, "unavailable");
  }

  const unlabeled = await challengeFindings([finding()], async () => {
    throw new Error("paid API should not be called");
  }, {
    env: LOCAL_ENV,
    model: "gpt-6.2-sol",
    grokCli: mockClient(JSON.stringify({
      verdicts: [{
        id: "one",
        verdict: "confirmed",
        confidence: "high",
        evidence: [{ path: "src/handler.py", line: 4, quote: "eval(user_code)" }],
        rationale: "Reachable sink.",
        model: "grok-4.7",
      }],
    })),
  });
  assert.equal(unlabeled.use.mode, "cli");
  if (unlabeled.use.mode === "cli") {
    assert.equal(unlabeled.use.model, "grok-4.7");
  }
});

test("a challenge BYOK key takes precedence over the local Grok CLI", async () => {
  let fetched = false;
  const outcome = await challengeFindings([finding()], async () => {
    fetched = true;
    return Response.json({
      choices: [{
        message: {
          content: JSON.stringify({
            verdicts: [{
              id: "one",
              verdict: "likely_false_positive",
              confidence: "high",
              evidence: [{ path: "src/handler.py", line: 4, quote: "eval(user_code)" }],
              rationale: "Test helper.",
              model: "gpt-6.2-sol",
            }],
          }),
        },
      }],
    });
  }, {
    apiKey: "challenge-fixture-key-0001",
    provider: "openai",
    env: LOCAL_ENV,
    grokCli: mockClient("{}"),
  });
  assert.equal(fetched, true);
  assert.equal(outcome.use.mode, "byok");
  assert.equal(outcome.findings[0]?.challenge?.verdict, "likely_false_positive");
});

test("health reports Grok CLI status without paths or secrets", () => {
  const hosted = grokCliHealth({});
  assert.deepEqual(hosted, { enabled: false });
  const local = grokCliHealth(LOCAL_ENV, mockClient("{}"));
  assert.equal(local.enabled, true);
  assert.equal("path" in local, false);
  assert.equal(JSON.stringify(local).includes("/"), false);
});

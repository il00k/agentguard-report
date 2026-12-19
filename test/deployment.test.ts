import assert from "node:assert/strict";
import test from "node:test";
import { deploymentModels, grokCliEnabled, modelOverride, parseModelId, selfHosted } from "../src/domain/deployment.ts";
import { syntheticSampleReport } from "../src/scan/synthetic-sample.ts";

test("hosted defaults keep Grok on Auto and xAI for the challenge pass", () => {
  assert.equal(selfHosted({}), false);
  const models = deploymentModels({});
  assert.equal(models.grok, "grok-4-fast");
  assert.equal(models.challengeProvider, "xai");
  assert.equal(models.challengeModel, "grok-4-fast");
  assert.equal(modelOverride(false, "future-model", models.challengeModel), "grok-4-fast");
});

test("self-hosted mode accepts a newer model ID and ignores a bad one", () => {
  const env = {
    AGENTGUARD_SELF_HOSTED: "1",
    AGENTGUARD_CHALLENGE_PROVIDER: "gemini",
    AGENTGUARD_CHALLENGE_MODEL: "gemini-next",
    AGENTGUARD_FIX_MODEL: "claude-next",
    XAI_MODEL: "grok-next",
  };
  assert.equal(selfHosted(env), true);
  const models = deploymentModels(env);
  assert.equal(models.grok, "grok-next");
  assert.equal(models.challengeProvider, "gemini");
  assert.equal(models.challengeModel, "gemini-next");
  assert.equal(models.fixModel, "claude-next");
  assert.equal(parseModelId("future-challenge-model"), "future-challenge-model");
  assert.equal(modelOverride(true, "future-challenge-model", models.challengeModel), "future-challenge-model");
  assert.equal(modelOverride(true, "bad id", models.challengeModel), "gemini-next");
});

test("self-hosted Grok CLI mode defaults the challenge provider to xAI", () => {
  const models = deploymentModels({
    AGENTGUARD_SELF_HOSTED: "1",
    AGENTGUARD_GROK_CLI: "1",
  });
  assert.equal(grokCliEnabled({ AGENTGUARD_SELF_HOSTED: "1", AGENTGUARD_GROK_CLI: "1" }), true);
  assert.equal(models.challengeProvider, "xai");
  assert.equal(models.challengeModel, "grok-4-fast");
});

test("the synthetic sample uses fake example paths and messages", () => {
  const report = syntheticSampleReport();
  assert.equal(report.source.kind, "fixture");
  assert.equal(report.source.kind === "fixture" ? report.source.name : "", "synthetic-example");
  assert.equal(report.findings.length > 0, true);
  for (const finding of report.findings) {
    assert.match(finding.path, /^examples\//);
    assert.match(finding.message, /Synthetic example/);
  }
});

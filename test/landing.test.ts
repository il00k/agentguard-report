import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

const landing = fs.readFileSync(path.join(import.meta.dirname, "../web/index.html"), "utf8");

function indexOfOrThrow(haystack: string, needle: string): number {
  const index = haystack.indexOf(needle);
  assert.notEqual(index, -1, `missing ${needle}`);
  return index;
}

test("the scan form keeps Bring your own keys above the feature cards", () => {
  const byok = indexOfOrThrow(landing, 'id="byok"');
  const how = indexOfOrThrow(landing, 'id="how"');
  const cards = indexOfOrThrow(landing, 'id="feature-cards"');
  assert.equal(byok < how, true);
  assert.equal(how < cards, true);
  assert.match(landing, /<summary>Bring your own keys<\/summary>/);
  assert.match(landing, /id="xai-key"/);
  assert.match(landing, /Grok Build \/ xAI API key/);
  assert.match(landing, /Keep model selection on Auto/);
  assert.match(landing, /id="self-hosted-models"/);
  assert.match(landing, /id="challenge-model"/);
  assert.match(landing, /fake example data/);
});

test("the landing page explains hosted Auto, self-hosted model IDs, the stack, and the six engines", () => {
  assert.match(landing, /Hosted Auto and self-hosted models/);
  assert.match(landing, /Grok Build \/ xAI API key/);
  assert.match(landing, /AGENTGUARD_SELF_HOSTED=1/);
  assert.match(landing, /GPT-6.2 Sol/);
  assert.match(landing, /Gemini 4/);
  assert.match(landing, /Claude Opus 5.5/);
  assert.match(landing, /Codex/);
  assert.match(landing, /Why the stack is built this way/);
  assert.match(landing, /likely_false_positive/);
  assert.match(landing, /browser session/);
  assert.match(landing, /How agent switching works/);
  assert.match(landing, /How checks run/);
  for (const engine of ["cfgaudit", "zizmor", "actionlint", "Opengrep", "Trivy", "shellcheck"]) {
    assert.match(landing, new RegExp(engine));
  }
});

test("the scan-flow diagram names the four scan stages in order", () => {
  const flow = landing.slice(indexOfOrThrow(landing, 'id="scan-flow"'), indexOfOrThrow(landing, 'id="feature-cards"'));
  const engines = indexOfOrThrow(flow, "6 static engines");
  const sarif = indexOfOrThrow(flow, "Unified SARIF 2.1.0");
  const challenge = indexOfOrThrow(flow, "Advisory challenge-agent pass");
  const review = indexOfOrThrow(flow, "Fix-and-review loop");
  assert.equal(engines < sarif, true);
  assert.equal(sarif < challenge, true);
  assert.equal(challenge < review, true);
  assert.match(landing, /<figure class="scan-flow-figure" id="scan-flow">/);
  assert.match(flow, /<ol class="scan-flow">/);
});

test("each feature card is a native details element with a summary", () => {
  const cards = [...landing.matchAll(/<details class="feature-card" id="([^"]+)">\s*<summary>/g)];
  assert.deepEqual(
    cards.map((match) => match[1]),
    ["feature-byok-paths", "feature-stack", "feature-switching", "feature-checks"],
  );
});

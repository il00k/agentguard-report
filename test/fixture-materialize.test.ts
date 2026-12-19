import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { materializePlantedFixture } from "../src/scan/fixture.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("the repository does not commit a planted fixture tree or lockfile", () => {
  assert.equal(fs.existsSync(path.join(root, "fixtures", "planted-agent")), false);
  assert.equal(fs.existsSync(path.join(root, "fixtures", "planted-agent", "package-lock.json")), false);
  assert.equal(fs.existsSync(path.join(root, "package-lock.template.json")), false);
});

test("materialize writes the vulnerable lockfile only in the temp scan directory", async () => {
  const planted = await materializePlantedFixture();
  try {
    const lock = fs.readFileSync(path.join(planted.dir, "package-lock.json"), "utf8");
    assert.match(lock, /"lodash": "4\.17\.15"/);
    assert.equal(fs.existsSync(path.join(planted.dir, "package-lock.template.json")), false);
    assert.equal(fs.existsSync(path.join(planted.dir, ".github", "workflows", "unsafe.yml")), true);
    assert.equal(fs.existsSync(path.join(planted.dir, ".cfgaudit.yml")), true);
    assert.equal(fs.existsSync(path.join(planted.dir, ".env")), true);
    assert.equal(planted.dir.includes("agentguard-fixture-"), true);
  } finally {
    await planted.cleanup();
  }
  assert.equal(fs.existsSync(planted.dir), false);
});

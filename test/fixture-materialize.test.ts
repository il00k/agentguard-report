import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { materializePlantedFixture } from "../src/scan/fixture.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("the committed fixture has no package-lock.json for dependency review", () => {
  const fixture = path.join(root, "fixtures", "planted-agent");
  assert.equal(fs.existsSync(path.join(fixture, "package-lock.json")), false);
  const template = fs.readFileSync(path.join(fixture, "package-lock.template.json"), "utf8");
  assert.match(template, /4\.17\.15/);
});

test("materialize writes the vulnerable lockfile only in the temp scan directory", async () => {
  const planted = await materializePlantedFixture(root);
  try {
    const lock = fs.readFileSync(path.join(planted.dir, "package-lock.json"), "utf8");
    assert.match(lock, /"lodash": "4\.17\.15"/);
    assert.equal(fs.existsSync(path.join(planted.dir, "package-lock.template.json")), false);
    assert.equal(fs.existsSync(path.join(planted.dir, ".github", "workflows", "unsafe.yml")), true);
  } finally {
    await planted.cleanup();
  }
  assert.equal(fs.existsSync(path.join(root, "fixtures", "planted-agent", "package-lock.json")), false);
});

import assert from "node:assert/strict";
import test from "node:test";
import { parseTrivy } from "../src/scanners/parsers.ts";

test("trivy JSON with no Results is an empty scan, not a parse failure", () => {
  const findings = parseTrivy(JSON.stringify({ SchemaVersion: 2, ArtifactName: "." }), "/tmp/repo");
  assert.deepEqual(findings, []);
});

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runIsolated } from "../src/process/run-isolated.ts";
import { assertTreeSafe, TreeRejected } from "../src/scan/tree.ts";

test("runs a tool without a shell and keeps argument text literal", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-home-"));
  const result = await runIsolated({
    command: "/bin/echo",
    args: ["hello; rm -rf /"],
    cwd: home,
    homeDir: home,
    timeoutMs: 5_000,
    maxOutputBytes: 10_000,
  });
  assert.equal(result.ok, true);
  if (result.ok) {
    assert.match(result.stdout, /hello; rm -rf \//);
  }
  fs.rmSync(home, { recursive: true, force: true });
});

test("an aborted scan stops the child process", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-home-"));
  const controller = new AbortController();
  const pending = runIsolated({
    command: "/bin/sleep",
    args: ["30"],
    cwd: home,
    homeDir: home,
    timeoutMs: 30_000,
    maxOutputBytes: 1_000,
    signal: controller.signal,
  });
  setTimeout(() => controller.abort(), 30);
  const result = await pending;
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.reason, "aborted");
    assert.ok(result.durationMs < 2_000);
  }
  fs.rmSync(home, { recursive: true, force: true });
});

test("stops a tool that exceeds its time limit", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-home-"));
  const result = await runIsolated({
    command: "/bin/sleep",
    args: ["5"],
    cwd: home,
    homeDir: home,
    timeoutMs: 300,
    maxOutputBytes: 1_000,
  });
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.reason, "timeout");
  }
  fs.rmSync(home, { recursive: true, force: true });
});

test("refuses a symlink that leaves the checkout", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-tree-"));
  fs.symlinkSync("/etc/passwd", path.join(root, "escape"));
  assert.throws(() => assertTreeSafe(root, { maxFiles: 10, maxBytes: 1_000_000 }), TreeRejected);
  fs.rmSync(root, { recursive: true, force: true });
});

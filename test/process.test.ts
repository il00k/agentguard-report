import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runIsolated } from "../src/process/run-isolated.ts";
import { runEngine } from "../src/scanners/run-engine.ts";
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

test("canceling one scan does not poison the shared version probe", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-"));
  const name = "agverprobe";
  const script = path.join(dir, name);
  fs.writeFileSync(script, "#!/bin/sh\nif [ \"${1:-}\" = scan ]; then printf '[]\\n'; exit 0; fi\nsleep 0.4\nprintf 'probe-ok\\n'\n");
  fs.chmodSync(script, 0o755);
  const previous = process.env.AGENTGUARD_ENGINES;
  process.env.AGENTGUARD_ENGINES = dir;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-home-"));
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-repo-"));
  const controller = new AbortController();
  try {
    const canceled = runEngine({
      binaryName: name,
      versionArgs: [],
      scanArgs: ["scan"],
      context: { repoDir: repo, homeDir: home, rulesDir: dir, trivyCacheDir: dir, signal: controller.signal },
      timeoutMs: 5_000,
      acceptExit: (code) => code === 0,
      parse: () => [],
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    const shared = runEngine({
      binaryName: name,
      versionArgs: [],
      scanArgs: ["scan"],
      context: { repoDir: repo, homeDir: home, rulesDir: dir, trivyCacheDir: dir },
      timeoutMs: 5_000,
      acceptExit: (code) => code === 0,
      parse: () => [],
    });
    controller.abort();
    const first = await canceled;
    assert.equal(first.status.state, "timeout");
    const second = await shared;
    assert.equal(second.status.state, "ok");
    assert.equal(second.status.detail, "probe-ok");
  } finally {
    if (previous === undefined) {
      delete process.env.AGENTGUARD_ENGINES;
    } else {
      process.env.AGENTGUARD_ENGINES = previous;
    }
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("a version probe survives deletion of the scan home", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-home-bin-"));
  const name = "agverhome";
  const script = path.join(dir, name);
  fs.writeFileSync(
    script,
    "#!/bin/sh\nif [ \"${1:-}\" = scan ]; then printf '[]\\n'; exit 0; fi\nsleep 0.4\nif [ ! -d \"$HOME\" ]; then exit 1; fi\nprintf 'probe-ok\\n'\n",
  );
  fs.chmodSync(script, 0o755);
  const previous = process.env.AGENTGUARD_ENGINES;
  process.env.AGENTGUARD_ENGINES = dir;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-scan-home-"));
  const other = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-other-home-"));
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-probe-home-repo-"));
  const controller = new AbortController();
  try {
    const canceled = runEngine({
      binaryName: name,
      versionArgs: [],
      scanArgs: ["scan"],
      context: { repoDir: repo, homeDir: home, rulesDir: dir, trivyCacheDir: dir, signal: controller.signal },
      timeoutMs: 5_000,
      acceptExit: (code) => code === 0,
      parse: () => [],
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    const shared = runEngine({
      binaryName: name,
      versionArgs: [],
      scanArgs: ["scan"],
      context: { repoDir: repo, homeDir: other, rulesDir: dir, trivyCacheDir: dir },
      timeoutMs: 5_000,
      acceptExit: (code) => code === 0,
      parse: () => [],
    });
    controller.abort();
    const first = await canceled;
    assert.equal(first.status.state, "timeout");
    fs.rmSync(home, { recursive: true, force: true });
    const second = await shared;
    assert.equal(second.status.state, "ok");
    assert.equal(second.status.detail, "probe-ok");
  } finally {
    if (previous === undefined) {
      delete process.env.AGENTGUARD_ENGINES;
    } else {
      process.env.AGENTGUARD_ENGINES = previous;
    }
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(other, { recursive: true, force: true });
    fs.rmSync(repo, { recursive: true, force: true });
  }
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

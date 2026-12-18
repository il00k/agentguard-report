import assert from "node:assert/strict";
import test from "node:test";
import { buildCloneArgs, parsePublicGitHubRepo } from "../src/boundary/github-url.ts";

test("accepts a public repository root and ignores a trailing .git", () => {
  const parsed = parsePublicGitHubRepo("https://github.com/Cfgaudit/cfgaudit.git");
  assert.equal(parsed.ok, true);
  if (!parsed.ok) {
    return;
  }
  assert.equal(parsed.repo.owner, "Cfgaudit");
  assert.equal(parsed.repo.repo, "cfgaudit");
  assert.equal(parsed.repo.cloneUrl, "https://github.com/Cfgaudit/cfgaudit.git");
  const args = buildCloneArgs(parsed.repo, "/tmp/dest");
  assert.equal(args.at(-3), "--");
  assert.equal(args.at(-2), parsed.repo.cloneUrl);
  assert.equal(args.includes("core.symlinks=false"), true);
  assert.equal(args.includes("core.hooksPath=/dev/null"), true);
});

test("rejects hosts, credentials, traversal, and extra paths", () => {
  const rejected = [
    "http://github.com/a/b",
    "https://user:token@github.com/a/b",
    "https://github.com.evil/a/b",
    "https://127.0.0.1/a/b",
    "https://github.com/a/../../etc/passwd",
    "https://github.com/a/b/c",
    "https://github.com/a/b?x=1",
    "file:///etc/passwd",
    "https://github.com/a/b%2F..%2F",
    "ssh://git@github.com/a/b",
    "https://github.com/a/b;touch",
  ];
  for (const url of rejected) {
    const parsed = parsePublicGitHubRepo(url);
    assert.equal(parsed.ok, false, url);
  }
});

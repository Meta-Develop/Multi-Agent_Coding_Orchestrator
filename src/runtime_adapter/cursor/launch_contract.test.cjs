"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { validateManagedCursorLaunch } = require("./launch_contract.cjs");

// Synthetic launch-only fixtures. No CLI or provider is invoked.
const boundRoot = path.resolve("synthetic-cursor-package");
const valid = { argv: ["acp"], root: boundRoot, boundRoot };

test("exact managed ACP argv and bound package root are retained immutably", () => {
  const argv = ["acp"];
  const launch = validateManagedCursorLaunch({ ...valid, argv });
  argv.push("--workspace", path.dirname(boundRoot));
  assert.deepEqual(launch.argv, ["acp"]);
  assert.equal(launch.root, boundRoot);
  assert.ok(Object.isFrozen(launch));
  assert.ok(Object.isFrozen(launch.argv));
});

test("print/editor/worker/resume/delegation and widened worktree flags are refused", () => {
  for (const argv of [[], null, "acp", ["cursor"], ["-p"], ["--help"],
    ["worker", "start"], ["acp", "--resume", "old-session"],
    ["acp", "--workspace", path.dirname(boundRoot)],
    ["acp", "--subagents"], ["acp", "delegate"], ["acp", "--", "prompt"],
    ["acp", "--output-format", "stream-json"]]) {
    assert.throws(() => validateManagedCursorLaunch({ ...valid, argv }), /exactly/);
  }
});

test("ambient root overrides cannot redirect the source-bound package", () => {
  for (const root of [undefined, null, "", ".", "relative/package", `${boundRoot}\0`,
    path.dirname(boundRoot), `${boundRoot}-sibling`, path.join(boundRoot, "nested")]) {
    assert.throws(() => validateManagedCursorLaunch({ ...valid, root }), /source binding/);
  }
});

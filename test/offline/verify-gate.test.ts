import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("verify installs the locked dependencies before any other step", async () => {
  const { scripts } = JSON.parse(await readFile("package.json", "utf8")) as { scripts: Record<string, string> };
  const steps = scripts.verify.split(" && ");
  assert.equal(steps[0], "npm run install:locked");
  assert.equal(scripts["install:locked"], "npm ci --ignore-scripts");
});

test("the test script runs the skip guard reporter alongside the spec reporter", async () => {
  const { scripts } = JSON.parse(await readFile("package.json", "utf8")) as { scripts: Record<string, string> };
  assert.match(scripts.test, /--test-reporter=spec --test-reporter-destination=stdout --test-reporter=\.\/dist\/test\/support\/skip-guard-reporter\.js --test-reporter-destination=stderr/);
  assert.equal(scripts.verify.split(" && ").includes("npm test"), true);
});

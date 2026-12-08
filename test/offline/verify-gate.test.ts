import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("verify installs the locked dependencies before any other step", async () => {
  const { scripts } = JSON.parse(await readFile("package.json", "utf8")) as { scripts: Record<string, string> };
  const steps = scripts.verify.split(" && ");
  assert.equal(steps[0], "npm run install:locked");
  assert.equal(scripts["install:locked"], "npm ci --ignore-scripts");
});

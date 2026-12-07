import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { undiscoveredTests } from "../support/test-discovery.js";

test("every file under test/ outside helper folders is discovered by the npm test glob", async () => {
  const missed = await undiscoveredTests(".");
  assert.deepEqual(missed, [], `not matched by dist/test/**/*.test.js after compilation: ${missed.join(", ")}`);
});

test("a nested test file inside a helper folder is reported", async () => {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-discovery-"));
  try {
    await mkdir(join(root, "test", "support", "nested"), { recursive: true });
    await writeFile(join(root, "test", "support", "helper.ts"), "");
    await writeFile(join(root, "test", "support", "nested", "stray.test.ts"), "");
    assert.deepEqual(await undiscoveredTests(root), ["test/support/nested/stray.test.ts"]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

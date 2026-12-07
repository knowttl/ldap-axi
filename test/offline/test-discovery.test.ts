import assert from "node:assert/strict";
import { readdir } from "node:fs/promises";
import { join, posix } from "node:path";
import test from "node:test";

const HELPER_DIRECTORIES = new Set(["test/support", "test/fixtures"]);
const SOURCE_FILE = /\.(ts|mts|cts|js|mjs|cjs)$/;
const RUNNABLE = /^test\/[^/]+\/[^/]+\.test\.ts$/;

async function sourceFiles(directory: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = posix.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!HELPER_DIRECTORIES.has(path) && path !== "test/local-directory/openldap") found.push(...(await sourceFiles(path)));
    } else if (SOURCE_FILE.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
}

test("every file under test/ outside helper folders is discovered by the npm test glob", async () => {
  const files = await sourceFiles(join("test").replaceAll("\\", "/"));
  const missed = files.filter(file => !RUNNABLE.test(file));
  assert.deepEqual(missed, [], `not matched by dist/test/**/*.test.js after compilation: ${missed.join(", ")}`);
});

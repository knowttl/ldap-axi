import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { undiscoveredTests } from "../support/test-discovery.js";

test("every file under test/ outside helper folders is discovered by the npm test glob", async () => {
  const missed = await undiscoveredTests(".");
  assert.deepEqual(missed, [], `not run by dist/test/**/*.test.js, or test-named inside a helper folder: ${missed.join(", ")}`);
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

for (const file of ["scratch.node.ts", "support/scratch.node.ts", "support/scratch.spec.ts", "support/scratch.test.ts", "fixtures/scratch.node.ts", "offline/scratch.spec.ts", "offline/scratch.test.tsx", "offline/scratch.test.mts", "offline/deep/scratch.spec.ts"]) {
  test(`test/${file} is reported by name`, async () => {
    const root = await mkdtemp(join(tmpdir(), "ldap-axi-discovery-"));
    try {
      await mkdir(join(root, "test", "support"), { recursive: true });
      await mkdir(join(root, "test", "fixtures"), { recursive: true });
      await mkdir(join(root, "test", "offline", "deep"), { recursive: true });
      await writeFile(join(root, "test", file), "");
      assert.deepEqual(await undiscoveredTests(root), [`test/${file}`]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
}

for (const file of ["scratch.test.ts", "offline/ok.test.ts", "offline/deep/scratch.test.ts"]) {
  test(`test/${file} is run by the recursive discovery glob and is not reported`, async () => {
    const root = await mkdtemp(join(tmpdir(), "ldap-axi-discovery-"));
    try {
      await mkdir(join(root, "test", "offline", "deep"), { recursive: true });
      await writeFile(join(root, "test", file), "");
      assert.deepEqual(await undiscoveredTests(root), []);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
}

test("the npm test script quotes its glob so every shell expands it recursively", async () => {
  const scripts = JSON.parse(await readFile("package.json", "utf8")).scripts as Record<string, string>;
  assert.ok(scripts.test?.includes('"dist/test/**/*.test.js"'));
});

test("a runnable test and a plain helper are not reported", async () => {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-discovery-"));
  try {
    await mkdir(join(root, "test", "support"), { recursive: true });
    await mkdir(join(root, "test", "offline"), { recursive: true });
    await writeFile(join(root, "test", "support", "helper.ts"), "");
    await writeFile(join(root, "test", "offline", "ok.test.ts"), "");
    assert.deepEqual(await undiscoveredTests(root), []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

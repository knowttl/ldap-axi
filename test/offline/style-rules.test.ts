import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { COMMENT_BASELINE, baselineProblems, commentProblems, dashProblems, missingBaselineFiles, repoStyleProblems } from "../support/style-rules.js";

const EM = String.fromCharCode(0x2014);
const EN = String.fromCharCode(0x2013);

test("the repository has no comments outside the baseline and no em or en dashes", async () => {
  assert.deepEqual(await repoStyleProblems("."), []);
});

test("every baselined file still exists", async () => {
  assert.deepEqual(await missingBaselineFiles("."), []);
});

test("a baseline entry for a missing file is reported", async () => {
  const found = await missingBaselineFiles(".", { "src/does-not-exist.ts": ["// x"] });
  assert.equal(found.length, 1);
  assert.ok(found[0]?.includes("src/does-not-exist.ts"));
});

test("a comment line outside the baseline fails and a listed one passes", () => {
  assert.deepEqual(baselineProblems("src/a.ts", "// kept\nexport const a = 1;\n", ["// kept"]), []);
  assert.equal(baselineProblems("src/a.ts", "// kept\n// added\nexport const a = 1;\n", ["// kept"]).length, 1);
});

test("a baseline entry whose comment was removed fails until the baseline shrinks", () => {
  const found = baselineProblems("src/a.ts", "export const a = 1;\n", ["// kept"]);
  assert.equal(found.length, 1);
  assert.ok(found[0]?.includes("stale baseline"));
});

test("an em dash fails and names the file", () => {
  const found = dashProblems("docs/x.md", `a ${EM} b\n`);
  assert.equal(found.length, 1);
  assert.ok(found[0]?.includes("docs/x.md"));
});

test("an en dash fails", () => {
  assert.equal(dashProblems("docs/x.md", `1${EN}2\n`).length, 1);
});

test("a plain hyphen passes", () => {
  assert.deepEqual(dashProblems("docs/x.md", "a - b\n"), []);
});

for (const [name, source] of [
  ["a line comment", "// note\nexport const a = 1;\n"],
  ["a trailing comment", "export const a = 1; // note\n"],
  ["a block comment", "/* note */\nexport const a = 1;\n"],
  ["a doc comment", "/** note */\nexport const a = 1;\n"],
] as const) {
  test(`${name} fails`, () => {
    const found = commentProblems("src/a.ts", source);
    assert.equal(found.length, 1);
    assert.ok(found[0]?.includes("src/a.ts"));
  });
}

for (const [name, source] of [
  ["a url inside a string", 'export const a = "https://example.test/x";\n'],
  ["slashes inside a template", "export const a = `//${1}//`;\n"],
  ["an eslint directive", "// eslint-disable-next-line no-console\nexport const a = 1;\n"],
  ["a ts directive", "// @ts-expect-error reason\nexport const a: number = \"x\";\n"],
  ["a shebang", "#!/usr/bin/env node\nexport const a = 1;\n"],
] as const) {
  test(`${name} passes`, () => {
    assert.deepEqual(commentProblems("src/a.ts", source), []);
  });
}

test("a new commented source file outside the baseline fails the repository scan", async () => {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-style-"));
  try {
    await mkdir(join(root, "src"), { recursive: true });
    await writeFile(join(root, "src", "fresh.ts"), "// note\nexport const a = 1;\n");
    const found = await repoStyleProblems(root);
    assert.equal(found.length, 1);
    assert.ok(found[0]?.includes("src/fresh.ts"));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a dash in a new markdown file fails the repository scan", async () => {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-style-"));
  try {
    await mkdir(join(root, "docs"), { recursive: true });
    await writeFile(join(root, "docs", "fresh.md"), `a ${EM} b\n`);
    const found = await repoStyleProblems(root);
    assert.equal(found.length, 1);
    assert.ok(found[0]?.includes("docs/fresh.md"));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a new comment added to a baselined file fails the repository scan", async () => {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-style-"));
  try {
    await mkdir(join(root, "src"), { recursive: true });
    const [existing] = COMMENT_BASELINE["src/core.ts"] ?? [];
    assert.ok(existing);
    await writeFile(join(root, "src", "core.ts"), `${existing}\n// brand new note\nexport const a = 1;\n`);
    const found = await repoStyleProblems(root);
    assert.equal(found.length, 1);
    assert.ok(found[0]?.includes("src/core.ts"));
    assert.ok(found[0]?.includes("// brand new note"));
    assert.ok(!found.some(problem => problem.includes("stale baseline")));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a baselined file that dropped its comments reports a stale baseline", async () => {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-style-"));
  try {
    await mkdir(join(root, "src"), { recursive: true });
    await writeFile(join(root, "src", "core.ts"), "export const a = 1;\n");
    const found = await repoStyleProblems(root);
    assert.ok(found.some(problem => problem.includes("src/core.ts") && problem.includes("stale baseline")));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

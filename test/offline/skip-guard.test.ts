import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { APPROVED_SKIPS, findUnapprovedSkips, type TestEvent } from "../support/skip-guard.js";

const reporter = fileURLToPath(new URL("../support/skip-guard-reporter.js", import.meta.url));
const root = resolve(".");

function pass(file: string, name: string, extra: Record<string, unknown>): TestEvent {
  return { type: "test:pass", data: { file: join(root, file), name, ...extra } };
}

async function runSeeded(source: string): Promise<{ status: number | null; output: string }> {
  const directory = await mkdtemp(join(tmpdir(), "ldap-axi-skip-guard-"));
  try {
    const file = join(directory, "seeded.test.mjs");
    await writeFile(file, source);
    const environment = { ...process.env };
    delete environment.NODE_TEST_CONTEXT;
    const result = spawnSync(process.execPath, ["--test", `--test-reporter=${reporter}`, file], { encoding: "utf8", env: environment });
    return { status: result.status, output: `${result.stdout}${result.stderr}` };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

test("an unlisted skip fails and names the test", async () => {
  const seeded = await runSeeded('import test from "node:test";\ntest("seeded unlisted skip", { skip: true }, () => {});\n');
  assert.notEqual(seeded.status, 0);
  assert.match(seeded.output, /unapproved skip: .*seeded\.test\.mjs > seeded unlisted skip/);
});

test("a skip with a reason, a todo, and a runtime t.skip all fail", async () => {
  const seeded = await runSeeded([
    'import test from "node:test";',
    'test("with reason", { skip: "later" }, () => {});',
    'test("marked todo", { todo: true }, () => {});',
    'test("runtime skip", t => { t.skip("later"); });',
    "",
  ].join("\n"));
  assert.notEqual(seeded.status, 0);
  assert.match(seeded.output, /unapproved skip: .* > with reason \(later\)/);
  assert.match(seeded.output, /unapproved todo: .* > marked todo/);
  assert.match(seeded.output, /unapproved skip: .* > runtime skip \(later\)/);
  assert.match(seeded.output, /3 skipped or todo test/);
});

test("a run with no skipped or todo tests exits zero", async () => {
  const seeded = await runSeeded('import test from "node:test";\ntest("plain", () => {});\ntest("conditional", { skip: false }, () => {});\n');
  assert.equal(seeded.status, 0, seeded.output);
});

test("every approved opt-in container test is allowed with its exact file, name, and reason", () => {
  const container = APPROVED_SKIPS.filter(entry => entry.file.includes("local-directory"));
  assert.equal(container.length, 18);
  const events = container.map(entry => ({ type: "test:pass", data: { file: join(root, entry.file), name: entry.name, skip: entry.reason } }));
  assert.deepEqual(findUnapprovedSkips(events, root), []);
});

test("an approved name is refused under another reason, another file, or as a todo", () => {
  const [entry] = APPROVED_SKIPS;
  assert.ok(entry);
  const base = { file: join(root, entry.file), name: entry.name };
  assert.equal(findUnapprovedSkips([pass(entry.file, entry.name, { skip: "different reason" })], root).length, 1);
  assert.equal(findUnapprovedSkips([pass(entry.file, entry.name, { skip: true })], root).length, 1);
  assert.equal(findUnapprovedSkips([pass(entry.file, entry.name, { todo: entry.reason })], root).length, 1);
  assert.equal(findUnapprovedSkips([{ type: "test:pass", data: { ...base, file: join(root, "dist/test/offline/other.test.js"), skip: entry.reason } }], root).length, 1);
  assert.equal(findUnapprovedSkips([pass(entry.file, `${entry.name} extra`, { skip: entry.reason })], root).length, 1);
});

test("the Kerberos header skips are approved only while the headers are absent", () => {
  const sourceBuild = APPROVED_SKIPS.filter(entry => entry.applies);
  assert.equal(sourceBuild.length, 2);
  for (const entry of sourceBuild) {
    const found = findUnapprovedSkips([pass(entry.file, entry.name, { skip: entry.reason })], root, [entry]);
    assert.equal(found.length === 0, entry.applies?.());
    assert.equal(findUnapprovedSkips([pass(entry.file, entry.name, { skip: entry.reason })], root, [{ ...entry, applies: () => false }]).length, 1);
  }
});

test("passing tests without skip or todo are ignored", () => {
  assert.deepEqual(findUnapprovedSkips([pass("dist/test/offline/a.test.js", "plain", {}), { type: "test:start", data: { name: "x" } }], root), []);
});

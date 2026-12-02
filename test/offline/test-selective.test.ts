import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

interface DependencyGraph {
  allTests: string[];
  reverseImports: Map<string, Set<string>>;
}

interface SelectivePlan {
  mode: "none" | "docs-only" | "selective" | "full";
  reason: string;
  changedFiles: string[];
  tests: string[];
  totalTests: number;
  runBuild: boolean;
  runLint: boolean;
  runPackagePrep: boolean;
  runSkillCheck: boolean;
}

const scriptPath = resolve("scripts/test-selective.ts");
const {
  FULL_SUITE_FILES,
  FULL_SUITE_PREFIXES,
  buildDependencyGraph,
  collectChangedFiles,
  planSelectiveRun,
} = await import(pathToFileURL(scriptPath).href) as {
  FULL_SUITE_FILES: Set<string>;
  FULL_SUITE_PREFIXES: string[];
  buildDependencyGraph: (rootDir?: string) => DependencyGraph;
  collectChangedFiles: (baseRef?: string, rootDir?: string) => string[] | null;
  planSelectiveRun: (changedFiles: string[], graph: DependencyGraph) => SelectivePlan;
};

const graph = buildDependencyGraph();

test("empty diff skips build, lint, and tests", () => {
  const plan = planSelectiveRun([], graph);
  assert.equal(plan.mode, "none");
  assert.deepEqual(plan.tests, []);
  assert.equal(plan.runBuild, false);
  assert.equal(plan.runLint, false);
});

test("documentation diffs including README and docs guides skip tests", () => {
  for (const files of [
    ["README.md"],
    ["docs/configuration.md"],
    ["docs/commands.md"],
    ["docs/safety.md", "docs/kerberos.md", "AGENTS.md", "CONTRIBUTING.md"],
  ]) {
    const plan = planSelectiveRun(files, graph);
    assert.equal(plan.mode, "docs-only", files.join(", "));
    assert.deepEqual(plan.tests, [], files.join(", "));
    assert.equal(plan.runBuild, false, files.join(", "));
    assert.equal(plan.runLint, false, files.join(", "));
    assert.equal(plan.runSkillCheck, false, files.join(", "));
  }
});

test("shipped skill files run skill tests and skill check", () => {
  for (const file of ["skills/ldap-axi/SKILL.md", ".agents/skills/axi/SKILL.md"]) {
    const plan = planSelectiveRun([file], graph);
    assert.equal(plan.mode, "selective", file);
    assert.deepEqual(plan.tests, ["test/offline/skill.test.ts"], file);
    assert.equal(plan.runSkillCheck, true, file);
  }
});

test("leaf source changes select affected command and CLI tests without dragging in unrelated CLI suites", () => {
  const dnPlan = planSelectiveRun(["src/directory/dn.ts"], graph);
  assert.equal(dnPlan.mode, "selective");
  assert.ok(dnPlan.tests.includes("test/offline/dn.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/identity.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/user-commands.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/readme.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/setup.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/skill-hint.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/package.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/credentials.test.ts"));
  assert.equal(dnPlan.runPackagePrep, false);

  const setupPlan = planSelectiveRun(["src/setup.ts"], graph);
  assert.equal(setupPlan.mode, "selective");
  assert.ok(setupPlan.tests.includes("test/offline/setup.test.ts"));
  assert.ok(!setupPlan.tests.includes("test/offline/dn.test.ts"));

  const hintPlan = planSelectiveRun(["src/skill-hint.ts"], graph);
  assert.equal(hintPlan.mode, "selective");
  assert.ok(hintPlan.tests.includes("test/offline/skill-hint.test.ts"));

  const versionPlan = planSelectiveRun(["src/version.ts"], graph);
  assert.equal(versionPlan.mode, "selective");
  assert.ok(versionPlan.tests.includes("test/offline/package.test.ts"));
  assert.equal(versionPlan.runPackagePrep, true);

  const tracePlan = planSelectiveRun(["src/directory/trace.ts"], graph);
  assert.equal(tracePlan.mode, "selective");
  assert.ok(tracePlan.tests.includes("test/offline/trace.test.ts"));
});

test("unscoped CLI subprocess tests are conservatively selected for leaves reachable from cli.ts", async () => {
  const repo = await mkdtemp(join(tmpdir(), "ldap-axi-selective-cli-graph-"));
  try {
    await mkdir(join(repo, "src"), { recursive: true });
    await mkdir(join(repo, "test/offline"), { recursive: true });
    await writeFile(join(repo, "src/leaf.ts"), "export const value = 1;\n");
    await writeFile(join(repo, "src/cli.ts"), 'import { value } from "./leaf.js";\nexport const out = value;\n');
    await writeFile(join(repo, "test/offline/leaf.test.ts"), 'import { value } from "../../src/leaf.js";\nvoid value;\n');
    await writeFile(join(repo, "test/offline/custom-cli.test.ts"), 'const bin = "dist/src/cli.js";\nvoid bin;\n');

    const localGraph = buildDependencyGraph(repo);
    const plan = planSelectiveRun(["src/leaf.ts"], localGraph);
    assert.equal(plan.mode, "selective");
    assert.deepEqual(plan.tests, ["test/offline/custom-cli.test.ts", "test/offline/leaf.test.ts"]);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("every explicit shared or core file and prefix falls back to the full suite", () => {
  for (const file of FULL_SUITE_FILES) {
    const plan = planSelectiveRun([file], graph);
    assert.equal(plan.mode, "full", file);
    assert.deepEqual(plan.tests, graph.allTests, file);
    assert.equal(plan.runPackagePrep, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }

  for (const prefix of FULL_SUITE_PREFIXES) {
    const sample = `${prefix}example.ts`;
    const plan = planSelectiveRun([sample], graph);
    assert.equal(plan.mode, "full", sample);
    assert.deepEqual(plan.tests, graph.allTests, sample);
  }

  const mixed = planSelectiveRun(["docs/safety.md", "package-lock.json"], graph);
  assert.equal(mixed.mode, "full");

  const unclassified = planSelectiveRun([".no-mistakes.yaml"], graph);
  assert.equal(unclassified.mode, "full");
});

test("renaming a shared fixture into docs reports both paths and triggers full-suite fallback", async () => {
  const repo = await mkdtemp(join(tmpdir(), "ldap-axi-selective-rename-"));
  try {
    const git = (args: string[]) => execFileSync("git", args, { cwd: repo, encoding: "utf8", stdio: "pipe" });
    git(["init"]);
    git(["config", "user.email", "test@example.test"]);
    git(["config", "user.name", "Test"]);
    await mkdir(join(repo, "test/support"), { recursive: true });
    await mkdir(join(repo, "docs"), { recursive: true });
    await writeFile(join(repo, "test/support/helper.ts"), "export const fixture = 1;\n");
    git(["add", "test/support/helper.ts"]);
    git(["commit", "-m", "init"]);
    const baseSha = git(["rev-parse", "HEAD"]).trim();
    git(["mv", "test/support/helper.ts", "docs/helper.md"]);
    git(["commit", "-m", "move fixture into docs"]);

    const changed = collectChangedFiles(baseSha, repo);
    assert.ok(changed !== null);
    assert.ok(changed.includes("test/support/helper.ts"));
    assert.ok(changed.includes("docs/helper.md"));
    const plan = planSelectiveRun(changed, graph);
    assert.equal(plan.mode, "full");
    assert.match(plan.reason, /test\/support\/helper\.ts/);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("non-ASCII documentation paths stay unquoted and classify as docs-only", async () => {
  const repo = await mkdtemp(join(tmpdir(), "ldap-axi-selective-utf8-"));
  try {
    const git = (args: string[]) => execFileSync("git", args, { cwd: repo, encoding: "utf8", stdio: "pipe" });
    git(["init"]);
    git(["config", "user.email", "test@example.test"]);
    git(["config", "user.name", "Test"]);
    await mkdir(join(repo, "docs"), { recursive: true });
    await writeFile(join(repo, "docs/base.md"), "base\n");
    git(["add", "docs/base.md"]);
    git(["commit", "-m", "init"]);
    const baseSha = git(["rev-parse", "HEAD"]).trim();

    await writeFile(join(repo, "docs/café.md"), "tracked non-ascii\n");
    git(["add", "docs/café.md"]);
    git(["commit", "-m", "add non-ascii doc"]);
    await writeFile(join(repo, "docs/naïve.md"), "untracked non-ascii\n");

    const changed = collectChangedFiles(baseSha, repo);
    assert.ok(changed !== null);
    assert.ok(changed.includes("docs/café.md"), JSON.stringify(changed));
    assert.ok(changed.includes("docs/naïve.md"), JSON.stringify(changed));
    const plan = planSelectiveRun(changed, graph);
    assert.equal(plan.mode, "docs-only");
    assert.deepEqual(plan.tests, []);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("direct edits to offline test files select those files and prepare package archives when needed", () => {
  const unitTest = planSelectiveRun(["test/offline/dn.test.ts"], graph);
  assert.equal(unitTest.mode, "selective");
  assert.deepEqual(unitTest.tests, ["test/offline/dn.test.ts"]);
  assert.equal(unitTest.runPackagePrep, false);

  const packageTest = planSelectiveRun(["test/offline/package.test.ts"], graph);
  assert.equal(packageTest.mode, "selective");
  assert.deepEqual(packageTest.tests, ["test/offline/package.test.ts"]);
  assert.equal(packageTest.runPackagePrep, true);
});

test("selective CLI falls back safely when the diff base cannot be resolved and rejects unknown flags", () => {
  const missingBase = spawnSync(process.execPath, [scriptPath, "--base", "nonexistent-selective-ref", "--dry-run"], {
    encoding: "utf8",
  });
  assert.equal(missingBase.status, 0, missingBase.stderr);
  assert.match(missingBase.stdout, /selective: mode=full \(unable to resolve diff base nonexistent-selective-ref\)/);

  const badFlag = spawnSync(process.execPath, [scriptPath, "--unknown-flag"], {
    encoding: "utf8",
  });
  assert.equal(badFlag.status, 2);
});

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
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
  planSelectiveRun,
} = await import(pathToFileURL(scriptPath).href) as {
  FULL_SUITE_FILES: Set<string>;
  FULL_SUITE_PREFIXES: string[];
  buildDependencyGraph: (rootDir?: string) => DependencyGraph;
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

test("pure documentation diffs skip tests", () => {
  const plan = planSelectiveRun(["docs/safety.md", "docs/kerberos.md", "AGENTS.md", "CONTRIBUTING.md"], graph);
  assert.equal(plan.mode, "docs-only");
  assert.deepEqual(plan.tests, []);
  assert.equal(plan.runBuild, false);
  assert.equal(plan.runLint, false);
});

test("tested documentation and generated skill files run their covering checks", () => {
  const configGuide = planSelectiveRun(["docs/configuration.md"], graph);
  assert.equal(configGuide.mode, "selective");
  assert.deepEqual(configGuide.tests, ["test/offline/readme.test.ts"]);
  assert.equal(configGuide.runSkillCheck, false);

  for (const file of ["README.md", "docs/commands.md", "skills/ldap-axi/SKILL.md", ".agents/skills/axi/SKILL.md"]) {
    const plan = planSelectiveRun([file], graph);
    assert.equal(plan.mode, "selective", file);
    assert.deepEqual(plan.tests, ["test/offline/skill.test.ts"], file);
    assert.equal(plan.runSkillCheck, true, file);
  }
});

test("leaf source changes follow imports to affected tests without running unrelated slow suites", () => {
  const dnPlan = planSelectiveRun(["src/directory/dn.ts"], graph);
  assert.equal(dnPlan.mode, "selective");
  assert.ok(dnPlan.tests.includes("test/offline/dn.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/identity.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/package.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/skill-hint.test.ts"));
  assert.equal(dnPlan.runPackagePrep, false);

  const uacPlan = planSelectiveRun(["src/directory/uac.ts"], graph);
  assert.equal(uacPlan.mode, "selective");
  assert.ok(uacPlan.tests.includes("test/offline/ad-decode.test.ts"));
  assert.ok(uacPlan.tests.includes("test/offline/user-commands.test.ts"));
  assert.ok(!uacPlan.tests.includes("test/offline/package.test.ts"));
  assert.ok(!uacPlan.tests.includes("test/offline/skill-hint.test.ts"));

  const tracePlan = planSelectiveRun(["src/directory/trace.ts"], graph);
  assert.equal(tracePlan.mode, "selective");
  assert.ok(tracePlan.tests.includes("test/offline/trace.test.ts"));

  const setupPlan = planSelectiveRun(["src/setup.ts"], graph);
  assert.equal(setupPlan.mode, "selective");
  assert.ok(setupPlan.tests.includes("test/offline/setup.test.ts"));

  const hintPlan = planSelectiveRun(["src/skill-hint.ts"], graph);
  assert.equal(hintPlan.mode, "selective");
  assert.ok(hintPlan.tests.includes("test/offline/skill-hint.test.ts"));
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

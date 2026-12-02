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
  unresolvedImportFiles: string[];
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

interface SelectivePlanOptions {
  readmeGeneratedChanged?: boolean;
}

const scriptPath = resolve("scripts/test-selective.ts");
const {
  FULL_SUITE_FILES,
  FULL_SUITE_PREFIXES,
  buildDependencyGraph,
  collectChangedFiles,
  hasReadmeGeneratedRegionChanged,
  planSelectiveRun,
} = await import(pathToFileURL(scriptPath).href) as {
  FULL_SUITE_FILES: Set<string>;
  FULL_SUITE_PREFIXES: string[];
  buildDependencyGraph: (rootDir?: string) => DependencyGraph;
  collectChangedFiles: (baseRef?: string, rootDir?: string) => string[] | null;
  hasReadmeGeneratedRegionChanged: (baseRef?: string, rootDir?: string) => boolean;
  planSelectiveRun: (
    changedFiles: string[],
    graph: DependencyGraph,
    options?: SelectivePlanOptions,
  ) => SelectivePlan;
};

const staticGraph: DependencyGraph = {
  allTests: [
    "test/offline/architecture.test.ts",
    "test/offline/dn.test.ts",
    "test/offline/package.test.ts",
    "test/offline/readme.test.ts",
    "test/offline/skill.test.ts",
    "test/offline/test-selective.test.ts",
  ],
  reverseImports: new Map(),
  unresolvedImportFiles: [],
};

test("empty diff skips build, lint, and tests", () => {
  const plan = planSelectiveRun([], staticGraph);
  assert.equal(plan.mode, "none");
  assert.deepEqual(plan.tests, []);
  assert.equal(plan.runBuild, false);
  assert.equal(plan.runLint, false);
});

test("prose-only documentation diffs skip tests", () => {
  for (const files of [
    ["docs/safety.md"],
    ["docs/kerberos.md"],
    ["DESIGN.md"],
    ["design/README.md"],
    ["DESIGN.md", "design/README.md", "docs/safety.md"],
    ["AGENTS.md"],
    ["CONTRIBUTING.md"],
    ["SECURITY.md", "CHANGELOG.md", "LICENSE"],
    ["docs/safety.md", "docs/kerberos.md", "AGENTS.md", "CONTRIBUTING.md"],
  ]) {
    const plan = planSelectiveRun(files, staticGraph);
    assert.equal(plan.mode, "docs-only", files.join(", "));
    assert.deepEqual(plan.tests, [], files.join(", "));
    assert.equal(plan.runBuild, false, files.join(", "));
    assert.equal(plan.runLint, false, files.join(", "));
    assert.equal(plan.runSkillCheck, false, files.join(", "));
  }

  const readmeProse = planSelectiveRun(["README.md"], staticGraph, { readmeGeneratedChanged: false });
  assert.equal(readmeProse.mode, "docs-only");
  assert.deepEqual(readmeProse.tests, []);
  assert.equal(readmeProse.runBuild, false);
  assert.equal(readmeProse.runLint, false);
  assert.equal(readmeProse.runSkillCheck, false);
});

test("checked generated guidance artifacts run skill check and matching tests", () => {
  const publicSkill = planSelectiveRun(["skills/ldap-axi/SKILL.md"], staticGraph);
  assert.equal(publicSkill.mode, "selective");
  assert.deepEqual(publicSkill.tests, ["test/offline/package.test.ts", "test/offline/skill.test.ts"]);
  assert.equal(publicSkill.runBuild, true);
  assert.equal(publicSkill.runLint, true);
  assert.equal(publicSkill.runPackagePrep, true);
  assert.equal(publicSkill.runSkillCheck, true);

  const agentSkill = planSelectiveRun([".agents/skills/axi/SKILL.md"], staticGraph);
  assert.equal(agentSkill.mode, "selective");
  assert.deepEqual(agentSkill.tests, ["test/offline/skill.test.ts"]);
  assert.equal(agentSkill.runBuild, true);
  assert.equal(agentSkill.runLint, true);
  assert.equal(agentSkill.runPackagePrep, false);
  assert.equal(agentSkill.runSkillCheck, true);

  for (const file of ["docs/commands.md", "README.md"]) {
    const plan = planSelectiveRun([file], staticGraph);
    assert.equal(plan.mode, "selective", file);
    assert.deepEqual(plan.tests, [], file);
    assert.equal(plan.runBuild, true, file);
    assert.equal(plan.runPackagePrep, false, file);
    assert.equal(plan.runSkillCheck, true, file);
  }
});

test("fixture-bearing Markdown takes precedence over docs-only and falls back to the full suite", () => {
  for (const file of ["docs/configuration.md", "test/offline/fixtures/expected.md"]) {
    const plan = planSelectiveRun([file], staticGraph);
    assert.equal(plan.mode, "full", file);
    assert.deepEqual(plan.tests, staticGraph.allTests, file);
    assert.equal(plan.runBuild, true, file);
    assert.equal(plan.runLint, true, file);
    assert.equal(plan.runPackagePrep, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }
});

test("dependency graph traverses src, test helpers, CLI consumers, architecture, and skill generator while excluding unrelated suites", async () => {
  const repo = await mkdtemp(join(tmpdir(), "ldap-axi-selective-graph-"));
  try {
    await mkdir(join(repo, "src"), { recursive: true });
    await mkdir(join(repo, "test/support"), { recursive: true });
    await mkdir(join(repo, "test/offline"), { recursive: true });
    await mkdir(join(repo, "scripts"), { recursive: true });

    await writeFile(join(repo, "src/feature-a.ts"), "export const a = 1;\n");
    await writeFile(join(repo, "src/feature-b.ts"), "export const b = 2;\n");
    await writeFile(join(repo, "src/feature-c.ts"), "export const c = 3;\n");
    await writeFile(join(repo, "src/feature-d.ts"), "export const d = 4;\n");
    await writeFile(join(repo, "src/feature-e.ts"), "export const e = 5;\n");
    await writeFile(join(repo, "src/unmapped.ts"), "export const unmapped = 0;\n");
    await writeFile(join(repo, "src/skill.ts"), "export const skill = 6;\n");
    await writeFile(join(repo, "src/setup.ts"), "export const setup = 7;\n");
    await writeFile(join(repo, "src/cli.ts"), [
      'import { a } from "./feature-a.js";',
      'import { setup } from "./setup.js";',
      "export const cli = a + setup;",
      "",
    ].join("\n"));
    await writeFile(join(repo, "test/support/fixtures.ts"), [
      'import { b } from "../../src/feature-b.js";',
      "export const fixture = b;",
      "",
    ].join("\n"));
    await writeFile(join(repo, "scripts/generate-skill.ts"), [
      'import { skill } from "../dist/src/skill.js";',
      'import { cli } from "../dist/src/cli.js";',
      "void skill; void cli;",
      "",
    ].join("\n"));
    await writeFile(join(repo, "test/offline/architecture.test.ts"), "export const arch = true;\n");
    await writeFile(join(repo, "test/offline/feature-a.test.ts"), 'import { a } from "../../src/feature-a.js";\nvoid a;\n');
    await writeFile(join(repo, "test/offline/feature-b.test.ts"), 'import { b } from "../../src/feature-b.js";\nvoid b;\n');
    await writeFile(join(repo, "test/offline/helper-consumer.test.ts"), 'import { fixture } from "../support/fixtures.js";\nvoid fixture;\n');
    await writeFile(join(repo, "test/offline/feature-c.test.ts"), 'import { c } from "../../src/feature-c.js";\nvoid c;\n');
    await writeFile(join(repo, "test/offline/feature-d.test.ts"), 'import { d } from "../../src/feature-d.js";\nvoid d;\n');
    await writeFile(join(repo, "test/offline/feature-e-direct.test.ts"), 'import { e } from "../../src/feature-e.js";\nvoid e;\n');
    await writeFile(join(repo, "test/offline/helper.ts"), 'import { e } from "../../src/feature-e.js";\nexport const helperValue = e;\n');
    await writeFile(join(repo, "test/offline/colocated.test.ts"), 'export async function load() { return import(`./helper.js`); }\n');
    await writeFile(join(repo, "test/offline/skill.test.ts"), 'import { skill } from "../../src/skill.js";\nvoid skill;\n');
    await writeFile(join(repo, "test/offline/setup.test.ts"), 'import { setup } from "../../src/setup.js";\nvoid setup;\n');
    await writeFile(join(repo, "test/offline/package.test.ts"), 'const bin = "dist/src/cli.js";\nvoid bin;\n');

    const fixtureGraph = buildDependencyGraph(repo);

    const featureAPlan = planSelectiveRun(["src/feature-a.ts"], fixtureGraph);
    assert.equal(featureAPlan.mode, "selective");
    assert.deepEqual(featureAPlan.tests, [
      "test/offline/architecture.test.ts",
      "test/offline/feature-a.test.ts",
      "test/offline/package.test.ts",
    ]);
    assert.equal(featureAPlan.runPackagePrep, true);
    assert.equal(featureAPlan.runSkillCheck, true);

    const featureBPlan = planSelectiveRun(["src/feature-b.ts"], fixtureGraph);
    assert.equal(featureBPlan.mode, "selective");
    assert.deepEqual(featureBPlan.tests, [
      "test/offline/architecture.test.ts",
      "test/offline/feature-b.test.ts",
      "test/offline/helper-consumer.test.ts",
    ]);
    assert.equal(featureBPlan.runPackagePrep, false);
    assert.equal(featureBPlan.runSkillCheck, false);

    const featureCPlan = planSelectiveRun(["src/feature-c.ts"], fixtureGraph);
    assert.equal(featureCPlan.mode, "selective");
    assert.deepEqual(featureCPlan.tests, [
      "test/offline/architecture.test.ts",
      "test/offline/feature-c.test.ts",
    ]);
    assert.ok(!featureCPlan.tests.includes("test/offline/feature-a.test.ts"));
    assert.ok(!featureCPlan.tests.includes("test/offline/feature-d.test.ts"));

    const featureEPlan = planSelectiveRun(["src/feature-e.ts"], fixtureGraph);
    assert.equal(featureEPlan.mode, "selective");
    assert.deepEqual(featureEPlan.tests, [
      "test/offline/architecture.test.ts",
      "test/offline/colocated.test.ts",
      "test/offline/feature-e-direct.test.ts",
    ]);

    const unmappedPlan = planSelectiveRun(["src/unmapped.ts"], fixtureGraph);
    assert.equal(unmappedPlan.mode, "full");
    assert.match(unmappedPlan.reason, /unmapped source file: src\/unmapped\.ts/);
    assert.deepEqual(unmappedPlan.tests, fixtureGraph.allTests);

    const skillPlan = planSelectiveRun(["src/skill.ts"], fixtureGraph);
    assert.equal(skillPlan.mode, "selective");
    assert.deepEqual(skillPlan.tests, [
      "test/offline/architecture.test.ts",
      "test/offline/skill.test.ts",
    ]);
    assert.equal(skillPlan.runSkillCheck, true);

    const setupPlan = planSelectiveRun(["src/setup.ts"], fixtureGraph);
    assert.equal(setupPlan.mode, "selective");
    assert.deepEqual(setupPlan.tests, [
      "test/offline/architecture.test.ts",
      "test/offline/package.test.ts",
      "test/offline/setup.test.ts",
    ]);
    assert.equal(setupPlan.runSkillCheck, true);
    assert.equal(setupPlan.runPackagePrep, true);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("unresolvable dynamic imports fall back to the full suite even when a leaf has a direct consumer", async () => {
  const repo = await mkdtemp(join(tmpdir(), "ldap-axi-selective-dynamic-"));
  try {
    await mkdir(join(repo, "src"), { recursive: true });
    await mkdir(join(repo, "test/offline"), { recursive: true });
    await writeFile(join(repo, "src/leaf.ts"), "export const leaf = 1;\n");
    await writeFile(join(repo, "test/offline/leaf.test.ts"), 'import { leaf } from "../../src/leaf.js";\nvoid leaf;\n');
    await writeFile(join(repo, "test/offline/helper.ts"), 'import { leaf } from "../../src/leaf.js";\nexport const h = leaf;\n');
    await writeFile(
      join(repo, "test/offline/dynamic-consumer.test.ts"),
      'const target = "helper";\nexport async function load() { return import(`./${target}.js`); }\n',
    );

    const dynamicGraph = buildDependencyGraph(repo);
    assert.deepEqual(dynamicGraph.unresolvedImportFiles, ["test/offline/dynamic-consumer.test.ts"]);
    const plan = planSelectiveRun(["src/leaf.ts"], dynamicGraph);
    assert.equal(plan.mode, "full");
    assert.match(plan.reason, /unresolved dynamic import in test\/offline\/dynamic-consumer\.test\.ts/);
    assert.deepEqual(plan.tests, dynamicGraph.allTests);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("every explicit shared or core file and prefix falls back to the full suite", () => {
  for (const file of [
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "src/cli.ts",
    "src/cli-main.ts",
    "src/entry.ts",
    "src/version.ts",
    "src/home.ts",
    "src/skill-hint.ts",
    "src/render.ts",
    "src/schema.ts",
    "src/secrets.ts",
    "src/private-file.ts",
    "docs/configuration.md",
    "src/directory/attributes.ts",
    "src/directory/client.ts",
    "src/directory/dn.ts",
    "src/directory/escape.ts",
    "src/directory/guid.ts",
    "src/directory/identity.ts",
    "src/directory/membership.ts",
    "src/directory/policy.ts",
    "src/directory/protected-stream.ts",
    "src/directory/sasl.ts",
    "src/directory/sasl-wire.ts",
    "src/directory/sid.ts",
    "src/directory/time.ts",
    "src/directory/trace.ts",
    "src/directory/uac.ts",
    "src/directory/walk.ts",
    "test/support/fixtures.ts",
    "test/local-directory/openldap/seed.ldif",
    "test/local-directory/openldap/Dockerfile",
    "vendor/kerberos/UPSTREAM.md",
    "scripts/generate-skill.ts",
  ]) {
    const plan = planSelectiveRun([file], staticGraph);
    assert.equal(plan.mode, "full", file);
    assert.deepEqual(plan.tests, staticGraph.allTests, file);
    assert.equal(plan.runPackagePrep, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }

  for (const file of FULL_SUITE_FILES) {
    const plan = planSelectiveRun([file], staticGraph);
    assert.equal(plan.mode, "full", file);
    assert.deepEqual(plan.tests, staticGraph.allTests, file);
    assert.equal(plan.runPackagePrep, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }

  for (const prefix of FULL_SUITE_PREFIXES) {
    const sample = `${prefix}example.ts`;
    const plan = planSelectiveRun([sample], staticGraph);
    assert.equal(plan.mode, "full", sample);
    assert.deepEqual(plan.tests, staticGraph.allTests, sample);
  }

  const mixed = planSelectiveRun(["docs/safety.md", "package-lock.json"], staticGraph);
  assert.equal(mixed.mode, "full");

  const unclassified = planSelectiveRun([".no-mistakes.yaml"], staticGraph);
  assert.equal(unclassified.mode, "full");
});

async function withTempGitRepo(
  prefix: string,
  body: (repo: string, git: (args: string[]) => string) => Promise<void>,
): Promise<void> {
  const sandbox = await mkdtemp(join(tmpdir(), prefix));
  try {
    const repo = join(sandbox, "repo");
    const emptyConfig = join(sandbox, "gitconfig");
    const noHooks = join(sandbox, "hooks");
    await mkdir(repo, { recursive: true });
    await mkdir(noHooks, { recursive: true });
    await writeFile(emptyConfig, "");
    const env = {
      ...process.env,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: emptyConfig,
    };
    const git = (args: string[]) => execFileSync("git", args, {
      cwd: repo,
      encoding: "utf8",
      stdio: "pipe",
      env,
    });
    git(["init"]);
    git(["config", "user.email", "test@example.test"]);
    git(["config", "user.name", "Test"]);
    git(["config", "commit.gpgSign", "false"]);
    git(["config", "core.hooksPath", noHooks]);
    await body(repo, git);
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
}

test("renaming a shared fixture into docs reports both paths and triggers full-suite fallback", async () => {
  await withTempGitRepo("ldap-axi-selective-rename-", async (repo, git) => {
    await mkdir(join(repo, "test/support"), { recursive: true });
    await mkdir(join(repo, "docs"), { recursive: true });
    await writeFile(join(repo, "test/support/helper.ts"), "export const fixture = 1;\n");
    git(["add", "test/support/helper.ts"]);
    git(["commit", "--no-verify", "--no-gpg-sign", "-m", "init"]);
    const baseSha = git(["rev-parse", "HEAD"]).trim();
    git(["mv", "test/support/helper.ts", "docs/helper.md"]);
    git(["commit", "--no-verify", "--no-gpg-sign", "-m", "move fixture into docs"]);

    const changed = collectChangedFiles(baseSha, repo);
    assert.ok(changed !== null);
    assert.ok(changed.includes("test/support/helper.ts"));
    assert.ok(changed.includes("docs/helper.md"));
    const plan = planSelectiveRun(changed, staticGraph);
    assert.equal(plan.mode, "full");
    assert.match(plan.reason, /test\/support\/helper\.ts/);
  });
});

test("non-ASCII documentation paths stay unquoted and classify as docs-only", async () => {
  await withTempGitRepo("ldap-axi-selective-utf8-", async (repo, git) => {
    await mkdir(join(repo, "docs"), { recursive: true });
    await writeFile(join(repo, "docs/base.md"), "base\n");
    git(["add", "docs/base.md"]);
    git(["commit", "--no-verify", "--no-gpg-sign", "-m", "init"]);
    const baseSha = git(["rev-parse", "HEAD"]).trim();

    await writeFile(join(repo, "docs/café.md"), "tracked non-ascii\n");
    git(["add", "docs/café.md"]);
    git(["commit", "--no-verify", "--no-gpg-sign", "-m", "add non-ascii doc"]);
    await writeFile(join(repo, "docs/naïve.md"), "untracked non-ascii\n");

    const changed = collectChangedFiles(baseSha, repo);
    assert.ok(changed !== null);
    assert.ok(changed.includes("docs/café.md"), JSON.stringify(changed));
    assert.ok(changed.includes("docs/naïve.md"), JSON.stringify(changed));
    const plan = planSelectiveRun(changed, staticGraph);
    assert.equal(plan.mode, "docs-only");
    assert.deepEqual(plan.tests, []);
  });
});

test("README prose edits stay docs-only while generated-block, marker, or deletion edits trigger skill check", async () => {
  await withTempGitRepo("ldap-axi-selective-readme-", async (repo, git) => {
    await mkdir(join(repo, "src"), { recursive: true });
    await mkdir(join(repo, "test/offline"), { recursive: true });
    await writeFile(join(repo, "src/leaf.ts"), "export const leaf = 1;\n");
    await writeFile(join(repo, "test/offline/leaf.test.ts"), 'import { leaf } from "../../src/leaf.js";\nvoid leaf;\n');
    const baseReadme = [
      "# ldap-axi",
      "",
      "Intro prose.",
      "",
      "<!-- BEGIN GENERATED COMMANDS -->",
      "| Group | Purpose |",
      "| --- | --- |",
      "| `entry` | Search |",
      "<!-- END GENERATED COMMANDS -->",
      "",
      "Footer prose.",
      "",
    ].join("\n");
    await writeFile(join(repo, "README.md"), baseReadme);
    git(["add", "."]);
    git(["commit", "--no-verify", "--no-gpg-sign", "-m", "init"]);
    const baseSha = git(["rev-parse", "HEAD"]).trim();

    await writeFile(join(repo, "README.md"), baseReadme.replace("Intro prose.", "Updated intro prose."));
    assert.equal(hasReadmeGeneratedRegionChanged(baseSha, repo), false);
    const proseRun = spawnSync(process.execPath, [scriptPath, "--base", baseSha, "--dry-run"], {
      cwd: repo,
      encoding: "utf8",
    });
    assert.equal(proseRun.status, 0, proseRun.stderr);
    assert.match(proseRun.stdout, /selective: mode=docs-only/);

    await writeFile(join(repo, "README.md"), baseReadme.replace("| `entry` | Search |", "| `entry` | Changed |"));
    assert.equal(hasReadmeGeneratedRegionChanged(baseSha, repo), true);
    const blockRun = spawnSync(process.execPath, [scriptPath, "--base", baseSha, "--dry-run"], {
      cwd: repo,
      encoding: "utf8",
    });
    assert.equal(blockRun.status, 0, blockRun.stderr);
    assert.match(blockRun.stdout, /selective: mode=selective/);

    await writeFile(join(repo, "README.md"), baseReadme.replace("<!-- END GENERATED COMMANDS -->\n", ""));
    assert.equal(hasReadmeGeneratedRegionChanged(baseSha, repo), true);

    await writeFile(
      join(repo, "README.md"),
      `${baseReadme}\n<!-- BEGIN GENERATED COMMANDS -->\n<!-- END GENERATED COMMANDS -->\n`,
    );
    assert.equal(hasReadmeGeneratedRegionChanged(baseSha, repo), true);

    await rm(join(repo, "README.md"));
    assert.equal(hasReadmeGeneratedRegionChanged(baseSha, repo), true);
    const deletedRun = spawnSync(process.execPath, [scriptPath, "--base", baseSha, "--dry-run"], {
      cwd: repo,
      encoding: "utf8",
    });
    assert.equal(deletedRun.status, 0, deletedRun.stderr);
    assert.match(deletedRun.stdout, /selective: mode=selective/);
  });
});

test("direct edits to offline test files select those files and prepare package archives when needed", () => {
  const unitTest = planSelectiveRun(["test/offline/dn.test.ts"], staticGraph);
  assert.equal(unitTest.mode, "selective");
  assert.deepEqual(unitTest.tests, ["test/offline/dn.test.ts"]);
  assert.equal(unitTest.runPackagePrep, false);

  const packageTest = planSelectiveRun(["test/offline/package.test.ts"], staticGraph);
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

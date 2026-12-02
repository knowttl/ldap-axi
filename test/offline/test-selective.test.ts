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

test("prose-only documentation diffs skip tests", () => {
  for (const files of [
    ["docs/safety.md"],
    ["docs/kerberos.md"],
    ["AGENTS.md"],
    ["CONTRIBUTING.md"],
    ["SECURITY.md", "CHANGELOG.md", "LICENSE"],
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

test("checked generated guidance artifacts run skill check and matching tests", () => {
  for (const file of ["skills/ldap-axi/SKILL.md", ".agents/skills/axi/SKILL.md"]) {
    const plan = planSelectiveRun([file], graph);
    assert.equal(plan.mode, "selective", file);
    assert.deepEqual(plan.tests, ["test/offline/skill.test.ts"], file);
    assert.equal(plan.runBuild, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }

  for (const file of ["docs/commands.md", "README.md"]) {
    const plan = planSelectiveRun([file], graph);
    assert.equal(plan.mode, "selective", file);
    assert.deepEqual(plan.tests, [], file);
    assert.equal(plan.runBuild, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }
});

test("fixture-bearing Markdown takes precedence over docs-only and selects its test suite", () => {
  const plan = planSelectiveRun(["docs/configuration.md"], graph);
  assert.equal(plan.mode, "selective");
  assert.deepEqual(plan.tests, ["test/offline/readme.test.ts"]);
  assert.equal(plan.runBuild, true);
  assert.equal(plan.runLint, true);
});

test("skill and CLI help source changes trigger skill tests and generated guidance check", () => {
  const skillPlan = planSelectiveRun(["src/skill.ts"], graph);
  assert.equal(skillPlan.mode, "selective");
  assert.ok(skillPlan.tests.includes("test/offline/skill.test.ts"));
  assert.equal(skillPlan.runSkillCheck, true);

  const setupPlan = planSelectiveRun(["src/setup.ts"], graph);
  assert.equal(setupPlan.mode, "selective");
  assert.ok(setupPlan.tests.includes("test/offline/setup.test.ts"));
  assert.equal(setupPlan.runSkillCheck, true);
});

test("leaf source changes preserve eager CLI and architecture edges while skipping unrelated unit suites", () => {
  const dnPlan = planSelectiveRun(["src/directory/dn.ts"], graph);
  assert.equal(dnPlan.mode, "selective");
  assert.ok(dnPlan.tests.includes("test/offline/architecture.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/dn.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/identity.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/user-commands.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/readme.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/credentials.test.ts"));
  assert.ok(dnPlan.tests.includes("test/offline/package.test.ts"));
  assert.equal(dnPlan.runPackagePrep, true);
  assert.ok(!dnPlan.tests.includes("test/offline/client-gssapi.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/sasl.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/native-release.test.ts"));
  assert.ok(!dnPlan.tests.includes("test/offline/release-please.test.ts"));

  const serverPlan = planSelectiveRun(["src/server.ts"], graph);
  assert.equal(serverPlan.mode, "selective");
  assert.ok(serverPlan.tests.includes("test/offline/architecture.test.ts"));
  assert.ok(serverPlan.tests.includes("test/offline/server.test.ts"));
  assert.ok(serverPlan.tests.includes("test/offline/package.test.ts"));
  assert.equal(serverPlan.runPackagePrep, true);
  assert.ok(!serverPlan.tests.includes("test/offline/dn.test.ts"));
  assert.ok(!serverPlan.tests.includes("test/offline/sasl.test.ts"));

  const setupPlan = planSelectiveRun(["src/setup.ts"], graph);
  assert.equal(setupPlan.mode, "selective");
  assert.ok(setupPlan.tests.includes("test/offline/architecture.test.ts"));
  assert.ok(setupPlan.tests.includes("test/offline/setup.test.ts"));
  assert.ok(setupPlan.tests.includes("test/offline/package.test.ts"));
  assert.ok(!setupPlan.tests.includes("test/offline/dn.test.ts"));

  const guidPlan = planSelectiveRun(["src/directory/guid.ts"], graph);
  assert.equal(guidPlan.mode, "selective");
  assert.ok(guidPlan.tests.includes("test/offline/architecture.test.ts"));
  assert.ok(guidPlan.tests.includes("test/offline/ad-decode.test.ts"));
  assert.ok(guidPlan.tests.includes("test/offline/identity.test.ts"));
  assert.ok(!guidPlan.tests.includes("test/offline/client-gssapi.test.ts"));
  assert.ok(!guidPlan.tests.includes("test/offline/sasl.test.ts"));

  const tracePlan = planSelectiveRun(["src/directory/trace.ts"], graph);
  assert.equal(tracePlan.mode, "selective");
  assert.ok(tracePlan.tests.includes("test/offline/architecture.test.ts"));
  assert.ok(tracePlan.tests.includes("test/offline/trace.test.ts"));
  assert.ok(!tracePlan.tests.includes("test/offline/dn.test.ts"));
});

test("dependency graph preserves eager CLI edges and excludes unrelated unit suites", async () => {
  const repo = await mkdtemp(join(tmpdir(), "ldap-axi-selective-cli-graph-"));
  try {
    await mkdir(join(repo, "src"), { recursive: true });
    await mkdir(join(repo, "test/offline"), { recursive: true });
    await writeFile(join(repo, "src/leaf.ts"), "export const value = 1;\n");
    await writeFile(join(repo, "src/other.ts"), "export const other = 2;\n");
    await writeFile(join(repo, "src/cli.ts"), 'import { value } from "./leaf.js";\nexport const out = value;\n');
    await writeFile(join(repo, "test/offline/leaf.test.ts"), 'import { value } from "../../src/leaf.js";\nvoid value;\n');
    await writeFile(join(repo, "test/offline/other.test.ts"), 'import { other } from "../../src/other.js";\nvoid other;\n');
    await writeFile(join(repo, "test/offline/cli-bin.test.ts"), 'const bin = "dist/src/cli.js";\nvoid bin;\n');

    const testGraph = buildDependencyGraph(repo);
    const plan = planSelectiveRun(["src/leaf.ts"], testGraph);
    assert.equal(plan.mode, "selective");
    assert.deepEqual(plan.tests, ["test/offline/cli-bin.test.ts", "test/offline/leaf.test.ts"]);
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
    "src/version.ts",
    "src/home.ts",
    "src/skill-hint.ts",
    "src/render.ts",
    "src/schema.ts",
    "src/secrets.ts",
    "src/private-file.ts",
    "src/directory/client.ts",
    "src/directory/policy.ts",
    "src/directory/walk.ts",
    "test/support/fixtures.ts",
    "test/local-directory/openldap/seed.ldif",
    "test/local-directory/openldap/Dockerfile",
    "scripts/generate-skill.ts",
  ]) {
    const plan = planSelectiveRun([file], graph);
    assert.equal(plan.mode, "full", file);
    assert.deepEqual(plan.tests, graph.allTests, file);
    assert.equal(plan.runPackagePrep, true, file);
    assert.equal(plan.runSkillCheck, true, file);
  }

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
    const plan = planSelectiveRun(changed, graph);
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
    const plan = planSelectiveRun(changed, graph);
    assert.equal(plan.mode, "docs-only");
    assert.deepEqual(plan.tests, []);
  });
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

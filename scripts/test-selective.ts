import { execFileSync, spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, normalize, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const FULL_SUITE_FILES = new Set([
  "package.json",
  "package-lock.json",
  "tsconfig.json",
  "tsconfig.tooling.json",
  "eslint.config.ts",
  "binding.gyp",
  "axi-credential.schema.json",
  "release-please-config.json",
  ".release-please-manifest.json",
  "src/cli.ts",
  "src/cli-main.ts",
  "src/core.ts",
  "src/config.ts",
  "src/index.ts",
  "src/toon.d.ts",
  "src/directory/client.ts",
  "src/directory/errors.ts",
  "src/directory/auth.ts",
  "src/directory/gssapi.ts",
]);

export const FULL_SUITE_PREFIXES = [
  "test/support/",
  "scripts/",
  "vendor/",
  "prebuilds/",
  ".github/workflows/",
];

const PURE_DOCS_FILES = new Set([
  "AGENTS.md",
  "CLAUDE.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "CHANGELOG.md",
  "LICENSE",
]);

const TESTED_DOC_FILES: Record<string, string[]> = {
  "docs/configuration.md": ["test/offline/readme.test.ts"],
  "docs/commands.md": ["test/offline/skill.test.ts"],
  "README.md": ["test/offline/skill.test.ts"],
  "skills/ldap-axi/SKILL.md": ["test/offline/skill.test.ts"],
  ".agents/skills/axi/SKILL.md": ["test/offline/skill.test.ts"],
};

const SKILL_CHECK_TRIGGERS = new Set([
  "src/skill.ts",
  "src/home.ts",
  "docs/commands.md",
  "README.md",
  "skills/ldap-axi/SKILL.md",
  ".agents/skills/axi/SKILL.md",
]);

const EXTRA_SOURCE_TESTS: Record<string, string[]> = {
  "src/setup.ts": ["test/offline/setup.test.ts"],
  "src/skill-hint.ts": ["test/offline/skill-hint.test.ts"],
};

export interface DependencyGraph {
  allTests: string[];
  reverseImports: Map<string, Set<string>>;
}

export interface SelectivePlan {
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

function toPosix(filePath: string): string {
  return filePath.replaceAll("\\", "/").replace(/^\.\//, "");
}

function walkTsFiles(rootDir: string, relDir: string): string[] {
  const results: string[] = [];
  const fullDir = resolve(rootDir, relDir);
  for (const entry of readdirSync(fullDir, { withFileTypes: true })) {
    const relPath = toPosix(`${relDir}/${entry.name}`);
    if (entry.isDirectory()) {
      results.push(...walkTsFiles(rootDir, relPath));
    } else if (entry.name.endsWith(".ts")) {
      results.push(relPath);
    }
  }
  return results.sort();
}

export function isPureDocFile(filePath: string): boolean {
  const normalized = toPosix(filePath);
  if (PURE_DOCS_FILES.has(normalized)) return true;
  if (normalized in TESTED_DOC_FILES) return false;
  return normalized.startsWith("docs/") && normalized.endsWith(".md");
}

export function isFullSuiteFile(filePath: string): boolean {
  const normalized = toPosix(filePath);
  if (FULL_SUITE_FILES.has(normalized)) return true;
  return FULL_SUITE_PREFIXES.some(prefix => normalized.startsWith(prefix));
}

export function buildDependencyGraph(rootDir = process.cwd()): DependencyGraph {
  const srcFiles = walkTsFiles(rootDir, "src");
  const allTests = walkTsFiles(rootDir, "test/offline").filter(file => file.endsWith(".test.ts"));
  const reverseImports = new Map<string, Set<string>>();

  const addEdge = (target: string, dependent: string) => {
    let set = reverseImports.get(target);
    if (!set) {
      set = new Set();
      reverseImports.set(target, set);
    }
    set.add(dependent);
  };

  for (const [source, tests] of Object.entries(EXTRA_SOURCE_TESTS)) {
    for (const testFile of tests) addEdge(source, testFile);
  }

  for (const file of [...srcFiles, ...allTests]) {
    const content = readFileSync(resolve(rootDir, file), "utf8");
    const relativeSpecifiers = [
      ...content.matchAll(/(?:from\s+|import\s*\(\s*|import\s+)["'](\.[^"']+)["']/g),
    ].map(match => match[1]);

    for (const specifier of relativeSpecifiers) {
      const resolvedPath = toPosix(
        relative(rootDir, resolve(rootDir, dirname(file), specifier)),
      ).replace(/\.js$/, ".ts");
      if (resolvedPath.startsWith("src/")) addEdge(resolvedPath, file);
    }

    if (file.startsWith("test/offline/")) {
      for (const match of content.matchAll(/(?:^|["'`(/])(?:\.\/)?dist\/(src\/[A-Za-z0-9_./-]+\.js)/g)) {
        const sourceFile = match[1].replace(/\.js$/, ".ts");
        if (sourceFile !== "src/cli.ts") addEdge(sourceFile, file);
      }
    }
  }

  return { allTests, reverseImports };
}

function collectAffectedTests(startFile: string, graph: DependencyGraph): string[] {
  const visited = new Set<string>([startFile]);
  const queue = [startFile];
  const tests = new Set<string>();

  while (queue.length > 0) {
    const current = queue.shift()!;
    const dependents = graph.reverseImports.get(current);
    if (!dependents) continue;
    for (const dep of dependents) {
      if (dep.startsWith("test/offline/") && dep.endsWith(".test.ts")) {
        tests.add(dep);
      }
      if (!visited.has(dep)) {
        visited.add(dep);
        queue.push(dep);
      }
    }
  }

  return [...tests].sort();
}

export function planSelectiveRun(changedFiles: string[], graph: DependencyGraph): SelectivePlan {
  const normalized = [...new Set(changedFiles.map(toPosix).filter(Boolean))].sort();
  const totalTests = graph.allTests.length;

  if (normalized.length === 0) {
    return {
      mode: "none",
      reason: "no changed files",
      changedFiles: normalized,
      tests: [],
      totalTests,
      runBuild: false,
      runLint: false,
      runPackagePrep: false,
      runSkillCheck: false,
    };
  }

  if (normalized.every(isPureDocFile)) {
    return {
      mode: "docs-only",
      reason: `docs-only diff (${normalized.length} file${normalized.length === 1 ? "" : "s"})`,
      changedFiles: normalized,
      tests: [],
      totalTests,
      runBuild: false,
      runLint: false,
      runPackagePrep: false,
      runSkillCheck: false,
    };
  }

  const fullFallbackFile = normalized.find(isFullSuiteFile);
  if (fullFallbackFile) {
    return {
      mode: "full",
      reason: `shared or core file changed: ${fullFallbackFile}`,
      changedFiles: normalized,
      tests: graph.allTests,
      totalTests,
      runBuild: true,
      runLint: true,
      runPackagePrep: true,
      runSkillCheck: true,
    };
  }

  const selectedTests = new Set<string>();
  const allTestSet = new Set(graph.allTests);
  let runSkillCheck = false;

  for (const file of normalized) {
    if (isPureDocFile(file)) continue;

    if (SKILL_CHECK_TRIGGERS.has(file)) runSkillCheck = true;

    if (file in TESTED_DOC_FILES) {
      for (const testFile of TESTED_DOC_FILES[file]) selectedTests.add(testFile);
      continue;
    }

    if (file.startsWith("test/offline/") && file.endsWith(".test.ts")) {
      if (allTestSet.has(file)) {
        selectedTests.add(file);
        continue;
      }
      return {
        mode: "full",
        reason: `removed or untracked test file: ${file}`,
        changedFiles: normalized,
        tests: graph.allTests,
        totalTests,
        runBuild: true,
        runLint: true,
        runPackagePrep: true,
        runSkillCheck: true,
      };
    }

    if (file.startsWith("test/local-directory/")) {
      continue;
    }

    if (file.startsWith("src/") && file.endsWith(".ts")) {
      const affected = collectAffectedTests(file, graph);
      if (affected.length === 0) {
        return {
          mode: "full",
          reason: `unmapped source file: ${file}`,
          changedFiles: normalized,
          tests: graph.allTests,
          totalTests,
          runBuild: true,
          runLint: true,
          runPackagePrep: true,
          runSkillCheck: true,
        };
      }
      for (const testFile of affected) selectedTests.add(testFile);
      continue;
    }

    return {
      mode: "full",
      reason: `unclassified file changed: ${file}`,
      changedFiles: normalized,
      tests: graph.allTests,
      totalTests,
      runBuild: true,
      runLint: true,
      runPackagePrep: true,
      runSkillCheck: true,
    };
  }

  const tests = [...selectedTests].sort();
  return {
    mode: "selective",
    reason: tests.length > 0
      ? `selected ${tests.length} of ${totalTests} offline test file(s)`
      : "no offline tests affected; running build and lint",
    changedFiles: normalized,
    tests,
    totalTests,
    runBuild: true,
    runLint: true,
    runPackagePrep: tests.includes("test/offline/package.test.ts"),
    runSkillCheck,
  };
}

export function collectChangedFiles(baseRef = "origin/main", rootDir = process.cwd()): string[] | null {
  try {
    const mergeBase = execFileSync("git", ["merge-base", baseRef, "HEAD"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    const diffOutput = execFileSync("git", ["diff", "--name-only", mergeBase], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const untrackedOutput = execFileSync("git", ["ls-files", "--others", "--exclude-standard"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return [...diffOutput.split(/\r?\n/), ...untrackedOutput.split(/\r?\n/)]
      .map(line => line.trim())
      .filter(Boolean)
      .map(line => toPosix(normalize(line)));
  } catch {
    return null;
  }
}

function runCommand(command: string, args: readonly string[], rootDir: string): number {
  const result = spawnSync(command, args, {
    cwd: rootDir,
    stdio: "inherit",
    shell: process.platform === "win32" && command === "npm.cmd",
  });
  return result.status ?? 1;
}

function main(): void {
  const args = process.argv.slice(2);
  let baseRef = "origin/main";
  let dryRun = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--base" && index + 1 < args.length) {
      baseRef = args[index + 1];
      index += 1;
    } else {
      console.error("Usage: node scripts/test-selective.ts [--base <ref>] [--dry-run]");
      process.exit(2);
    }
  }

  const rootDir = process.cwd();
  const graph = buildDependencyGraph(rootDir);
  const changedFiles = collectChangedFiles(baseRef, rootDir);
  const plan: SelectivePlan = changedFiles === null
    ? {
        mode: "full",
        reason: `unable to resolve diff base ${baseRef}`,
        changedFiles: [],
        tests: graph.allTests,
        totalTests: graph.allTests.length,
        runBuild: true,
        runLint: true,
        runPackagePrep: true,
        runSkillCheck: true,
      }
    : planSelectiveRun(changedFiles, graph);

  console.log(`selective: mode=${plan.mode} (${plan.reason})`);
  if (plan.mode === "selective" && plan.tests.length > 0) {
    console.log(`selective: tests=${plan.tests.join(", ")}`);
  }

  if (dryRun || plan.mode === "none" || plan.mode === "docs-only") {
    return;
  }

  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  if (plan.mode === "full") {
    process.exit(runCommand(npm, ["run", "verify"], rootDir));
  }

  for (const step of [
    ...(plan.runBuild ? [[npm, ["run", "build"]] as const] : []),
    ...(plan.runLint ? [[npm, ["run", "lint"]] as const] : []),
    ...(plan.runPackagePrep ? [[npm, ["run", "prepare-package-test"]] as const] : []),
    ...(plan.tests.length > 0
      ? [[
          process.execPath,
          [
            "--test",
            "--test-timeout=300000",
            ...plan.tests.map(file => `dist/${file.replace(/\.ts$/, ".js")}`),
          ],
        ] as const]
      : []),
    ...(plan.runSkillCheck ? [[process.execPath, ["scripts/generate-skill.ts", "--check"]] as const] : []),
  ]) {
    const status = runCommand(step[0], step[1], rootDir);
    if (status !== 0) process.exit(status);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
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
  "docs/configuration.md",
  "src/cli.ts",
  "src/cli-main.ts",
  "src/core.ts",
  "src/config.ts",
  "src/index.ts",
  "src/toon.d.ts",
  "src/version.ts",
  "src/home.ts",
  "src/skill-hint.ts",
  "src/render.ts",
  "src/schema.ts",
  "src/secrets.ts",
  "src/private-file.ts",
  "src/directory/attributes.ts",
  "src/directory/auth.ts",
  "src/directory/client.ts",
  "src/directory/dn.ts",
  "src/directory/errors.ts",
  "src/directory/escape.ts",
  "src/directory/gssapi.ts",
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
]);

export const FULL_SUITE_PREFIXES = [
  "test/support/",
  "test/local-directory/",
  "scripts/",
  "vendor/",
  "prebuilds/",
  ".github/workflows/",
];

const DOC_FILES = new Set([
  "AGENTS.md",
  "CLAUDE.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "CHANGELOG.md",
  "LICENSE",
]);

const GENERATED_GUIDANCE_FILES: Record<string, string[]> = {
  "skills/ldap-axi/SKILL.md": ["test/offline/package.test.ts", "test/offline/skill.test.ts"],
  ".agents/skills/axi/SKILL.md": ["test/offline/skill.test.ts"],
  "docs/commands.md": [],
  "README.md": [],
};

const README_FILE = "README.md";
const README_BEGIN_MARKER = "<!-- BEGIN GENERATED COMMANDS -->";
const README_END_MARKER = "<!-- END GENERATED COMMANDS -->";
const README_GENERATED_REGION = /<!-- BEGIN GENERATED COMMANDS -->[\s\S]*?<!-- END GENERATED COMMANDS -->/;

const ARCHITECTURE_TEST_FILE = "test/offline/architecture.test.ts";
const SKILL_GENERATOR_FILE = "scripts/generate-skill.ts";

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

export interface SelectivePlanOptions {
  readmeGeneratedChanged?: boolean;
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

function countOccurrences(text: string, needle: string): number {
  let count = 0;
  let offset = 0;
  for (;;) {
    const index = text.indexOf(needle, offset);
    if (index === -1) return count;
    count += 1;
    offset = index + needle.length;
  }
}

export function extractReadmeGeneratedRegion(content: string): string | null {
  const normalized = content.replaceAll("\r\n", "\n");
  if (countOccurrences(normalized, README_BEGIN_MARKER) !== 1) return null;
  if (countOccurrences(normalized, README_END_MARKER) !== 1) return null;
  const match = normalized.match(README_GENERATED_REGION);
  return match ? match[0] : null;
}

export function hasReadmeGeneratedRegionChanged(baseRef = "origin/main", rootDir = process.cwd()): boolean {
  const currentPath = resolve(rootDir, README_FILE);
  if (!existsSync(currentPath)) return true;
  try {
    const mergeBase = execFileSync("git", ["merge-base", baseRef, "HEAD"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    const baseContent = execFileSync("git", ["show", `${mergeBase}:${README_FILE}`], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const currentContent = readFileSync(currentPath, "utf8");
    const baseRegion = extractReadmeGeneratedRegion(baseContent);
    const currentRegion = extractReadmeGeneratedRegion(currentContent);
    if (baseRegion === null || currentRegion === null) return true;
    return baseRegion !== currentRegion;
  } catch {
    return true;
  }
}

export function isPureDocFile(filePath: string, readmeGeneratedChanged = true): boolean {
  const normalized = toPosix(filePath);
  if (isFullSuiteFile(normalized)) return false;
  if (normalized === README_FILE) return !readmeGeneratedChanged;
  if (normalized in GENERATED_GUIDANCE_FILES) return false;
  if (DOC_FILES.has(normalized)) return true;
  if (!normalized.endsWith(".md")) return false;
  return !normalized.includes("/")
    || normalized.startsWith("docs/")
    || normalized.startsWith("skills/")
    || normalized.startsWith(".agents/");
}

export function isFullSuiteFile(filePath: string): boolean {
  const normalized = toPosix(filePath);
  if (FULL_SUITE_FILES.has(normalized)) return true;
  return FULL_SUITE_PREFIXES.some(prefix => normalized.startsWith(prefix));
}

export function buildDependencyGraph(rootDir = process.cwd()): DependencyGraph {
  const srcFiles = walkTsFiles(rootDir, "src");
  const allTests = walkTsFiles(rootDir, "test/offline").filter(file => file.endsWith(".test.ts"));
  const supportFiles = existsSync(resolve(rootDir, "test/support"))
    ? walkTsFiles(rootDir, "test/support")
    : [];
  const reverseImports = new Map<string, Set<string>>();

  const addEdge = (target: string, dependent: string) => {
    let set = reverseImports.get(target);
    if (!set) {
      set = new Set();
      reverseImports.set(target, set);
    }
    set.add(dependent);
  };

  const scanTargets = [...srcFiles, ...supportFiles, ...allTests];
  if (existsSync(resolve(rootDir, SKILL_GENERATOR_FILE))) {
    scanTargets.push(SKILL_GENERATOR_FILE);
  }

  for (const file of scanTargets) {
    const content = readFileSync(resolve(rootDir, file), "utf8");
    const isNonSource = !file.startsWith("src/");

    const relativeSpecifiers = [
      ...content.matchAll(/(?:from\s+|import\s*\(\s*|import\s+)["'](\.[^"']+)["']/g),
    ].map(match => match[1]);

    for (const specifier of relativeSpecifiers) {
      const resolvedPath = toPosix(
        relative(rootDir, resolve(rootDir, dirname(file), specifier)),
      ).replace(/^dist\/src\//, "src/").replace(/\.js$/, ".ts");
      if (!resolvedPath.startsWith("src/") && !resolvedPath.startsWith("test/support/")) continue;
      addEdge(resolvedPath, file);
    }

    if (isNonSource) {
      for (const match of content.matchAll(/(?:^|["'`(/])(?:\.\/)?dist\/(src\/[A-Za-z0-9_./-]+\.js)/g)) {
        const sourceFile = match[1].replace(/\.js$/, ".ts");
        addEdge(sourceFile, file);
      }
    }
  }

  if (allTests.includes(ARCHITECTURE_TEST_FILE)) {
    for (const srcFile of srcFiles) {
      addEdge(srcFile, ARCHITECTURE_TEST_FILE);
    }
  }

  return { allTests, reverseImports };
}

function collectAffected(startFile: string, graph: DependencyGraph): { tests: string[]; runSkillCheck: boolean } {
  const visited = new Set<string>([startFile]);
  const queue = [startFile];
  const tests = new Set<string>();
  let runSkillCheck = false;

  while (queue.length > 0) {
    const current = queue.shift()!;
    const dependents = graph.reverseImports.get(current);
    if (!dependents) continue;
    for (const dep of dependents) {
      if (dep === SKILL_GENERATOR_FILE) {
        runSkillCheck = true;
      } else if (dep.startsWith("test/offline/") && dep.endsWith(".test.ts")) {
        tests.add(dep);
      }
      if (!visited.has(dep)) {
        visited.add(dep);
        queue.push(dep);
      }
    }
  }

  return { tests: [...tests].sort(), runSkillCheck };
}

export function planSelectiveRun(
  changedFiles: string[],
  graph: DependencyGraph,
  options: SelectivePlanOptions = {},
): SelectivePlan {
  const normalized = [...new Set(changedFiles.map(toPosix).filter(Boolean))].sort();
  const totalTests = graph.allTests.length;
  const readmeGeneratedChanged = options.readmeGeneratedChanged ?? true;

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

  if (normalized.every(file => isPureDocFile(file, readmeGeneratedChanged))) {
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
    if (isPureDocFile(file, readmeGeneratedChanged)) continue;

    if (file in GENERATED_GUIDANCE_FILES) {
      for (const testFile of GENERATED_GUIDANCE_FILES[file]) selectedTests.add(testFile);
      runSkillCheck = true;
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

    if (file.startsWith("src/") && file.endsWith(".ts")) {
      const affected = collectAffected(file, graph);
      if (affected.tests.length === 0) {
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
      for (const testFile of affected.tests) selectedTests.add(testFile);
      if (affected.runSkillCheck) runSkillCheck = true;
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
    const diffOutput = execFileSync("git", ["diff", "--no-renames", "--name-only", "-z", mergeBase], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const untrackedOutput = execFileSync("git", ["ls-files", "--others", "--exclude-standard", "-z"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return [...diffOutput.split("\0"), ...untrackedOutput.split("\0")]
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
  const readmeGeneratedChanged = changedFiles !== null && changedFiles.includes(README_FILE)
    ? hasReadmeGeneratedRegionChanged(baseRef, rootDir)
    : false;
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
    : planSelectiveRun(changedFiles, graph, { readmeGeneratedChanged });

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

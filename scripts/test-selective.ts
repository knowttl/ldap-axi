import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, normalize, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";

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
  "src/entry.ts",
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
  unresolvedImportFiles: string[];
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
  if (normalized.startsWith("test/")) return false;
  if (normalized === README_FILE) return !readmeGeneratedChanged;
  if (normalized in GENERATED_GUIDANCE_FILES) return false;
  if (DOC_FILES.has(normalized)) return true;
  return normalized.endsWith(".md");
}

export function isFullSuiteFile(filePath: string): boolean {
  const normalized = toPosix(filePath);
  if (FULL_SUITE_FILES.has(normalized)) return true;
  return FULL_SUITE_PREFIXES.some(prefix => normalized.startsWith(prefix));
}

function unwrapExpression(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isSatisfiesExpression(current)) {
    current = current.expression;
  }
  return current;
}

function getLiteralString(expr: ts.Expression): string | null {
  const unwrapped = unwrapExpression(expr);
  if (ts.isStringLiteral(unwrapped) || ts.isNoSubstitutionTemplateLiteral(unwrapped)) {
    return unwrapped.text;
  }
  return null;
}

function extractResolveTarget(expr: ts.Expression): string | null {
  const unwrapped = unwrapExpression(expr);
  if (!ts.isCallExpression(unwrapped)) return null;
  if (!ts.isIdentifier(unwrapped.expression) || unwrapped.expression.text !== "resolve") return null;
  if (unwrapped.arguments.length === 0) return null;
  const lastArg = unwrapped.arguments[unwrapped.arguments.length - 1];
  return getLiteralString(lastArg);
}

function extractDynamicImportTarget(
  expr: ts.Expression,
  constResolveTargets: Map<string, string>,
): { kind: "specifier"; value: string } | { kind: "repo-path"; value: string } | { kind: "ignore" } | { kind: "unresolved" } {
  const unwrapped = unwrapExpression(expr);
  const direct = getLiteralString(unwrapped);
  if (direct !== null) {
    return { kind: "specifier", value: direct };
  }

  if (ts.isTemplateExpression(unwrapped)) {
    if (unwrapped.head.text.startsWith("data:")) return { kind: "ignore" };
    if (unwrapped.head.text === "" && unwrapped.templateSpans.length === 1) {
      const span = unwrapped.templateSpans[0];
      if (span.literal.text === "" || span.literal.text.startsWith("?")) {
        return extractDynamicImportTarget(span.expression, constResolveTargets);
      }
    }
    return { kind: "unresolved" };
  }

  if (ts.isPropertyAccessExpression(unwrapped) && unwrapped.name.text === "href") {
    const target = unwrapExpression(unwrapped.expression);
    if (ts.isNewExpression(target) && ts.isIdentifier(target.expression) && target.expression.text === "URL") {
      if (target.arguments && target.arguments.length >= 2) {
        const spec = getLiteralString(target.arguments[0]);
        if (spec !== null) return { kind: "specifier", value: spec };
      }
    }
    if (ts.isCallExpression(target) && ts.isIdentifier(target.expression) && target.expression.text === "pathToFileURL") {
      if (target.arguments.length === 1) {
        const inner = unwrapExpression(target.arguments[0]);
        const resolved = extractResolveTarget(inner);
        if (resolved !== null) return { kind: "repo-path", value: resolved };
        if (ts.isIdentifier(inner)) {
          const bound = constResolveTargets.get(inner.text);
          if (bound !== undefined) return { kind: "repo-path", value: bound };
        }
      }
    }
  }

  return { kind: "unresolved" };
}

function resolveRelativeTarget(rootDir: string, fromFile: string, specifier: string): string {
  const raw = toPosix(relative(rootDir, resolve(rootDir, dirname(fromFile), specifier)))
    .replace(/^dist\/src\//, "src/");
  if (raw.endsWith(".js")) return raw.replace(/\.js$/, ".ts");
  if (raw.endsWith(".ts")) return raw;
  if (existsSync(resolve(rootDir, `${raw}.ts`))) return `${raw}.ts`;
  if (existsSync(resolve(rootDir, `${raw}/index.ts`))) return `${raw}/index.ts`;
  return raw;
}

function normalizeRepoPath(repoPath: string): string {
  const normalized = toPosix(repoPath).replace(/^dist\/src\//, "src/");
  return normalized.endsWith(".js") ? normalized.replace(/\.js$/, ".ts") : normalized;
}

export function buildDependencyGraph(rootDir = process.cwd()): DependencyGraph {
  const srcFiles = walkTsFiles(rootDir, "src");
  const allOfflineFiles = walkTsFiles(rootDir, "test/offline");
  const allTests = allOfflineFiles.filter(file => file.endsWith(".test.ts"));
  const supportFiles = existsSync(resolve(rootDir, "test/support"))
    ? walkTsFiles(rootDir, "test/support")
    : [];
  const reverseImports = new Map<string, Set<string>>();
  const unresolvedImportFiles = new Set<string>();

  const addEdge = (target: string, dependent: string) => {
    if (
      !target.startsWith("src/")
      && !target.startsWith("test/support/")
      && !target.startsWith("test/offline/")
    ) return;
    let set = reverseImports.get(target);
    if (!set) {
      set = new Set();
      reverseImports.set(target, set);
    }
    set.add(dependent);
  };

  const scanTargets = [...srcFiles, ...supportFiles, ...allOfflineFiles];
  if (existsSync(resolve(rootDir, SKILL_GENERATOR_FILE))) {
    scanTargets.push(SKILL_GENERATOR_FILE);
  }

  for (const file of scanTargets) {
    const content = readFileSync(resolve(rootDir, file), "utf8");
    const isNonSource = !file.startsWith("src/");
    const sourceFile = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const constResolveTargets = new Map<string, string>();

    const collectConsts = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        const resolved = extractResolveTarget(node.initializer);
        if (resolved !== null) constResolveTargets.set(node.name.text, resolved);
      }
      ts.forEachChild(node, collectConsts);
    };
    collectConsts(sourceFile);

    const recordSpecifier = (specifier: string) => {
      if (!specifier.startsWith(".")) return;
      addEdge(resolveRelativeTarget(rootDir, file, specifier), file);
    };

    const visit = (node: ts.Node) => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        recordSpecifier(node.moduleSpecifier.text);
      } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        recordSpecifier(node.moduleSpecifier.text);
      } else if (
        ts.isImportTypeNode(node)
        && ts.isLiteralTypeNode(node.argument)
        && ts.isStringLiteral(node.argument.literal)
      ) {
        recordSpecifier(node.argument.literal.text);
      } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        if (node.arguments.length === 0) {
          if (file !== ARCHITECTURE_TEST_FILE) unresolvedImportFiles.add(file);
        } else {
          const target = extractDynamicImportTarget(node.arguments[0], constResolveTargets);
          if (target.kind === "specifier") {
            recordSpecifier(target.value);
          } else if (target.kind === "repo-path") {
            addEdge(normalizeRepoPath(target.value), file);
          } else if (target.kind === "unresolved" && file !== ARCHITECTURE_TEST_FILE) {
            unresolvedImportFiles.add(file);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);

    if (isNonSource) {
      for (const match of content.matchAll(/(?:^|["'`(/])(?:\.\/)?dist\/(src\/[A-Za-z0-9_./-]+\.js)/g)) {
        const sourceTarget = match[1].replace(/\.js$/, ".ts");
        addEdge(sourceTarget, file);
      }
    }
  }

  return {
    allTests,
    reverseImports,
    unresolvedImportFiles: [...unresolvedImportFiles].sort(),
  };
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
      if (graph.unresolvedImportFiles.length > 0) {
        return {
          mode: "full",
          reason: `unresolved dynamic import in ${graph.unresolvedImportFiles[0]}`,
          changedFiles: normalized,
          tests: graph.allTests,
          totalTests,
          runBuild: true,
          runLint: true,
          runPackagePrep: true,
          runSkillCheck: true,
        };
      }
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
      if (allTestSet.has(ARCHITECTURE_TEST_FILE)) selectedTests.add(ARCHITECTURE_TEST_FILE);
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

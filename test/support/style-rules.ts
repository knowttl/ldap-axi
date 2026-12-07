import { readdir, readFile } from "node:fs/promises";
import { join, posix } from "node:path";
import ts from "typescript";

const DASHES = ["\u2014", "\u2013"];
const SCANNED_DIRECTORIES = ["src", "test", "scripts", "docs", ".github"];
const SCANNED_ROOT_FILES = /\.(md|json|ya?ml)$/;
const SCANNED_FILES = /\.(ts|mts|cts|js|mjs|cjs|md|json|ya?ml|sh)$/;
const CODE_FILES = /\.(ts|mts|cts|js|mjs|cjs)$/;
const CODE_DIRECTORIES = ["src", "test", "scripts"];
const SKIPPED = new Set([".git", "node_modules", "dist", "build", "vendor", "prebuilds", "testdata"]);
const DIRECTIVE = /^(\/\/\s*(eslint-|@ts-|prettier-|c8 |istanbul )|\/\*\s*(eslint-|istanbul |c8 ))/;

export const COMMENT_BASELINE: string[] = [
  "scripts/architecture-check.ts",
  "scripts/live-smoke.ts",
  "scripts/local-openldap.ts",
  "scripts/native-release.mjs",
  "scripts/native-resolution.cjs",
  "src/auth.ts",
  "src/config.ts",
  "src/core.ts",
  "src/directory/attributes.ts",
  "src/directory/auth.ts",
  "src/directory/client.ts",
  "src/directory/dn.ts",
  "src/directory/errors.ts",
  "src/directory/escape.ts",
  "src/directory/grouptype.ts",
  "src/directory/gssapi.ts",
  "src/directory/guid.ts",
  "src/directory/identity.ts",
  "src/directory/membership.ts",
  "src/directory/protected-stream.ts",
  "src/directory/sasl-wire.ts",
  "src/directory/sasl.ts",
  "src/directory/sid.ts",
  "src/directory/time.ts",
  "src/directory/uac.ts",
  "src/directory/walk.ts",
  "src/group.ts",
  "src/home.ts",
  "src/private-file.ts",
  "src/render.ts",
  "src/schema.ts",
  "src/secrets.ts",
  "src/server.ts",
  "src/setup.ts",
  "src/skill-hint.ts",
  "src/user.ts",
  "test/local-directory/openldap.test.ts",
  "test/local-directory/samba-ad.test.ts",
  "test/offline/ad-decode.test.ts",
  "test/offline/auth-home.test.ts",
  "test/offline/client-gssapi.test.ts",
  "test/offline/foundation.test.ts",
  "test/offline/group-commands.test.ts",
  "test/offline/identity.test.ts",
  "test/offline/package.test.ts",
  "test/offline/release-please.test.ts",
  "test/offline/sasl-wire.test.ts",
  "test/offline/skill-hint.test.ts",
  "test/offline/skill.test.ts",
  "test/support/fixtures.ts",
];

export function dashProblems(path: string, text: string): string[] {
  const lines = text.split("\n");
  const found: string[] = [];
  for (const [index, line] of lines.entries()) {
    if (DASHES.some(dash => line.includes(dash))) found.push(`${path}:${index + 1}: em or en dash`);
  }
  return found;
}

export function commentProblems(path: string, text: string): string[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const seen = new Set<number>();
  const found: string[] = [];
  const record = (ranges: ts.CommentRange[] | undefined) => {
    for (const range of ranges ?? []) {
      if (seen.has(range.pos)) continue;
      seen.add(range.pos);
      if (DIRECTIVE.test(text.slice(range.pos, range.end))) continue;
      found.push(`${path}:${source.getLineAndCharacterOfPosition(range.pos).line + 1}: code comment`);
    }
  };
  const visit = (node: ts.Node) => {
    if (node.getChildCount(source) === 0) {
      record(ts.getLeadingCommentRanges(text, node.pos));
      record(ts.getTrailingCommentRanges(text, node.end));
    }
    ts.forEachChild(node, visit);
    for (const child of node.getChildren(source)) if (child.getChildCount(source) === 0) visit(child);
  };
  visit(source);
  return found;
}

async function walk(root: string, directory: string, rootLevel: boolean): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = posix.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!SKIPPED.has(entry.name) && (!rootLevel || SCANNED_DIRECTORIES.includes(entry.name))) found.push(...(await walk(root, path, false)));
    } else if (rootLevel ? SCANNED_ROOT_FILES.test(entry.name) : SCANNED_FILES.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
}

export async function repoStyleProblems(root: string): Promise<string[]> {
  const problems: string[] = [];
  for (const path of await walk(root, ".", true)) {
    const clean = path.replace(/^\.\//, "");
    const text = await readFile(join(root, clean), "utf8");
    problems.push(...dashProblems(clean, text));
    const inCode = CODE_DIRECTORIES.some(directory => clean.startsWith(`${directory}/`)) && CODE_FILES.test(clean);
    if (inCode && !COMMENT_BASELINE.includes(clean)) problems.push(...commentProblems(clean, text));
  }
  return problems;
}

import { readFileSync } from "node:fs";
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

export const COMMENT_BASELINE: Record<string, string[]> = JSON.parse(
  readFileSync(new URL("../../../test/support/comment-baseline.json", import.meta.url), "utf8"),
);

export function dashProblems(path: string, text: string): string[] {
  const lines = text.split("\n");
  const found: string[] = [];
  for (const [index, line] of lines.entries()) {
    if (DASHES.some(dash => line.includes(dash))) found.push(`${path}:${index + 1}: em or en dash`);
  }
  return found;
}

function commentRanges(path: string, text: string): { line: number; text: string }[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const seen = new Set<number>();
  const found: { line: number; text: string }[] = [];
  const record = (ranges: ts.CommentRange[] | undefined) => {
    for (const range of ranges ?? []) {
      if (seen.has(range.pos)) continue;
      seen.add(range.pos);
      const body = text.slice(range.pos, range.end);
      if (DIRECTIVE.test(body)) continue;
      found.push({ line: source.getLineAndCharacterOfPosition(range.pos).line + 1, text: body });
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

export function commentProblems(path: string, text: string): string[] {
  return commentRanges(path, text).map(range => `${path}:${range.line}: code comment`);
}

export function commentLines(path: string, text: string): string[] {
  return commentRanges(path, text).flatMap(range => range.text.split("\n").map(line => line.trim()));
}

export function baselineProblems(path: string, text: string, allowed: string[]): string[] {
  const remaining = [...allowed];
  const found: string[] = [];
  for (const line of commentLines(path, text)) {
    const index = remaining.indexOf(line);
    if (index === -1) found.push(`${path}: new comment line not in the baseline: ${line}`);
    else remaining.splice(index, 1);
  }
  for (const line of remaining) found.push(`${path}: stale baseline entry, shrink the baseline: ${line}`);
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

export async function repoStyleProblems(root: string, baseline: Record<string, string[]> = COMMENT_BASELINE): Promise<string[]> {
  const problems: string[] = [];
  for (const path of await walk(root, ".", true)) {
    const clean = path.replace(/^\.\//, "");
    const text = await readFile(join(root, clean), "utf8");
    problems.push(...dashProblems(clean, text));
    const inCode = CODE_DIRECTORIES.some(directory => clean.startsWith(`${directory}/`)) && CODE_FILES.test(clean);
    if (!inCode) continue;
    const allowed = baseline[clean];
    problems.push(...(allowed ? baselineProblems(clean, text, allowed) : commentProblems(clean, text)));
  }
  return problems;
}

export async function missingBaselineFiles(root: string, baseline: Record<string, string[]> = COMMENT_BASELINE): Promise<string[]> {
  const found: string[] = [];
  for (const path of Object.keys(baseline)) {
    try {
      await readFile(join(root, path), "utf8");
    } catch {
      found.push(`${path}: stale baseline, file is gone`);
    }
  }
  return found;
}

import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

export const MAX_LINES = 25;
export const MAX_BYTES = 4096;
export const MARKER = "BEGIN canonical test-quality rules";
export const TITLES = [
  "Audit before editing.",
  "Enforce the constraint ladder.",
  "Prove checks before trusting them.",
  "Verify real behaviour.",
  "Match ceremony to stakes.",
  "Derive the design from observable contracts.",
];
export const FORBIDDEN_LINES = ["Tests are never required first"];
export const QUALITY_SENTENCES = [
  "Write and review every test against these rules.",
  "Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.",
  "Assert outcomes from an agreed source",
  "Mock only true external boundaries",
  "Test through the public interface: no private helpers",
  "Every assertion must be able to fail when the behaviour breaks",
];
const SKIPPED = new Set([".git", "node_modules", "testdata"]);

export function lineCount(text: string): number {
  return text.endsWith("\n") ? text.split("\n").length - 1 : text.split("\n").length;
}

export function rulesProblems(path: string, text: string, root: boolean): string[] {
  const lines = text.split("\n");
  const problems: string[] = [];
  const titled = lines.filter(line => TITLES.some(title => line.includes(title))).length;
  if (titled >= 2) problems.push(`${path}: ${titled} lines hold bstack Non-negotiable titles`);
  for (const forbidden of FORBIDDEN_LINES) {
    if (lines.some(line => line.includes(forbidden))) problems.push(`${path}: holds the forbidden line "${forbidden}"`);
  }
  const quality = QUALITY_SENTENCES.filter(sentence => text.includes(sentence)).length;
  if (quality >= 2) problems.push(`${path}: ${quality} pasted test-quality rule sentences`);
  if (lines.some(line => line.includes(MARKER))) problems.push(`${path}: holds the canonical test-quality rules marker`);
  if (root) {
    const bytes = Buffer.byteLength(text, "utf8");
    const count = lineCount(text);
    if (count >= MAX_LINES) problems.push(`${path}: ${count} lines, budget is under ${MAX_LINES}`);
    if (bytes >= MAX_BYTES) problems.push(`${path}: ${bytes} bytes, budget is under ${MAX_BYTES}`);
  }
  return problems;
}

async function agentsFiles(directory: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!SKIPPED.has(entry.name)) found.push(...(await agentsFiles(path)));
    } else if (entry.name === "AGENTS.md") {
      found.push(path);
    }
  }
  return found;
}

export async function repoRulesProblems(root: string): Promise<string[]> {
  const problems: string[] = [];
  for (const path of await agentsFiles(root)) {
    problems.push(...rulesProblems(path, await readFile(path, "utf8"), path === join(root, "AGENTS.md")));
  }
  return problems;
}

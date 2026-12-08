import assert from "node:assert/strict";
import { access, readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";

const GATE_NAME = /(?<![.\w/-])no-mistakes(?![\w-])/i;
const ROOT_FILES = ["AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "README.md"];

const markdownUnder = async (directory: string): Promise<string[]> => {
  const found: string[] = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (path !== join("docs", "design")) found.push(...(await markdownUnder(path)));
    } else if (entry.name.endsWith(".md") && !/^CHANGELOG/i.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
};

test("the retired no-mistakes gate is neither configured nor described in instructions and docs", async () => {
  const files = [...ROOT_FILES, ...(await markdownUnder("docs"))];
  const offenders: string[] = [];
  for (const file of files) {
    const lines = (await readFile(file, "utf8")).split(/\r?\n/);
    lines.forEach((line, index) => {
      if (GATE_NAME.test(line)) offenders.push(`${file.split("\\").join("/")}:${index + 1}`);
    });
  }
  const configured = await access(".no-mistakes.yaml").then(
    () => true,
    () => false,
  );
  const problems = [...offenders.map(location => `${location} names the retired gate`)];
  if (configured) problems.push(".no-mistakes.yaml exists at the repository root");
  assert.deepEqual(problems, [], `retired gate still referenced:\n${problems.join("\n")}`);
});

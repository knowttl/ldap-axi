import assert from "node:assert/strict";
import { access, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const GATE_NAME = /(?<![\w/-])no-mistakes(?![\w-])/i;
const ROOT_FILES = ["AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "README.md"];
const DESIGN_DIRECTORY = join("docs", "design");

const markdownUnder = async (root: string, directory: string): Promise<string[]> => {
  const found: string[] = [];
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (path !== DESIGN_DIRECTORY) found.push(...(await markdownUnder(root, path)));
    } else if (/\.(md|markdown)$/i.test(entry.name) && !/^CHANGELOG(\.[^.]+)?$/i.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
};

const gateOffenders = async (root: string): Promise<string[]> => {
  const files = [...ROOT_FILES, ...(await markdownUnder(root, "docs"))];
  const offenders: string[] = [];
  for (const file of files) {
    const lines = (await readFile(join(root, file), "utf8")).split(/\r?\n/);
    lines.forEach((line, index) => {
      if (GATE_NAME.test(line)) offenders.push(`${file.split("\\").join("/")}:${index + 1}`);
    });
  }
  return offenders;
};

test("the retired no-mistakes gate is neither configured nor described in instructions and docs", async () => {
  const offenders = await gateOffenders(".");
  const configured = await access(".no-mistakes.yaml").then(
    () => true,
    () => false,
  );
  const problems = [...offenders.map(location => `${location} names the retired gate`)];
  if (configured) problems.push(".no-mistakes.yaml exists at the repository root");
  assert.deepEqual(problems, [], `retired gate still referenced:\n${problems.join("\n")}`);
});

test("the guard flags the gate after a dot, in any Markdown extension and case, and skips only changelogs", async () => {
  const root = await mkdtemp(join(tmpdir(), "retired-gate-"));
  try {
    for (const file of ROOT_FILES) await writeFile(join(root, file), "clean\n");
    await mkdir(join(root, "docs", "design"), { recursive: true });
    await mkdir(join(root, "docs", "nested"), { recursive: true });
    await writeFile(join(root, "docs", "dotted.md"), "see .no-mistakes.yaml\n");
    await writeFile(join(root, "docs", "nested", "upper.MD"), "no-mistakes\n");
    await writeFile(join(root, "docs", "nested", "long.markdown"), "No-Mistakes\n");
    await writeFile(join(root, "docs", "nested", "longupper.MARKDOWN"), "no-mistakes\n");
    await writeFile(join(root, "docs", "CHANGELOG.md"), "no-mistakes\n");
    await writeFile(join(root, "docs", "CHANGELOG"), "no-mistakes\n");
    await writeFile(join(root, "docs", "CHANGELOG.markdown"), "no-mistakes\n");
    await writeFile(join(root, "docs", "CHANGELOG-notes.md"), "no-mistakes\n");
    await writeFile(join(root, "docs", "design", "v1.md"), "no-mistakes\n");
    assert.deepEqual((await gateOffenders(root)).sort(), [
      "docs/CHANGELOG-notes.md:1",
      "docs/dotted.md:1",
      "docs/nested/long.markdown:1",
      "docs/nested/longupper.MARKDOWN:1",
      "docs/nested/upper.MD:1",
    ]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

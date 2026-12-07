import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const MAX_LINES = 25;
const MAX_BYTES = 4096;

const forbidden: Array<[string, RegExp]> = [
  ["pasted bstack Non-negotiables", /non-negotiables/i],
  ["canonical test-quality block", /test[- ]quality/i],
  ["tests-are-never-required-first line", /tests?\s+(are|is)\s+never\s+required\s+first/i],
  ["tests-after rule", /tests?\s+(may|can|should)\s+(be\s+)?(written|added)\s+after/i],
];

test("AGENTS.md stays under the line and byte budget", async () => {
  const bytes = await readFile("AGENTS.md");
  const lines = bytes.toString("utf8").split("\n").length;
  assert.ok(lines < MAX_LINES, `AGENTS.md has ${lines} lines, budget is under ${MAX_LINES}`);
  assert.ok(bytes.length < MAX_BYTES, `AGENTS.md has ${bytes.length} bytes, budget is under ${MAX_BYTES}`);
});

test("AGENTS.md holds no pasted bstack block or tests-after rule", async () => {
  const text = await readFile("AGENTS.md", "utf8");
  for (const [name, pattern] of forbidden) {
    assert.doesNotMatch(text, pattern, `AGENTS.md contains a ${name}`);
  }
});

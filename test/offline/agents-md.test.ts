import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { conflicts, lineCount, MAX_BYTES, MAX_LINES } from "../support/agents-rules.js";

test("AGENTS.md stays under the line and byte budget", async () => {
  const bytes = await readFile("AGENTS.md");
  const lines = lineCount(bytes.toString("utf8"));
  assert.ok(lines < MAX_LINES, `AGENTS.md has ${lines} lines, budget is under ${MAX_LINES}`);
  assert.ok(bytes.length < MAX_BYTES, `AGENTS.md has ${bytes.length} bytes, budget is under ${MAX_BYTES}`);
});

test("AGENTS.md holds no pasted bstack block or tests-after rule", async () => {
  assert.deepEqual(conflicts(await readFile("AGENTS.md", "utf8")), []);
});

test("CONTRIBUTING.md holds no tests-first conflict or pasted bstack block", async () => {
  assert.deepEqual(conflicts(await readFile("CONTRIBUTING.md", "utf8")), []);
});

test("line budget counts a terminating newline once", () => {
  const text = `${Array.from({ length: 24 }, (_, index) => `- rule ${index}`).join("\n")}\n`;
  assert.equal(lineCount(text), 24);
});

test("a short test quality pointer is not a pasted block", () => {
  assert.deepEqual(conflicts("- Test quality: use the bstack verification skill.\n"), []);
});

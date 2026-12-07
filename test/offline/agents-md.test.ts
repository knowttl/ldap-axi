import assert from "node:assert/strict";
import test from "node:test";
import { MARKER, MAX_BYTES, MAX_LINES, repoRulesProblems, rulesProblems, TITLES } from "../support/agents-rules.js";

test("every AGENTS.md in the repo passes the rules check", async () => {
  assert.deepEqual(await repoRulesProblems("."), []);
});

test("two lines with Non-negotiable titles fail", () => {
  assert.equal(rulesProblems("AGENTS.md", `${TITLES[0]}\n${TITLES[3]}\n`, false).length, 1);
});

test("one line with Non-negotiable titles passes", () => {
  assert.deepEqual(rulesProblems("AGENTS.md", `${TITLES[0]} ${TITLES[3]}\n`, false), []);
});

test("the canonical test-quality marker fails", () => {
  assert.equal(rulesProblems("AGENTS.md", `<!-- ${MARKER} -->\n`, false).length, 1);
});

test("25 lines fail and a trailing newline counts once", () => {
  const lines = (count: number) => `${Array.from({ length: count }, (_, index) => `- rule ${index}`).join("\n")}\n`;
  assert.equal(rulesProblems("AGENTS.md", lines(MAX_LINES), true).length, 1);
  assert.deepEqual(rulesProblems("AGENTS.md", lines(MAX_LINES - 1), true), []);
});

test("more than 4096 bytes fail", () => {
  assert.equal(rulesProblems("AGENTS.md", "x".repeat(MAX_BYTES + 1), true).length, 1);
  assert.deepEqual(rulesProblems("AGENTS.md", "x".repeat(MAX_BYTES), true), []);
});

test("ordinary pointer lines pass", () => {
  const text = [
    "Read the canonical test-quality rules in the verification skill.",
    "**Test quality.** See docs/testing.md.",
    "Follow the bstack Non-negotiables in /bstack-mode.",
    "",
  ].join("\n");
  assert.deepEqual(rulesProblems("AGENTS.md", text, true), []);
});

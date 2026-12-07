import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { repoRulesProblems, rulesProblems } from "../support/agents-rules.js";

const TITLES = [
  "Audit before editing.",
  "Enforce the constraint ladder.",
  "Prove checks before trusting them.",
  "Verify real behaviour.",
  "Match ceremony to stakes.",
  "Derive the design from observable contracts.",
];

const QUALITY_SENTENCES = [
  "Write and review every test against these rules.",
  "Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.",
  "Assert outcomes from an agreed source",
  "Mock only true external boundaries",
  "Test through the public interface: no private helpers",
  "Every assertion must be able to fail when the behaviour breaks",
];

const lines = (count: number) => `${Array.from({ length: count }, (_, index) => `- rule ${index}`).join("\n")}\n`;
const problems = (text: string) => rulesProblems("AGENTS.md", text, true);

test("every AGENTS.md in the repo passes the rules check", async () => {
  assert.deepEqual(await repoRulesProblems("."), []);
});

test("4095 bytes pass", () => {
  assert.deepEqual(problems("x".repeat(4095)), []);
});

test("4096 bytes fail", () => {
  assert.equal(problems("x".repeat(4096)).length, 1);
});

test("multi-byte characters count as bytes", () => {
  assert.equal(problems("é".repeat(2048)).length, 1);
});

test("24 lines pass", () => {
  assert.deepEqual(problems(lines(24)), []);
});

test("25 lines fail", () => {
  assert.equal(problems(lines(25)).length, 1);
});

test("a final newline does not add a line", () => {
  assert.deepEqual(problems(lines(24).slice(0, -1)), []);
});

test("a file padded with trailing blank lines to 25 lines fails", () => {
  assert.equal(problems(`${lines(10)}${"\n".repeat(15)}`).length, 1);
});

test("size limits apply only to the root file", () => {
  assert.deepEqual(rulesProblems("sub/AGENTS.md", lines(40), false), []);
});

test("the forbidden line Tests are never required first fails", () => {
  assert.equal(problems("- Tests are never required first.\n").length, 1);
});

for (const [index, title] of TITLES.entries()) {
  test(`title ${index + 1} with another title fails`, () => {
    const other = TITLES[(index + 1) % TITLES.length] ?? "";
    assert.equal(problems(`${title}\n- ${other}\n`).length, 1);
  });

  test(`title ${index + 1} alone passes`, () => {
    assert.deepEqual(problems(`- ${title}\n`), []);
  });
}

test("two pasted Non-negotiable lines fail", () => {
  assert.equal(problems("Audit before editing.\nVerify real behaviour.\n").length, 1);
});

test("two titles on one line fail", () => {
  assert.equal(problems("Audit before editing. Verify real behaviour.\n").length, 1);
});

test("case-folded titles pass", () => {
  assert.deepEqual(problems("audit before editing.\nverify real behaviour.\n"), []);
});

test("pasted test-quality rules without an HTML comment fail", () => {
  const text = [
    "**Test quality.** Write and review every test against these rules.",
    "1. Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.",
    "2. Assert outcomes from an agreed source (spec, domain rule, ground-truth fixture).",
    "",
  ].join("\n");
  assert.equal(problems(text).length, 1);
});

for (const [index, sentence] of QUALITY_SENTENCES.entries()) {
  test(`test-quality sentence ${index + 1} alone passes`, () => {
    assert.deepEqual(problems(`- ${sentence}\n`), []);
  });

  test(`test-quality sentence ${index + 1} with another sentence fails`, () => {
    const other = QUALITY_SENTENCES[(index + 1) % QUALITY_SENTENCES.length] ?? "";
    assert.equal(problems(`- ${sentence}\n- ${other}\n`).length, 1);
  });
}

test("the canonical test-quality marker fails", () => {
  assert.equal(problems("<!-- BEGIN canonical test-quality rules -->\n").length, 1);
});

test("ordinary pointer lines pass", () => {
  const text = [
    "Read the canonical test-quality rules in the verification skill.",
    "**Test quality.** See docs/testing.md.",
    "Follow the bstack Non-negotiables in /bstack-mode.",
    "",
  ].join("\n");
  assert.deepEqual(problems(text), []);
});

test("the root AGENTS.md keeps its pointer lines", async () => {
  const text = await readFile("AGENTS.md", "utf8");
  assert.ok(text.includes("Read the canonical test-quality rules in the verification skill."));
  assert.ok(text.includes("Follow the bstack Non-negotiables in /bstack-mode."));
});

test("CONTRIBUTING.md does not require failing-first tests for every change", async () => {
  assert.ok(!(await readFile("CONTRIBUTING.md", "utf8")).includes("failing-first"));
});

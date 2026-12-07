export const MAX_LINES = 25;
export const MAX_BYTES = 4096;

const forbidden: Array<[string, RegExp]> = [
  ["pasted bstack Non-negotiables", /non-negotiables/i],
  ["canonical test-quality block", /test[- ]quality/i],
  ["tests-are-never-required-first line", /tests?\s+(are|is)\s+never\s+required\s+first/i],
  ["tests-after rule", /tests?\s+(may|can|should)\s+(be\s+)?(written|added)\s+after/i],
];

export function lineCount(text: string): number {
  return text.split("\n").length;
}

export function conflicts(text: string): string[] {
  return forbidden.filter(([, pattern]) => pattern.test(text)).map(([name]) => name);
}

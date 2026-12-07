import { readdir } from "node:fs/promises";
import { join, posix } from "node:path";

const HELPER_DIRECTORIES = new Set(["test/support", "test/fixtures"]);
const SOURCE_FILE = /\.(ts|mts|cts|js|mjs|cjs)$/;
const RUNNABLE = /^test\/[^/]+\/[^/]+\.test\.ts$/;

async function sourceFiles(root: string, directory: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = posix.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!HELPER_DIRECTORIES.has(path) && path !== "test/local-directory/openldap") found.push(...(await sourceFiles(root, path)));
    } else if (SOURCE_FILE.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
}

export async function undiscoveredTests(root: string): Promise<string[]> {
  return (await sourceFiles(root, "test")).filter(file => !RUNNABLE.test(file));
}

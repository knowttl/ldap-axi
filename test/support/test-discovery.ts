import { readdir } from "node:fs/promises";
import { join, posix } from "node:path";

const HELPER_DIRECTORIES = ["test/support", "test/fixtures", "test/local-directory/openldap"];
const TEST_NAMED = /\.test\.[^/]+$/;
const SOURCE_FILE = /\.(ts|mts|cts|js|mjs|cjs)$/;
const RUNNABLE = /^test\/[^/]+\/[^/]+\.test\.ts$/;

function inHelper(path: string): boolean {
  return HELPER_DIRECTORIES.some(directory => path.startsWith(`${directory}/`));
}

async function sourceFiles(root: string, directory: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = posix.join(directory, entry.name);
    if (entry.isDirectory()) {
      found.push(...(await sourceFiles(root, path)));
    } else if (SOURCE_FILE.test(entry.name) && (!inHelper(path) || TEST_NAMED.test(entry.name))) {
      found.push(path);
    }
  }
  return found;
}

export async function undiscoveredTests(root: string): Promise<string[]> {
  return (await sourceFiles(root, "test")).filter(file => !RUNNABLE.test(file));
}

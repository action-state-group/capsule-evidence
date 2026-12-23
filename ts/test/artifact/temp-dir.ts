// Temp directories for one test file, removed when the file's tests end,
// failed ones included.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll } from "vitest";

const directories: string[] = [];
const handles: { close(): unknown }[] = [];

afterAll(() => {
  // Databases first: an open one still holds its files.
  for (const handle of handles.splice(0)) handle.close();
  for (const directory of directories.splice(0))
    rmSync(directory, { recursive: true, force: true });
});

export function tempDir(prefix: string): string {
  const directory = mkdtempSync(join(tmpdir(), prefix));
  directories.push(directory);
  return directory;
}

/** Closes a database a failed test would otherwise leave open. */
export function closeAfter<T extends { close(): unknown }>(handle: T): T {
  handles.push(handle);
  return handle;
}

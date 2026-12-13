import { lstat, readdir } from "node:fs/promises";
import { join } from "node:path";

export async function assertRegularTree(root) {
  const pending = [root];
  while (pending.length > 0) {
    const directory = pending.pop();
    const directoryInfo = await lstat(directory);
    if (directoryInfo.isSymbolicLink()) {
      throw new Error("site build artifacts cannot contain symbolic links or junction points");
    }
    if (!directoryInfo.isDirectory()) {
      if (directory === root && directoryInfo.isFile()) {
        throw new Error("site build artifact root must be a directory");
      }
      if (!directoryInfo.isFile()) {
        throw new Error("site build artifacts must be regular files and directories");
      }
      continue;
    }

    for (const name of await readdir(directory)) {
      pending.push(join(directory, name));
    }
  }
}

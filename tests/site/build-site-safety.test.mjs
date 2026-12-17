import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { assertRegularTree } from "../../scripts/site_build_safety.mjs";

test("site build accepts a tree of regular files and directories", async () => {
  const root = await mkdtemp(join(tmpdir(), "fuse-site-tree-"));
  try {
    await mkdir(join(root, "snapshots"));
    await writeFile(join(root, "snapshots", "current.json"), "{}\n");
    await assert.doesNotReject(assertRegularTree(root));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("site build rejects symlinks in published benchmark artifacts", async (context) => {
  const root = await mkdtemp(join(tmpdir(), "fuse-site-tree-"));
  const outside = join(tmpdir(), `fuse-site-target-${process.pid}.json`);
  try {
    await writeFile(outside, "{}\n");
    try {
      await symlink(outside, join(root, "linked.json"));
    } catch (error) {
      if (["EPERM", "EACCES", "ENOTSUP", "EINVAL"].includes(error.code)) {
        context.skip(`symlink creation is unavailable: ${error.code}`);
        return;
      }
      throw error;
    }
    await assert.rejects(assertRegularTree(root), /symbolic links/);
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(outside, { force: true });
  }
});

test("site build rejects Windows junctions in published benchmark artifacts", async (context) => {
  if (process.platform !== "win32") {
    context.skip("Windows junctions are platform-specific");
    return;
  }

  const base = await mkdtemp(join(tmpdir(), "fuse-site-junction-"));
  const root = join(base, "reports");
  const outside = join(base, "outside");
  const link = join(root, "linked-directory");
  try {
    await mkdir(root);
    await mkdir(outside);
    try {
      await symlink(outside, link, "junction");
    } catch (error) {
      if (["EPERM", "EACCES", "ENOTSUP", "EINVAL"].includes(error.code)) {
        context.skip(`junction creation is unavailable: ${error.code}`);
        return;
      }
      throw error;
    }
    await assert.rejects(assertRegularTree(root), /symbolic links or junction points/);
  } finally {
    await rm(link, { recursive: true, force: true });
    await rm(base, { recursive: true, force: true });
  }
});

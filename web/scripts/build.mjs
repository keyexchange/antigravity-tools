// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Compiles TypeScript into a staging directory, copies static assets, and swaps dist/ atomically on success.

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = join(webRoot, "dist");
const publicDir = join(webRoot, "public");
const tscBin = join(webRoot, "node_modules", "typescript", "bin", "tsc");

if (!existsSync(tscBin)) {
  console.error("TypeScript compiler not found. Run npm install --no-audit --no-fund --no-package-lock in web/.");
  process.exit(1);
}

if (!existsSync(publicDir)) {
  console.error(`Missing public assets directory: ${publicDir}`);
  process.exit(1);
}

const stageDir = mkdtempSync(join(webRoot, ".dist-stage-"));
const backupDir = join(webRoot, `.dist-prev-${process.pid}`);
let swapped = false;

try {
  const stageJs = join(stageDir, "js");
  mkdirSync(stageJs, { recursive: true });

  const result = spawnSync(
    process.execPath,
    [tscBin, "-p", join(webRoot, "tsconfig.json"), "--outDir", stageJs],
    { cwd: webRoot, stdio: "inherit" },
  );

  if (result.error) {
    console.error(`Failed to launch tsc: ${result.error.message}`);
    process.exit(1);
  }
  if (result.signal) {
    console.error(`tsc terminated by signal ${result.signal}`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }

  cpSync(publicDir, stageDir, {
    recursive: true,
    filter: (src) => basename(src) !== ".DS_Store",
  });

  if (existsSync(backupDir)) {
    rmSync(backupDir, { recursive: true, force: true });
  }
  if (existsSync(distDir)) {
    renameSync(distDir, backupDir);
  }
  try {
    renameSync(stageDir, distDir);
    swapped = true;
  } catch (err) {
    if (existsSync(backupDir) && !existsSync(distDir)) {
      renameSync(backupDir, distDir);
    }
    throw err;
  }
  if (existsSync(backupDir)) {
    rmSync(backupDir, { recursive: true, force: true });
  }
} finally {
  if (!swapped && existsSync(stageDir)) {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

function sumDirBytes(dirPath) {
  let bytes = 0;
  let files = 0;
  for (const entry of readdirSync(dirPath)) {
    const full = join(dirPath, entry);
    const info = statSync(full);
    if (info.isDirectory()) {
      const sub = sumDirBytes(full);
      bytes += sub.bytes;
      files += sub.files;
    } else {
      bytes += info.size;
      files += 1;
    }
  }
  return { bytes, files };
}

const summary = sumDirBytes(distDir);
console.log(`Built web/dist: ${summary.files} files, ${(summary.bytes / 1024).toFixed(1)} KiB`);

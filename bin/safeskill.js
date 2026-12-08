#!/usr/bin/env node
"use strict";

const path = require("path");
const fs = require("fs");
const { spawnSync } = require("child_process");

const binName = process.platform === "win32" ? "safeskill.exe" : "safeskill";
const platformPkg = `@prohv/safe-skill-${process.platform}-${process.arch}`;

function resolveBinary() {
  try {
    return require.resolve(`${platformPkg}/${binName}`);
  } catch (_) {
    // Fallback for local source/repo development builds.
    const localCandidates = [
      path.join(__dirname, binName),
      path.join(__dirname, process.platform === "win32" ? "safeskill-win.exe" : `safeskill-${process.platform}`),
    ];
    for (const candidate of localCandidates) {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
    return null;
  }
}

const binPath = resolveBinary();
if (!binPath) {
  console.error(
    `SafeSkill binary not found for ${process.platform}-${process.arch} (expected optionalDependency "${platformPkg}").`
  );
  console.error("If you installed with --no-optional, reinstall without --no-optional or build from Go source.");
  process.exit(1);
}

const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (res.error) {
  console.error(`Failed to execute SafeSkill: ${res.error.message}`);
  process.exit(1);
}
process.exit(res.status === null ? 1 : res.status);

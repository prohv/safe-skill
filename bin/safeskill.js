#!/usr/bin/env node
"use strict";

const path = require("path");
const fs = require("fs");
const { spawnSync } = require("child_process");

const binName = process.platform === "win32" ? "safeskill.exe" : "safeskill";
const binPath = path.join(__dirname, binName);

if (!fs.existsSync(binPath)) {
  console.error(`SafeSkill binary not found at ${binPath}. Run 'node install.js' or rebuild from Go source.`);
  process.exit(1);
}

const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (res.error) {
  console.error(`Failed to execute SafeSkill: ${res.error.message}`);
  process.exit(1);
}
process.exit(res.status === null ? 1 : res.status);

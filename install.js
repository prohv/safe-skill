"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const map = {
  win32:  "bin/safeskill-win.exe",
  darwin: "bin/safeskill-darwin",
  linux:  "bin/safeskill-linux",
};

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function verifyChecksumIfPresent(rootDir, relSrc) {
  const sumsPath = path.join(rootDir, "bin", "SHA256SUMS");
  if (!fs.existsSync(sumsPath)) {
    return;
  }
  const base = path.basename(relSrc);
  const lines = fs.readFileSync(sumsPath, "utf8").split(/\r?\n/);
  let expected = null;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2 && (parts[1] === base || parts[1] === relSrc)) {
      expected = parts[0].toLowerCase();
      break;
    }
  }
  if (!expected) {
    throw new Error(`SHA256SUMS missing entry for ${base}`);
  }
  const actual = sha256File(path.join(rootDir, relSrc));
  if (actual !== expected) {
    throw new Error(`Checksum mismatch for ${base}: expected ${expected}, got ${actual}`);
  }
}

function install(rootDir = __dirname) {
  const relSrc = map[process.platform];
  if (!relSrc) {
    throw new Error("Unsupported platform: " + process.platform);
  }
  const src = path.join(rootDir, relSrc);
  if (!fs.existsSync(src)) {
    throw new Error("Source binary not found: " + src);
  }

  verifyChecksumIfPresent(rootDir, relSrc);

  const destName = process.platform === "win32" ? "safeskill.exe" : "safeskill";
  const dest = path.join(rootDir, "bin", destName);
  fs.copyFileSync(src, dest);
  if (process.platform !== "win32") {
    fs.chmodSync(dest, 0o755);
  }
}

if (require.main === module) {
  try {
    install(__dirname);
    console.log("SafeSkill installed! Usage:");
    console.log("  safe-skill scan <path>");
    console.log("  safe-skill proxy wrap -- npm install <pkg>");
    console.log("  safe-skill proxy run");
  } catch (err) {
    console.error("SafeSkill install failed:", err.message);
    process.exit(1);
  }
}

module.exports = { install, verifyChecksumIfPresent, sha256File };

"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const rootDir = path.resolve(__dirname, "..");
const rootPkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));
const outBase = path.join(rootDir, "dist", "npm");

const targets = [
  { pkg: "safe-skill-cli-win32-x64", os: "win32", cpu: "x64", goos: "windows", goarch: "amd64", bin: "safeskill.exe" },
  { pkg: "safe-skill-cli-linux-x64", os: "linux", cpu: "x64", goos: "linux", goarch: "amd64", bin: "safeskill" },
  { pkg: "safe-skill-cli-darwin-arm64", os: "darwin", cpu: "arm64", goos: "darwin", goarch: "arm64", bin: "safeskill" },
  { pkg: "safe-skill-cli-darwin-x64", os: "darwin", cpu: "x64", goos: "darwin", goarch: "amd64", bin: "safeskill" },
];

fs.rmSync(outBase, { recursive: true, force: true });
fs.mkdirSync(outBase, { recursive: true });

for (const t of targets) {
  const pkgDir = path.join(outBase, t.pkg);
  fs.mkdirSync(pkgDir, { recursive: true });

  const outBin = path.join(pkgDir, t.bin);
  console.log(`Building ${t.pkg} (${t.goos}/${t.goarch})...`);
  execFileSync(
    "go",
    ["build", "-trimpath", "-ldflags=-s -w", "-o", outBin, "./cmd/safeskill/"],
    {
      cwd: rootDir,
      stdio: "inherit",
      env: { ...process.env, CGO_ENABLED: "0", GOOS: t.goos, GOARCH: t.goarch },
    }
  );
  if (t.os !== "win32") {
    fs.chmodSync(outBin, 0o755);
  }

  const meta = {
    name: t.pkg,
    version: rootPkg.version,
    description: `${t.os} (${t.cpu}) binary for safe-skill-cli`,
    license: rootPkg.license || "MIT",
    os: [t.os],
    cpu: [t.cpu],
    files: [t.bin],
    preferUnplugged: true,
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), JSON.stringify(meta, null, 2) + "\n", "utf8");
  fs.writeFileSync(
    path.join(pkgDir, "README.md"),
    `# ${t.pkg}\n\nPlatform binary (${t.os}/${t.cpu}) for \`safe-skill-cli\`.\n`,
    "utf8"
  );
}

console.log("\nBuilt platform packages in dist/npm/. Publish order:");
for (const t of targets) {
  console.log(`  npm publish ./dist/npm/${t.pkg}`);
}
console.log("  npm publish .");

// Explicit native addon copy step (replaces forbidden npm postinstall scripts).
// Copies cargo's compiled cdylib for `core-napi` to `crates/core-napi/lynceus_core_napi.node`.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");
const args = process.argv.slice(2);
for (const arg of args) {
  if (arg !== "--release") {
    throw new Error(`Unknown flag '${arg}'. Supported flags: --release`);
  }
}
const profile = args.includes("--release") ? "release" : "debug";
const targetDir = path.join(repoRoot, "target", profile);

const candidates = [
  "libcore_napi.dylib",
  "libcore_napi.so",
  "core_napi.dll",
];

let source = null;
for (const name of candidates) {
  const full = path.join(targetDir, name);
  if (fs.existsSync(full)) {
    source = full;
    break;
  }
}

if (source === null) {
  throw new Error(
    `Compiled core-napi cdylib not found in ${targetDir}. Looked for: ${candidates.join(", ")}`,
  );
}

const destDir = path.join(repoRoot, "crates", "core-napi");
const dest = path.join(destDir, "lynceus_core_napi.node");
fs.copyFileSync(source, dest);
console.log(`Copied ${path.relative(repoRoot, source)} -> ${path.relative(repoRoot, dest)}`);

import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(rootDir, "dist");
const tscBin = require.resolve("typescript/bin/tsc");

rmSync(distDir, { recursive: true, force: true });

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.esm.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.cjs.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

mkdirSync(resolve(distDir, "esm"), { recursive: true });
mkdirSync(resolve(distDir, "cjs"), { recursive: true });

writeFileSync(resolve(distDir, "esm", "package.json"), '{\n  "type": "module"\n}\n', "utf8");
writeFileSync(resolve(distDir, "cjs", "package.json"), '{\n  "type": "commonjs"\n}\n', "utf8");

// Emit explicit .cjs / .d.cts CommonJS entry shims matching package.json exports
writeFileSync(
  resolve(distDir, "cjs", "index.cjs"),
  '"use strict";\nmodule.exports = require("./index.js");\n',
  "utf8",
);
writeFileSync(
  resolve(distDir, "cjs", "index.d.cts"),
  'export * from "./index.js";\n',
  "utf8",
);
writeFileSync(
  resolve(distDir, "cjs", "server.cjs"),
  '"use strict";\nmodule.exports = require("./server.js");\n',
  "utf8",
);
writeFileSync(
  resolve(distDir, "cjs", "server.d.cts"),
  'export * from "./server.js";\n',
  "utf8",
);

function walkFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...walkFiles(full));
    } else {
      found.push(full);
    }
  }
  return found;
}

const allDistFiles = walkFiles(distDir);
const mapFiles = allDistFiles.filter((file) => file.endsWith(".map"));
if (mapFiles.length > 0) {
  throw new Error(`Unexpected source or declaration map files in dist/: ${mapFiles.join(", ")}`);
}

// 1. Verify ZERO third-party rxdb / rxjs imports or requires in ALL emitted JS/CJS/.d.ts/.d.cts files.
const RXDB_IMPORT_RE =
  /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["'](?:rxdb|rxjs)(?:\/|["'])/;
for (const file of allDistFiles.filter(
  (f) => f.endsWith(".js") || f.endsWith(".cjs") || f.endsWith(".d.ts") || f.endsWith(".d.cts"),
)) {
  const src = readFileSync(file, "utf8");
  if (RXDB_IMPORT_RE.test(src)) {
    throw new Error(`Unexpected rxdb/rxjs import in emitted artifact: ${file}`);
  }
}

// 2. Verify ZERO node:*, Buffer, or process references in ALL browser-safe entrypoint modules!
const BROWSER_MODULES = new Set([
  "index.js",
  "index.cjs",
  "index.d.ts",
  "index.d.cts",
  "catalog.js",
  "catalog.d.ts",
  "problem-details.js",
  "problem-details.d.ts",
  "redactor.js",
  "redactor.d.ts",
  "rxdb-types.js",
  "rxdb-types.d.ts",
  "schemas.js",
  "schemas.d.ts",
  "plugin.js",
  "plugin.d.ts",
  "replication.js",
  "replication.d.ts",
]);

const NODE_BUILTIN_RE = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/;
const NODE_GLOBAL_RE = /\b(?:Buffer|process)\b/;

for (const file of allDistFiles) {
  const name = basename(file);
  if (!BROWSER_MODULES.has(name)) continue;
  const src = readFileSync(file, "utf8");
  const codeOnly = src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "");
  if (NODE_BUILTIN_RE.test(codeOnly)) {
    throw new Error(`Forbidden node:* import in browser-safe entrypoint artifact: ${file}`);
  }
  if (NODE_GLOBAL_RE.test(codeOnly)) {
    throw new Error(`Forbidden Buffer/process reference in browser-safe entrypoint artifact: ${file}`);
  }
}

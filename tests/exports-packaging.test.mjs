import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as esmBrowserExports from "../dist/esm/index.js";
import * as esmServerExports from "../dist/esm/server.js";

const require = createRequire(import.meta.url);
const cjsBrowserExports = require("../dist/cjs/index.cjs");
const cjsServerExports = require("../dist/cjs/server.cjs");

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

function walkFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walkFiles(full));
    else files.push(full);
  }
  return files;
}

test("packaging: ESM and CJS exports are identical for both browser (.) and server (./server)", () => {
  assert.deepEqual(Object.keys(esmBrowserExports).sort(), Object.keys(cjsBrowserExports).sort());
  assert.deepEqual(Object.keys(esmServerExports).sort(), Object.keys(cjsServerExports).sort());

  for (const name of [
    "PAYMOS_INVOICE_RX_SCHEMA",
    "PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA",
    "PAYMOS_OUTBOX_RX_SCHEMA",
    "RxDBPaymosPlugin",
    "canTransitionPaymosInvoiceStatus",
    "mergePaymosInvoiceConflictHandler",
    "mergePaymosOutboxConflictHandler",
    "mergePaymosPaymentChannelConflictHandler",
    "createPaymosPullHandler",
    "createPaymosPushHandler",
    "createPaymosOutboxPushHandler",
    "PaymosHttpError",
    "PaymosBrowserCredentialError",
    "PaymosPartitionMismatchError",
    "PAYMOS_CATALOG",
    "redactSecrets",
    "sanitizeForDisplay",
    "createProblemDetails",
    "parseProblemDetails",
    "parseStrictJsonObject",
  ]) {
    assert.ok(name in esmBrowserExports, `Missing browser export ${name}`);
  }

  for (const serverOnly of [
    "createPaymosReplicationServer",
    "createInMemoryPaymosReplicationStore",
    "signPaymosRequest",
    "verifyPaymosWebhook",
    "verifyWebhookHttpRequest",
  ]) {
    assert.equal(serverOnly in esmBrowserExports, false, `${serverOnly} must stay in ./server`);
    assert.equal(serverOnly in esmServerExports, true, `Missing server export ${serverOnly}`);
  }
});

test("packaging: package.json enforces zero runtime dependencies, optional rxdb peerDep, and canonical metadata", () => {
  const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "rxdb-paymos");
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.author, "Alex Volkov <alex@paymos.io>");
  assert.equal(pkg.homepage, "https://paymos.io/docs/overview");
  assert.equal(pkg.repository.url, "git+https://github.com/Paymos-labs/rxdb-paymos.git");
  assert.equal(pkg.sideEffects, false);
  assert.equal(pkg.scripts.test, "node --test");
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.peerDependencies.rxdb, ">=15.0.0 <18.0.0");
  assert.equal(pkg.peerDependenciesMeta.rxdb.optional, true);
  assert.equal(pkg.engines.node, ">=20.0.0");
  assert.deepEqual(pkg.files, ["dist", "LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md"]);
});

test("packaging: dist/ has zero .map files, zero rxdb/rxjs imports, and zero Node globals in browser modules", () => {
  const distFiles = walkFiles(resolve(ROOT, "dist"));
  assert.ok(distFiles.length > 0);
  assert.deepEqual(distFiles.filter((f) => f.endsWith(".map")), []);

  const rxdbImportRe = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["'](?:rxdb|rxjs)(?:\/|["'])/;
  for (const file of distFiles.filter(
    (f) => f.endsWith(".js") || f.endsWith(".cjs") || f.endsWith(".d.ts") || f.endsWith(".d.cts"),
  )) {
    const content = readFileSync(file, "utf8");
    assert.equal(rxdbImportRe.test(content), false, `Emitted artifact must not import rxdb/rxjs: ${file}`);
  }

  const browserFiles = new Set([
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
  const nodeBuiltinRe = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/;
  const nodeGlobalRe = /\b(?:Buffer|process)\b/;

  for (const file of distFiles) {
    if (!browserFiles.has(basename(file))) continue;
    const codeOnly = readFileSync(file, "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    assert.equal(nodeBuiltinRe.test(codeOnly), false, `Browser module must not import node:*: ${file}`);
    assert.equal(nodeGlobalRe.test(codeOnly), false, `Browser module must not reference Buffer/process: ${file}`);
  }
});

test("packaging: standalone browser (types:[]) and server TypeScript consumers compile under --strict --exactOptionalPropertyTypes --skipLibCheck false without rxdb", () => {
  const tscBin = require.resolve("typescript/bin/tsc");

  // 1. Standalone browser consumer: ZERO @types/node (types: []), ZERO rxdb!
  const browserDir = mkdtempSync(join(tmpdir(), "rxdb-paymos-browser-ts-"));
  try {
    const pkgDest = join(browserDir, "node_modules", "rxdb-paymos");
    mkdirSync(pkgDest, { recursive: true });
    cpSync(resolve(ROOT, "package.json"), join(pkgDest, "package.json"));
    cpSync(resolve(ROOT, "dist"), join(pkgDest, "dist"), { recursive: true });

    writeFileSync(join(browserDir, "package.json"), '{"type":"module"}\n', "utf8");
    writeFileSync(
      join(browserDir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "ESNext",
          moduleResolution: "Bundler",
          lib: ["ES2022", "DOM", "DOM.Iterable"],
          types: [],
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: ["browser-consumer.ts"],
      }),
    );
    writeFileSync(
      join(browserDir, "browser-consumer.ts"),
      [
        'import {',
        '  PAYMOS_INVOICE_RX_SCHEMA,',
        '  PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA,',
        '  PAYMOS_OUTBOX_RX_SCHEMA,',
        '  RxDBPaymosPlugin,',
        '  mergePaymosInvoiceConflictHandler,',
        '  createPaymosPullHandler,',
        '  createPaymosPushHandler,',
        '  createPaymosOutboxPushHandler,',
        '  PaymosHttpError,',
        '  PAYMOS_CATALOG,',
        '} from "rxdb-paymos";',
        'const pull = createPaymosPullHandler({ proxyBaseUrl: "/api/paymos/rxdb", collection: "invoices" });',
        'const push = createPaymosPushHandler({ proxyBaseUrl: "/api/paymos/rxdb", collection: "invoices" });',
        'const outboxPush = createPaymosOutboxPushHandler({ proxyBaseUrl: "/api/paymos/rxdb" });',
        'export async function check() {',
        '  try {',
        '    const res = await pull(undefined, 20);',
        '    const c1 = await push([]);',
        '    const c2 = await outboxPush([]);',
        '    return (',
        '      res.documents.length >= 0 &&',
        '      c1.length === 0 &&',
        '      c2.length === 0 &&',
        '      RxDBPaymosPlugin.rxdb === true &&',
        '      PAYMOS_INVOICE_RX_SCHEMA.primaryKey === "id" &&',
        '      PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA.primaryKey === "id" &&',
        '      PAYMOS_OUTBOX_RX_SCHEMA.primaryKey === "id" &&',
        '      typeof mergePaymosInvoiceConflictHandler.resolve === "function" &&',
        '      PAYMOS_CATALOG.model === "custodial"',
        '    );',
        '  } catch (err) {',
        '    return err instanceof PaymosHttpError && err.status >= 400;',
        '  }',
        '}',
      ].join("\n"),
    );

    execFileSync(process.execPath, [tscBin, "-p", join(browserDir, "tsconfig.json")], {
      cwd: browserDir,
      stdio: "pipe",
    });
  } finally {
    rmSync(browserDir, { recursive: true, force: true });
  }

  // 2. Server NodeNext standalone consumer: ZERO rxdb, @types/node only
  const serverDir = mkdtempSync(join(tmpdir(), "rxdb-paymos-server-ts-"));
  try {
    const pkgDest = join(serverDir, "node_modules", "rxdb-paymos");
    mkdirSync(pkgDest, { recursive: true });
    cpSync(resolve(ROOT, "package.json"), join(pkgDest, "package.json"));
    cpSync(resolve(ROOT, "dist"), join(pkgDest, "dist"), { recursive: true });

    const typesNodeSrc = resolve(ROOT, "node_modules", "@types", "node");
    const typesDest = join(serverDir, "node_modules", "@types");
    mkdirSync(typesDest, { recursive: true });
    symlinkSync(typesNodeSrc, join(typesDest, "node"), "junction");

    writeFileSync(join(serverDir, "package.json"), '{"type":"module"}\n', "utf8");
    writeFileSync(
      join(serverDir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: ["server-consumer.ts"],
      }),
    );
    writeFileSync(
      join(serverDir, "server-consumer.ts"),
      [
        'import {',
        '  createPaymosReplicationServer,',
        '  signPaymosRequest,',
        '  verifyWebhookHttpRequest,',
        '} from "rxdb-paymos/server";',
        'export const syncServer = createPaymosReplicationServer({ apiKey: "pk_test_1", apiSecret: "sk_test_1", webhookSecret: "whsec_demo", authenticate: () => true });',
        'export const signed = signPaymosRequest({ apiKey: "pk_test_1", apiSecret: "sk_test_1", timestamp: 1700000000, method: "GET", path: "/v1/invoices" });',
        'export const webhookCheck = verifyWebhookHttpRequest({ method: "POST", headers: {}, rawBody: "{}", secret: "whsec_demo" });',
      ].join("\n"),
    );

    execFileSync(process.execPath, [tscBin, "-p", join(serverDir, "tsconfig.json")], {
      cwd: serverDir,
      stdio: "pipe",
    });
  } finally {
    rmSync(serverDir, { recursive: true, force: true });
  }
});

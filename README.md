# rxdb-paymos

Zero-runtime-dependency TypeScript **RxDB local-first POS & invoice sync plugin**, monotonic conflict handler, and Node.js HMAC-SHA256 replication & webhook server for [Paymos](https://paymos.io/) — a custodial crypto payment processor with unified double-entry merchant balances per asset.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Why Local-First POS Sync with RxDB + Paymos?

Point-of-sale tablets, retail kiosks, and mobile cash registers frequently experience flaky Wi-Fi or intermittent cellular links. `rxdb-paymos` lets your app stay reactive and offline-capable in [RxDB](https://rxdb.info/) (`>=15.0.0 <18.0.0`) while keeping Paymos signing secrets strictly on your server:

1. **`rxdb-paymos` (Browser-Safe Default Entrypoint):**
   - Contains **zero** `node:*`, `Buffer`, `process`, or `rxdb` runtime imports — works cleanly in Vite, Webpack, esbuild, Rollup, browsers, Electron renderers, and WebWorkers.
   - **Canonical JSON Schema draft-07 `RxJsonSchema` v0 definitions:**
     - `PAYMOS_INVOICE_RX_SCHEMA` — exact 9 wire `InvoiceStatus` values, 50 currencies (45 ISO 4217 fiats + 4 stablecoins + gold-backed `XAUT`), 13 mainnet deposit networks, fixed-decimal string amounts (zero JavaScript floats), immutable `is_test` partition (`final: true`), and indexes on `["status", "updated_at"]`, `["external_order_id"]`, and `["is_test", "updated_at"]`.
     - `PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA` — strictly scoped to the 11 Payment Channel networks (excluding deposit-only `NEAR` and `SUI`).
     - `PAYMOS_OUTBOX_RX_SCHEMA` — offline POS invoice-creation queue that buffers pending orders locally until connectivity returns.
   - **`RxDBPaymosPlugin` & Monotonic Conflict Resolution:**
     - Idiomatic RxDB `RxPlugin` (`addRxPlugin(RxDBPaymosPlugin)`) adding Paymos monotonic transition guards and POS collection/document helpers (`canTransitionPaymosInvoiceStatus`, `enqueuePaymosInvoice`, `findOpenPaymosInvoices`, `findSettledPaymosInvoices`, `findPendingPaymosOutbox`).
     - `mergePaymosInvoiceConflictHandler` enforces Paymos monotonic status precedence and immutable `is_test` partition isolation so stale offline updates **never** downgrade a settled `paid` or `paid_over` invoice back to `awaiting_payment`, and `invoice.paid_late` annotations preserve terminal `expired`/`underpaid` states with `paid_late_at`.
   - **Drop-In `replicateRxCollection` Handlers:**
     - `createPaymosPullHandler` and `createPaymosPushHandler` (plus `createPaymosOutboxPushHandler`) plug directly into `replicateRxCollection` from `rxdb/plugins/replication`.
     - Strictly refuses `apiKey`/`apiSecret` in browser options (`PaymosBrowserCredentialError`), blocks direct browser URLs to `api.paymos.io` / `checkout.paymos.io` / `pay.paymos.io` / `app.paymos.io`, validates `hosted_checkout_url` against canonical Paymos checkout origins, and parses RFC 9457 `ProblemDetails` errors redacted in linear `O(N)` time.
2. **`rxdb-paymos/server` (Node.js Replication & Webhook Endpoint):**
   - `createPaymosReplicationServer` requires a mandatory fail-closed `authenticate(req)` callback at construction (throws `RangeError` if omitted) for `/pull/*` and `/push/*` checkpoint endpoints (`/pull/invoices`, `/pull/payment-channels`, `/push/invoices`, `/push/outbox`) and exposes a constant-time dual-secret `X-Webhook-Signature` endpoint (`/webhooks/paymos`) for both Web Fetch (`Request`/`Response`) and Node.js `http` (`IncomingMessage`/`ServerResponse`).
   - Signs upstream `/v1/invoices` and `/v1/payment-channels` calls on `https://api.paymos.io` with canonical HMAC-SHA256 (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` and `X-Request-Timestamp`), accepting `sk_live_*` / `sk_test_*` signing secrets only.
   - Strictly strips client `Authorization`, `Cookie`, and `Host` headers, enforces 1 MiB streaming body caps, disables upstream redirects (`redirect: "manual"`), validates strict RFC 8259 JSON, and returns RFC 9457 `application/problem+json` errors with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.

## Paymos Capabilities Supported

- **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Pricing Currencies:** 5 crypto settlement assets + 45 ISO 4217 fiat currencies (`0`/`2`/`3` minor-unit decimals).
- **Pricing & Onboarding:** Standard **1.0%** incoming processing fee (reduced down to **0.3%** on request for high-volume merchants; configurable `0–100%` payer pass-through), **0% Paymos withdrawal commission** (disclosed subsidised network fee only), and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. See [Paymos Pricing](https://paymos.io/pricing) and [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Single Shared API Host:** Production and Sandbox share `https://api.paymos.io` on the same `/v1/...` routes (`pk_live_*` vs `pk_test_*` selects the environment).

## Installation

```bash
npm install rxdb-paymos
```

`rxdb` (`>=15.0.0 <18.0.0`) is an optional peer dependency; `rxdb-paymos` installs zero runtime dependencies.

## Quick Start

### 1. Register `RxDBPaymosPlugin`, Schemas & Conflict Handlers in the Browser

```ts
import { addRxPlugin, createRxDatabase } from "rxdb";
import { getRxStorageMemory } from "rxdb/plugins/storage-memory";
import { replicateRxCollection } from "rxdb/plugins/replication";
import {
  RxDBPaymosPlugin,
  PAYMOS_INVOICE_RX_SCHEMA,
  PAYMOS_OUTBOX_RX_SCHEMA,
  PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA,
  mergePaymosInvoiceConflictHandler,
  mergePaymosOutboxConflictHandler,
  mergePaymosPaymentChannelConflictHandler,
  createPaymosPullHandler,
  createPaymosPushHandler,
  createPaymosOutboxPushHandler,
} from "rxdb-paymos";

addRxPlugin(RxDBPaymosPlugin);

const db = await createRxDatabase({
  name: "paymos_pos_terminal",
  storage: getRxStorageMemory(),
});

await db.addCollections({
  invoices: {
    schema: PAYMOS_INVOICE_RX_SCHEMA,
    conflictHandler: mergePaymosInvoiceConflictHandler,
  },
  payment_channels: {
    schema: PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA,
    conflictHandler: mergePaymosPaymentChannelConflictHandler,
  },
  outbox: {
    schema: PAYMOS_OUTBOX_RX_SCHEMA,
    conflictHandler: mergePaymosOutboxConflictHandler,
  },
});

// Replicate Paymos invoices monotonically with your server
const invoiceReplication = replicateRxCollection({
  collection: db.invoices,
  replicationIdentifier: "paymos-pos-invoices",
  pull: {
    handler: createPaymosPullHandler({
      proxyBaseUrl: "/api/paymos/rxdb",
      collection: "invoices",
    }),
    batchSize: 50,
  },
  push: {
    handler: createPaymosPushHandler({
      proxyBaseUrl: "/api/paymos/rxdb",
      collection: "invoices",
    }),
    batchSize: 20,
  },
});

// Queue an invoice locally while offline — flushes automatically once online
await db.outbox.enqueuePaymosInvoice({
  project_id: "prj_pos_1",
  external_order_id: "pos-register-01-order-42",
  amount: "24.50",
  currency: "USD",
  network: "TRC20",
  is_test: true,
  pos_note: "Table 7 espresso + pastry",
});

const outboxReplication = replicateRxCollection({
  collection: db.outbox,
  replicationIdentifier: "paymos-pos-outbox",
  push: {
    handler: createPaymosOutboxPushHandler({
      proxyBaseUrl: "/api/paymos/rxdb",
    }),
    batchSize: 10,
  },
});
```

### 2. Mount the Replication & Webhook Server (`rxdb-paymos/server`)

#### Web Fetch (`Request`/`Response` — Next.js App Router, Remix, SvelteKit, Astro, Hono)

```ts
import { createPaymosReplicationServer } from "rxdb-paymos/server";

const paymosSync = createPaymosReplicationServer({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!, // pk_live_* or pk_test_*
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!, // sk_live_* or sk_test_*
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!, // primary whsec_*
  secondaryWebhookSecret: process.env.PAYMOS_WEBHOOK_PREV_SECRET, // optional rotation whsec_*
  basePath: "/api/paymos/rxdb",
  // Mandatory fail-closed auth hook (must return strict true; throws RangeError if omitted):
  async authenticate(req) {
    // Verify your POS terminal session before serving /pull/* and /push/*
    return verifyPosSession(req.headers);
  },
});

export const GET = (request: Request) => paymosSync.handleWebRequest(request);
export const POST = (request: Request) => paymosSync.handleWebRequest(request);
```

#### Node.js `http` / Express

```ts
import http from "node:http";
import { createPaymosReplicationServer } from "rxdb-paymos/server";

const paymosSync = createPaymosReplicationServer({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!,
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!,
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET!,
  basePath: "/api/paymos/rxdb",
  // Mandatory fail-closed auth hook for /pull/* and /push/* (throws RangeError if omitted):
  async authenticate(req) {
    return verifyPosSession(req.headers);
  },
});

http.createServer((req, res) => {
  if (req.url?.startsWith("/api/paymos/rxdb/")) {
    void paymosSync.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
}).listen(3001);
```

## Endpoints Mounted by `createPaymosReplicationServer`

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `{basePath}/pull/invoices` | `GET` | `authenticate` | Pull monotonic invoice checkpoints (`(updated_at, id)`) |
| `{basePath}/pull/payment-channels` | `GET` | `authenticate` | Pull Payment Channel checkpoints (11 supported networks) |
| `{basePath}/push/invoices` | `POST` | `authenticate` | Push cancellations / local POS notes; returns authoritative conflicts |
| `{basePath}/push/outbox` | `POST` | `authenticate` | Flush offline POS orders to `POST /v1/invoices` and return `hosted_checkout_url` |
| `{basePath}/webhooks/paymos` | `POST` | `X-Webhook-Signature` | Dual-secret constant-time webhook ingestion updating checkpoint stream |

## Documentation & Resources

- [Paymos Homepage](https://paymos.io/)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Server SDKs & Integrations](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Webhooks Guide](https://paymos.io/docs/webhooks) & [Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT © [Paymos Labs](https://paymos.io/)

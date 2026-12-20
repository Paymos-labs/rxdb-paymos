# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`rxdb-paymos` is built with zero third-party runtime dependencies and strict fail-closed invariants across both browser and server entrypoints:

- **Strict browser/server credential boundary:** The default `rxdb-paymos` entrypoint contains zero `node:*`, `Buffer`, `process`, or `rxdb` runtime imports and refuses any `apiKey`, `apiSecret`, `webhookSecret`, or Paymos HMAC header with `PaymosBrowserCredentialError`. It connects strictly to a merchant-controlled replication server (`proxyBaseUrl`), refuses direct browser calls to `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, and `app.paymos.io`, and allows `http://` only for canonical loopback (`127.0.0.1`, `localhost`, `[::1]`) when strict boolean `allowLoopbackHttp: true` is configured.
- **Monotonic state & environment partition isolation:** `mergePaymosInvoiceConflictHandler` and `createPaymosReplicationServer` enforce Paymos monotonic invoice status precedence so stale offline updates never downgrade settled (`paid`/`paid_over`) or terminal invoices, keep terminal `expired`/`underpaid` status with `paid_late_at` on `invoice.paid_late`, and reject cross-partition Sandbox/Production (`is_test`) merges with `PaymosPartitionMismatchError` / RFC 9457 `409 Conflict`.
- **Server-side HMAC-SHA256 signing & header isolation:** `rxdb-paymos/server` locks upstream calls to `https://api.paymos.io` by default, accepts only Payment keys (`pk_live_*`/`pk_test_*`) paired with `sk_live_*`/`sk_test_*` secrets (rejecting `rs_*` and `wgt_*`), strips client `Authorization`, `Cookie`, and `Host` headers before calling upstream, disables redirects (`redirect: "manual"`), and caps request/response streams at `1 MiB`.
- **RFC 8259 strict JSON & RFC 9457 ProblemDetails:** All incoming and upstream JSON payloads are parsed with bounded depth (`<= 32`), duplicate-key rejection (including `\uXXXX` escapes), prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`), numeric bounds, and lone-surrogate rejection. All HTTP errors emit canonical RFC 9457 `application/problem+json` envelopes with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Constant-time dual-secret webhook verification:** `verifyWebhookHttpRequest` and `/webhooks/paymos` enforce strict HTTP framing precedence (`405` -> `413` -> `415 Content-Encoding` -> `400` -> `415 Content-Type` -> `401` -> `400` strict JSON) and branchless `crypto.timingSafeEqual` across all `(secret, v1)` pairs with a non-prefixed constant-work dummy HMAC key.
- **Linear-time `O(N)` secret redaction:** Every `PaymosHttpError` and server error response scrubs Paymos keys, signing secrets, webhook secrets, authorization tokens, and ECMA-48 ANSI/C1 control sequences via the bounded `O(N)` redactor.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for undisclosed vulnerabilities). Include reproduction steps, affected version, and impact details.

For official Paymos integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/overview](https://paymos.io/docs/overview).

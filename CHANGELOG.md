# Changelog

All notable changes to `rxdb-paymos` are documented in this file.

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-20

### Added
- Browser-safe default entrypoint (`rxdb-paymos`) with zero runtime dependencies and zero `node:*`, `Buffer`, `process`, or `rxdb` runtime imports:
  - Canonical JSON Schema draft-07 `RxJsonSchema` v0 definitions (`PAYMOS_INVOICE_RX_SCHEMA`, `PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA`, `PAYMOS_OUTBOX_RX_SCHEMA`).
  - Idiomatic RxDB plugin (`RxDBPaymosPlugin`) with monotonic invoice transition helpers (`canTransitionPaymosInvoiceStatus`) and local POS query/outbox helpers.
  - Custom RxDB conflict handlers (`mergePaymosInvoiceConflictHandler`, `mergePaymosOutboxConflictHandler`, `mergePaymosPaymentChannelConflictHandler`) enforcing Paymos monotonic invoice precedence and immutable `is_test` partition isolation.
  - Drop-in `replicateRxCollection` handlers (`createPaymosPullHandler`, `createPaymosPushHandler`, `createPaymosOutboxPushHandler`) with browser credential/origin guards, Hosted Checkout URL allowlist validation, 1 MiB streaming cap, and RFC 9457 `ProblemDetails` redaction.
- Server-side Node.js subpath entrypoint (`rxdb-paymos/server`):
  - `createPaymosReplicationServer` exposing pull/push checkpoint endpoints and constant-time dual-secret `X-Webhook-Signature` webhook sync (`invoice.paid_late` preserves terminal `expired`/`underpaid` with `paid_late_at`).
  - Canonical Paymos Merchant API v1 HMAC-SHA256 signer (`signPaymosRequest`) and branchless webhook verifier (`verifyPaymosWebhook`, `verifyWebhookHttpRequest`) verified against all 20/20 conformance vectors.
  - Strictly linear-time `O(N)` secret redactor and ANSI/C1 control scrubber.

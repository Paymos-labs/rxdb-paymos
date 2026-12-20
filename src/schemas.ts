/**
 * Canonical JSON Schema draft-07 / RxDB `RxJsonSchema` v0 definitions and
 * strict wire-to-RxDB document normalizers for Paymos POS & invoice sync:
 *
 * - `PAYMOS_INVOICE_RX_SCHEMA`: 9 wire `InvoiceStatus`, 50 currencies (45 ISO 4217 fiats
 *   + 4 stablecoins + gold-backed `XAUT`), 13 deposit networks, strict fixed-decimal string
 *   amounts (zero JS floats), immutable `is_test` partition, indexes on
 *   `["status", "updated_at"]`, `["external_order_id"]`, and `["is_test", "updated_at"]`.
 * - `PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA`: 11 Payment Channel networks (deposit-only `NEAR`
 *   and `SUI` strictly excluded), immutable `is_test` partition.
 * - `PAYMOS_OUTBOX_RX_SCHEMA`: offline POS invoice-creation queue storing pending requests
 *   locally until online.
 *
 * Browser-safe and Node.js-safe (zero Node built-ins, zero `rxdb` runtime imports).
 */

import {
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosPaymentChannelNetworkStatus,
  isPaymosPaymentChannelStatus,
  isPaymosTerminalInvoiceStatus,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  validateCheckoutUrl,
  type PaymosCryptoAsset,
  type PaymosCurrency,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
  type PaymosPaymentChannelNetwork,
  type PaymosPaymentChannelNetworkStatus,
  type PaymosPaymentChannelStatus,
} from "./catalog.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  redactAndTruncate,
} from "./redactor.js";
import type {
  PaymosInvoiceDoc,
  PaymosInvoiceLineItem,
  PaymosOutboxDoc,
  PaymosOutboxSyncStatus,
  PaymosPaymentChannelDoc,
  PaymosPaymentChannelNetworkItem,
  PaymosPaymentChannelTokenItem,
  PaymosRxJsonSchema,
  RxWithDeleted,
} from "./rxdb-types.js";

/** Strict fixed-decimal positive/zero string pattern (no scientific notation, no leading zeros). */
export const PAYMOS_DECIMAL_STRING_PATTERN = "^(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?$" as const;

/** Strict positive fixed-decimal string pattern (must contain at least one non-zero digit). */
export const PAYMOS_POSITIVE_DECIMAL_STRING_PATTERN =
  "^(?:0\\.(?:0*[1-9]\\d{0,17})|[1-9]\\d{0,19}(?:\\.\\d{1,18})?)$" as const;

/** Canonical offline POS outbox sync statuses (5). */
export const PAYMOS_OUTBOX_SYNC_STATUSES = Object.freeze([
  "pending",
  "syncing",
  "completed",
  "failed",
  "cancelled",
] as const);

const OUTBOX_SYNC_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_OUTBOX_SYNC_STATUSES);

const LINE_ITEM_SCHEMA = Object.freeze({
  type: "object" as const,
  properties: Object.freeze({
    title: Object.freeze({ type: "string" as const, minLength: 1, maxLength: 200 }),
    description: Object.freeze({ type: "string" as const, maxLength: 500 }),
    quantity: Object.freeze({
      type: "integer" as const,
      minimum: 1,
      maximum: 1_000_000,
      multipleOf: 1,
    }),
    unit_amount: Object.freeze({
      type: "string" as const,
      maxLength: 40,
      pattern: PAYMOS_POSITIVE_DECIMAL_STRING_PATTERN,
    }),
  }),
  required: Object.freeze(["title", "quantity", "unit_amount"] as const),
  additionalProperties: false as const,
});

/**
 * Canonical JSON Schema draft-07 / RxDB v0 schema for Paymos Invoices.
 *
 * - Primary key: `"id"` (maps to Paymos wire `invoice_id`)
 * - Indexes: `["status", "updated_at"]`, `["external_order_id"]`, `["is_test", "updated_at"]`
 * - `status` locked to exact 9 wire `InvoiceStatus` values
 * - `currency` locked to exact 50 currencies (45 ISO 4217 fiats + 4 stablecoins + gold-backed `XAUT`)
 * - `network` locked to exact 13 mainnet deposit networks
 * - `is_test` marked `final: true` so Sandbox and Production partitions can never mix
 * - Monetary amounts strictly fixed-decimal strings (zero JS floats)
 */
export const PAYMOS_INVOICE_RX_SCHEMA: PaymosRxJsonSchema<PaymosInvoiceDoc> = Object.freeze({
  title: "Paymos Invoice",
  description:
    "Local-first Paymos invoice document synchronized with Paymos Merchant API v1 and webhooks.",
  version: 0,
  primaryKey: "id",
  type: "object",
  properties: Object.freeze({
    id: Object.freeze({
      type: "string",
      minLength: 1,
      maxLength: 128,
      description: "Canonical Paymos invoice identifier (inv_*).",
    }),
    project_id: Object.freeze({
      type: "string",
      minLength: 1,
      maxLength: 128,
      description: "Paymos project identifier (prj_*).",
    }),
    status: Object.freeze({
      type: "string",
      enum: [...PAYMOS_INVOICE_STATUSES],
      maxLength: 32,
      description: "Canonical Paymos wire InvoiceStatus (9 states).",
    }),
    is_final: Object.freeze({
      type: "boolean",
      description: "True when the invoice has reached a terminal Paymos state.",
    }),
    is_test: Object.freeze({
      type: "boolean",
      final: true,
      description:
        "Immutable Paymos environment partition: true for Sandbox (pk_test_*), false for Production (pk_live_*).",
    }),
    external_order_id: Object.freeze({
      type: "string",
      maxLength: 128,
      description:
        "Merchant order reference / idempotency key (empty string when unset on wire).",
    }),
    amount: Object.freeze({
      type: "string",
      maxLength: 40,
      pattern: PAYMOS_POSITIVE_DECIMAL_STRING_PATTERN,
      description:
        "Canonical positive fixed-decimal invoice amount string in currency minor units (never float).",
    }),
    currency: Object.freeze({
      type: "string",
      enum: [...PAYMOS_CURRENCIES],
      maxLength: 8,
      description:
        "Invoice pricing currency: 45 ISO 4217 fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
    }),
    created_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
      description: "Unix creation timestamp in seconds.",
    }),
    updated_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
      description: "Monotonic Unix update timestamp in seconds used for checkpoint replication.",
    }),
    client_id: Object.freeze({
      type: "string",
      maxLength: 128,
    }),
    network: Object.freeze({
      type: "string",
      enum: [...PAYMOS_DEPOSIT_NETWORKS],
      maxLength: 16,
      description: "Selected Paymos mainnet deposit network (13 supported networks).",
    }),
    payment_currency: Object.freeze({
      type: "string",
      enum: [...PAYMOS_CRYPTO_ASSETS],
      maxLength: 8,
      description:
        "Settlement crypto asset: 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT.",
    }),
    payment_address: Object.freeze({
      type: "string",
      maxLength: 256,
    }),
    payment_expected: Object.freeze({
      type: "string",
      maxLength: 40,
      pattern: PAYMOS_DECIMAL_STRING_PATTERN,
    }),
    payment_received: Object.freeze({
      type: "string",
      maxLength: 40,
      pattern: PAYMOS_DECIMAL_STRING_PATTERN,
    }),
    hosted_checkout_url: Object.freeze({
      type: "string",
      maxLength: 2_048,
      description:
        "Validated Paymos Hosted Checkout URL (https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}).",
    }),
    payment_url: Object.freeze({
      type: "string",
      maxLength: 2_048,
      description: "Validated wire Hosted Checkout payment_url.",
    }),
    products: Object.freeze({
      type: "array",
      maxItems: 50,
      items: LINE_ITEM_SCHEMA,
    }),
    expires_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
    }),
    completed_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
    }),
    paid_late_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
      description:
        "Unix timestamp recorded on invoice.paid_late while keeping terminal expired/underpaid status.",
    }),
    last_event_id: Object.freeze({
      type: "string",
      maxLength: 256,
    }),
    pos_note: Object.freeze({
      type: "string",
      maxLength: 512,
      description: "Optional local POS cashier note preserved across status updates.",
    }),
  }),
  required: Object.freeze([
    "id",
    "project_id",
    "status",
    "is_final",
    "is_test",
    "external_order_id",
    "amount",
    "currency",
    "created_at",
    "updated_at",
  ] as const),
  indexes: Object.freeze([
    Object.freeze(["status", "updated_at"] as const),
    Object.freeze(["external_order_id"] as const),
    Object.freeze(["is_test", "updated_at"] as const),
  ] as const),
  additionalProperties: false,
});

const PAYMENT_CHANNEL_TOKEN_SCHEMA = Object.freeze({
  type: "object" as const,
  properties: Object.freeze({
    symbol: Object.freeze({
      type: "string" as const,
      enum: [...PAYMOS_CRYPTO_ASSETS],
      maxLength: 8,
    }),
    minimum_deposit: Object.freeze({
      type: "string" as const,
      maxLength: 40,
      pattern: PAYMOS_DECIMAL_STRING_PATTERN,
    }),
  }),
  required: Object.freeze(["symbol"] as const),
  additionalProperties: false as const,
});

const PAYMENT_CHANNEL_NETWORK_SCHEMA = Object.freeze({
  type: "object" as const,
  properties: Object.freeze({
    network: Object.freeze({
      type: "string" as const,
      enum: [...PAYMOS_PAYMENT_CHANNEL_NETWORKS],
      maxLength: 16,
    }),
    status: Object.freeze({
      type: "string" as const,
      enum: [...PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES],
      maxLength: 32,
    }),
    address: Object.freeze({
      type: "string" as const,
      maxLength: 256,
    }),
    tokens: Object.freeze({
      type: "array" as const,
      maxItems: 10,
      items: PAYMENT_CHANNEL_TOKEN_SCHEMA,
    }),
  }),
  required: Object.freeze(["network", "status", "tokens"] as const),
  additionalProperties: false as const,
});

/**
 * Canonical JSON Schema draft-07 / RxDB v0 schema for Paymos Payment Channels.
 *
 * Strictly restricted to the **11** Payment Channel networks (deposit-only `NEAR` and `SUI` excluded).
 */
export const PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA: PaymosRxJsonSchema<PaymosPaymentChannelDoc> =
  Object.freeze({
    title: "Paymos Payment Channel",
    description:
      "Local-first Paymos Payment Channel document supporting 11 Payment Channel networks (excluding deposit-only NEAR and SUI).",
    version: 0,
    primaryKey: "id",
    type: "object",
    properties: Object.freeze({
      id: Object.freeze({
        type: "string",
        minLength: 1,
        maxLength: 128,
      }),
      project_id: Object.freeze({
        type: "string",
        minLength: 1,
        maxLength: 128,
      }),
      external_id: Object.freeze({
        type: "string",
        minLength: 1,
        maxLength: 128,
      }),
      status: Object.freeze({
        type: "string",
        enum: [...PAYMOS_PAYMENT_CHANNEL_STATUSES],
        maxLength: 32,
      }),
      is_accepting_payments: Object.freeze({
        type: "boolean",
      }),
      is_fully_provisioned: Object.freeze({
        type: "boolean",
      }),
      is_test: Object.freeze({
        type: "boolean",
        final: true,
      }),
      networks: Object.freeze({
        type: "array",
        maxItems: 11,
        items: PAYMENT_CHANNEL_NETWORK_SCHEMA,
      }),
      created_at: Object.freeze({
        type: "integer",
        minimum: 0,
        maximum: MAX_UNIX_TIMESTAMP_SECONDS,
        multipleOf: 1,
      }),
      updated_at: Object.freeze({
        type: "integer",
        minimum: 0,
        maximum: MAX_UNIX_TIMESTAMP_SECONDS,
        multipleOf: 1,
      }),
      applied_fee_percent: Object.freeze({
        type: "string",
        maxLength: 16,
        pattern: PAYMOS_DECIMAL_STRING_PATTERN,
      }),
      customer_fee_percent: Object.freeze({
        type: "integer",
        minimum: 0,
        maximum: 100,
        multipleOf: 1,
      }),
      primary_network: Object.freeze({
        type: "string",
        enum: [...PAYMOS_PAYMENT_CHANNEL_NETWORKS],
        maxLength: 16,
      }),
    }),
    required: Object.freeze([
      "id",
      "project_id",
      "external_id",
      "status",
      "is_accepting_payments",
      "is_fully_provisioned",
      "is_test",
      "networks",
      "created_at",
      "updated_at",
    ] as const),
    indexes: Object.freeze([
      Object.freeze(["status", "updated_at"] as const),
      Object.freeze(["external_id"] as const),
      Object.freeze(["is_test", "updated_at"] as const),
    ] as const),
    additionalProperties: false,
  });

/**
 * Canonical JSON Schema draft-07 / RxDB v0 schema for the offline POS invoice-creation outbox.
 *
 * Queues pending Paymos invoice creation requests locally while offline and replicates
 * them to `POST /v1/invoices` through `createPaymosPushHandler({ collection: "outbox" })`.
 */
export const PAYMOS_OUTBOX_RX_SCHEMA: PaymosRxJsonSchema<PaymosOutboxDoc> = Object.freeze({
  title: "Paymos POS Outbox",
  description:
    "Offline-first POS invoice-creation queue storing pending Paymos requests locally until online.",
  version: 0,
  primaryKey: "id",
  type: "object",
  properties: Object.freeze({
    id: Object.freeze({
      type: "string",
      minLength: 1,
      maxLength: 128,
    }),
    project_id: Object.freeze({
      type: "string",
      minLength: 1,
      maxLength: 128,
    }),
    external_order_id: Object.freeze({
      type: "string",
      minLength: 1,
      maxLength: 128,
    }),
    amount: Object.freeze({
      type: "string",
      maxLength: 40,
      pattern: PAYMOS_POSITIVE_DECIMAL_STRING_PATTERN,
    }),
    currency: Object.freeze({
      type: "string",
      enum: [...PAYMOS_CURRENCIES],
      maxLength: 8,
    }),
    sync_status: Object.freeze({
      type: "string",
      enum: [...PAYMOS_OUTBOX_SYNC_STATUSES],
      maxLength: 16,
    }),
    is_test: Object.freeze({
      type: "boolean",
      final: true,
    }),
    attempts: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: 1_000,
      multipleOf: 1,
    }),
    created_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
    }),
    updated_at: Object.freeze({
      type: "integer",
      minimum: 0,
      maximum: MAX_UNIX_TIMESTAMP_SECONDS,
      multipleOf: 1,
    }),
    network: Object.freeze({
      type: "string",
      enum: [...PAYMOS_DEPOSIT_NETWORKS],
      maxLength: 16,
    }),
    payment_currency: Object.freeze({
      type: "string",
      enum: [...PAYMOS_CRYPTO_ASSETS],
      maxLength: 8,
    }),
    products: Object.freeze({
      type: "array",
      maxItems: 50,
      items: LINE_ITEM_SCHEMA,
    }),
    pos_note: Object.freeze({
      type: "string",
      maxLength: 512,
    }),
    remote_invoice_id: Object.freeze({
      type: "string",
      maxLength: 128,
    }),
    hosted_checkout_url: Object.freeze({
      type: "string",
      maxLength: 2_048,
    }),
    last_error_code: Object.freeze({
      type: "string",
      maxLength: 64,
    }),
    last_error_detail: Object.freeze({
      type: "string",
      maxLength: 512,
    }),
  }),
  required: Object.freeze([
    "id",
    "project_id",
    "external_order_id",
    "amount",
    "currency",
    "sync_status",
    "is_test",
    "attempts",
    "created_at",
    "updated_at",
  ] as const),
  indexes: Object.freeze([
    Object.freeze(["sync_status", "created_at"] as const),
    Object.freeze(["external_order_id"] as const),
    Object.freeze(["is_test", "updated_at"] as const),
  ] as const),
  additionalProperties: false,
});

export function isPaymosOutboxSyncStatus(value: unknown): value is PaymosOutboxSyncStatus {
  return typeof value === "string" && OUTBOX_SYNC_STATUS_SET.has(value);
}

// ---------------------------------------------------------------------------
// Strict wire-to-RxDB normalizers and POS outbox entry builder
// ---------------------------------------------------------------------------

// Strict safe identifier patterns (no '.', '..', ':', '/', or control characters)
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const STRICT_INVOICE_ID_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const STRICT_PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const CANONICAL_NON_NEG_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseTimestampSeconds(value: unknown, fallback?: number): number | undefined {
  if (typeof value === "number") {
    if (Number.isSafeInteger(value) && value >= 0 && value <= MAX_UNIX_TIMESTAMP_SECONDS) {
      return value;
    }
    return undefined;
  }
  if (typeof value === "string" && value.trim() !== "") {
    if (/^(?:0|[1-9]\d{0,11})$/.test(value.trim())) {
      const n = Number(value.trim());
      if (Number.isSafeInteger(n) && n >= 0 && n <= MAX_UNIX_TIMESTAMP_SECONDS) {
        return n;
      }
    }
    const parsedMs = Date.parse(value);
    if (Number.isFinite(parsedMs) && parsedMs >= 0) {
      const sec = Math.floor(parsedMs / 1000);
      if (sec <= MAX_UNIX_TIMESTAMP_SECONDS) return sec;
    }
  }
  return fallback;
}

function assertSafeIdentifier(value: unknown, fieldName: string): string {
  if (
    typeof value !== "string" ||
    !SAFE_ID_RE.test(value) ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value)
  ) {
    throw new RangeError(`Invalid Paymos identifier for "${fieldName}".`);
  }
  return value;
}

export function assertStrictInvoiceId(value: unknown, fieldName = "id"): string {
  if (
    typeof value !== "string" ||
    !STRICT_INVOICE_ID_RE.test(value) ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value)
  ) {
    throw new RangeError(`Invalid Paymos invoice identifier for "${fieldName}" (must match inv_*).`);
  }
  return value;
}

export function assertStrictProjectId(value: unknown, fieldName = "project_id"): string {
  if (
    typeof value !== "string" ||
    !STRICT_PROJECT_ID_RE.test(value) ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value)
  ) {
    throw new RangeError(`Invalid Paymos project identifier for "${fieldName}" (must match prj_*).`);
  }
  return value;
}

function assertSafeOptionalString(value: unknown, maxLen: number, fieldName: string): string {
  if (
    typeof value !== "string" ||
    value.length > maxLen ||
    !isWellFormedUtf8String(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value)
  ) {
    throw new RangeError(`Invalid string value for "${fieldName}".`);
  }
  return value;
}

function normalizeLineItems(
  rawProducts: unknown,
  currency: PaymosCurrency,
): PaymosInvoiceLineItem[] | undefined {
  if (rawProducts === undefined || rawProducts === null) return undefined;
  if (!Array.isArray(rawProducts) || rawProducts.length === 0 || rawProducts.length > 50) {
    throw new RangeError("products must be a non-empty array of at most 50 line items.");
  }
  const items: PaymosInvoiceLineItem[] = [];
  for (const rawItem of rawProducts) {
    if (!isPlainRecord(rawItem)) {
      throw new RangeError("Each product line item must be a plain object.");
    }
    const title = assertSafeOptionalString(rawItem.title, 200, "products[].title").trim();
    if (title.length === 0) {
      throw new RangeError("Each product line item requires a non-empty title.");
    }
    const quantity = rawItem.quantity;
    if (
      typeof quantity !== "number" ||
      !Number.isSafeInteger(quantity) ||
      quantity < 1 ||
      quantity > 1_000_000
    ) {
      throw new RangeError("Each product line item requires an integer quantity >= 1.");
    }
    const unitCheck = parseDecimalAmount(rawItem.unit_amount, currency);
    if (!unitCheck.valid) {
      throw new RangeError(`Invalid product unit_amount: ${unitCheck.message}`);
    }
    const item: PaymosInvoiceLineItem = {
      title,
      quantity,
      unit_amount: unitCheck.amount,
    };
    if (typeof rawItem.description === "string" && rawItem.description.length > 0) {
      item.description = assertSafeOptionalString(
        rawItem.description,
        500,
        "products[].description",
      );
    }
    items.push(item);
  }
  return items;
}

export interface NormalizeWireInvoiceOptions {
  /** Validates `hosted_checkout_url` / `payment_url` strictly against Paymos checkout origins (default: `true`). */
  readonly validateCheckoutUrls?: boolean | undefined;
  /** Default `is_test` partition when wire payload omits `is_test`. */
  readonly defaultIsTest?: boolean | undefined;
  /** Default Unix timestamp in seconds when wire timestamps are omitted. */
  readonly fallbackTimestampSeconds?: number | undefined;
}

/**
 * Normalizes a Paymos Merchant API v1 wire invoice (or already-normalized RxDB invoice doc)
 * into a schema-compliant `RxWithDeleted<PaymosInvoiceDoc>`.
 *
 * Enforces:
 * - canonical `id` (`invoice_id` or `id`)
 * - exact 9 wire `InvoiceStatus`
 * - exact 50 currencies and strict fixed-decimal minor-unit string amounts (zero floats)
 * - exact 13 deposit networks (when present)
 * - strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` / `https://pay.paymos.io/i/{id}`)
 */
export function normalizeWireInvoiceToDoc(
  raw: unknown,
  options?: NormalizeWireInvoiceOptions,
): RxWithDeleted<PaymosInvoiceDoc> {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos invoice payload must be a plain object.");
  }

  const validateCheckout = options?.validateCheckoutUrls !== false;
  const fallbackTs = options?.fallbackTimestampSeconds ?? Math.floor(Date.now() / 1000);

  const id = assertStrictInvoiceId(raw.invoice_id ?? raw.id, "id");
  const projectId = assertStrictProjectId(raw.project_id, "project_id");

  const statusRaw = raw.status;
  if (!isPaymosInvoiceStatus(statusRaw)) {
    throw new RangeError(`Unsupported Paymos invoice status "${String(statusRaw)}".`);
  }
  const status: PaymosInvoiceStatus = statusRaw;

  const isTest =
    typeof raw.is_test === "boolean"
      ? raw.is_test
      : typeof options?.defaultIsTest === "boolean"
        ? options.defaultIsTest
        : undefined;
  if (isTest === undefined) {
    throw new RangeError("Paymos invoice document must include boolean field is_test.");
  }

  const orderObj = isPlainRecord(raw.order) ? raw.order : undefined;
  const paymentObj = isPlainRecord(raw.payment) ? raw.payment : undefined;

  const rawCurrency = raw.currency ?? orderObj?.currency ?? paymentObj?.currency;
  if (!isPaymosCurrency(rawCurrency)) {
    throw new RangeError(`Unsupported Paymos invoice currency "${String(rawCurrency)}".`);
  }
  const currency: PaymosCurrency = rawCurrency;

  const rawAmount = raw.amount ?? orderObj?.amount ?? paymentObj?.expected;
  const amountCheck = parseDecimalAmount(rawAmount, currency);
  if (!amountCheck.valid) {
    throw new RangeError(amountCheck.message);
  }

  const rawExternalOrderId = raw.external_order_id ?? orderObj?.external_id ?? "";
  const externalOrderId =
    typeof rawExternalOrderId === "string"
      ? assertSafeOptionalString(rawExternalOrderId, 128, "external_order_id")
      : "";

  const createdAt = parseTimestampSeconds(raw.created_at, fallbackTs);
  if (createdAt === undefined) {
    throw new RangeError("Invalid created_at timestamp on Paymos invoice.");
  }
  const updatedAt = parseTimestampSeconds(raw.updated_at, createdAt);
  if (updatedAt === undefined) {
    throw new RangeError("Invalid updated_at timestamp on Paymos invoice.");
  }

  const isFinal =
    typeof raw.is_final === "boolean"
      ? raw.is_final || isPaymosTerminalInvoiceStatus(status)
      : isPaymosTerminalInvoiceStatus(status);

  const doc: RxWithDeleted<PaymosInvoiceDoc> = {
    id,
    project_id: projectId,
    status,
    is_final: isFinal,
    is_test: isTest,
    external_order_id: externalOrderId,
    amount: amountCheck.amount,
    currency,
    created_at: createdAt,
    updated_at: Math.max(createdAt, updatedAt),
    _deleted: raw._deleted === true,
  };

  if (typeof raw.client_id === "string" && raw.client_id.length > 0) {
    doc.client_id = assertSafeOptionalString(raw.client_id, 128, "client_id");
  }

  const rawNetwork = raw.network ?? paymentObj?.network;
  if (typeof rawNetwork === "string" && rawNetwork.length > 0) {
    if (!isPaymosDepositNetwork(rawNetwork)) {
      throw new RangeError(`Unsupported Paymos deposit network "${rawNetwork}".`);
    }
    doc.network = rawNetwork;
  }

  const rawPaymentCurrency = raw.payment_currency ?? paymentObj?.currency;
  if (typeof rawPaymentCurrency === "string" && rawPaymentCurrency.length > 0) {
    if (isPaymosCryptoAsset(rawPaymentCurrency)) {
      doc.payment_currency = rawPaymentCurrency;
    } else if (raw.payment_currency !== undefined) {
      throw new RangeError(
        `Unsupported Paymos settlement asset "${rawPaymentCurrency}" (must be USDT, USDC, USD1, DAI, or XAUT).`,
      );
    }
  }

  const rawPaymentAddress = raw.payment_address ?? paymentObj?.address;
  if (typeof rawPaymentAddress === "string" && rawPaymentAddress.length > 0) {
    doc.payment_address = assertSafeOptionalString(rawPaymentAddress, 256, "payment_address");
  }

  const rawExpected = raw.payment_expected ?? paymentObj?.expected;
  if (typeof rawExpected === "string" && rawExpected.length > 0) {
    if (!CANONICAL_NON_NEG_DECIMAL_RE.test(rawExpected)) {
      throw new RangeError("payment_expected must be a canonical fixed-decimal string.");
    }
    doc.payment_expected = rawExpected;
  }

  const rawReceived = raw.payment_received ?? paymentObj?.received;
  if (typeof rawReceived === "string" && rawReceived.length > 0) {
    if (!CANONICAL_NON_NEG_DECIMAL_RE.test(rawReceived)) {
      throw new RangeError("payment_received must be a canonical fixed-decimal string.");
    }
    doc.payment_received = rawReceived;
  }

  const rawCheckoutUrl = raw.hosted_checkout_url ?? raw.payment_url;
  if (typeof rawCheckoutUrl === "string" && rawCheckoutUrl.length > 0) {
    if (validateCheckout) {
      const checked = validateCheckoutUrl(rawCheckoutUrl);
      if (!checked.valid || checked.invoiceId !== id) {
        throw new RangeError(
          "Invoice hosted_checkout_url/payment_url must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.",
        );
      }
      doc.hosted_checkout_url = checked.canonicalUrl;
      doc.payment_url = checked.url;
    } else {
      doc.hosted_checkout_url = assertSafeOptionalString(
        rawCheckoutUrl,
        2_048,
        "hosted_checkout_url",
      );
      doc.payment_url = doc.hosted_checkout_url;
    }
  }

  const rawProducts = raw.products ?? orderObj?.products;
  const normalizedProducts = normalizeLineItems(rawProducts, currency);
  if (normalizedProducts !== undefined) {
    doc.products = normalizedProducts;
  }

  const expiresAt = parseTimestampSeconds(raw.expires_at);
  if (expiresAt !== undefined) doc.expires_at = expiresAt;

  const completedAt = parseTimestampSeconds(raw.completed_at);
  if (completedAt !== undefined) doc.completed_at = completedAt;

  const paidLateAt = parseTimestampSeconds(raw.paid_late_at);
  if (paidLateAt !== undefined) doc.paid_late_at = paidLateAt;

  if (typeof raw.last_event_id === "string" && raw.last_event_id.length > 0) {
    doc.last_event_id = assertSafeOptionalString(raw.last_event_id, 256, "last_event_id");
  }

  if (typeof raw.pos_note === "string" && raw.pos_note.length > 0) {
    doc.pos_note = redactAndTruncate(raw.pos_note, 512);
  }

  return doc;
}

/**
 * Normalizes a Paymos Merchant API v1 Payment Channel wire payload into a schema-compliant
 * `RxWithDeleted<PaymosPaymentChannelDoc>`, strictly enforcing the 11 Payment Channel networks
 * (excluding deposit-only `NEAR` and `SUI`).
 */
export function normalizeWirePaymentChannelToDoc(
  raw: unknown,
  options?: { readonly defaultIsTest?: boolean | undefined; readonly fallbackTimestampSeconds?: number | undefined },
): RxWithDeleted<PaymosPaymentChannelDoc> {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel payload must be a plain object.");
  }
  const fallbackTs = options?.fallbackTimestampSeconds ?? Math.floor(Date.now() / 1000);
  const id = assertSafeIdentifier(raw.id ?? raw.payment_channel_id, "id");
  const projectId = assertStrictProjectId(raw.project_id, "project_id");
  const externalId = assertSafeOptionalString(raw.external_id, 128, "external_id").trim();
  if (externalId.length === 0) {
    throw new RangeError("Paymos payment channel requires a non-empty external_id.");
  }

  const statusRaw = raw.status;
  if (!isPaymosPaymentChannelStatus(statusRaw)) {
    throw new RangeError(`Unsupported Paymos payment channel status "${String(statusRaw)}".`);
  }
  const status: PaymosPaymentChannelStatus = statusRaw;

  const isTest =
    typeof raw.is_test === "boolean"
      ? raw.is_test
      : typeof options?.defaultIsTest === "boolean"
        ? options.defaultIsTest
        : undefined;
  if (isTest === undefined) {
    throw new RangeError("Paymos payment channel must include boolean field is_test.");
  }

  const createdAt = parseTimestampSeconds(raw.created_at, fallbackTs);
  if (createdAt === undefined) {
    throw new RangeError("Invalid created_at timestamp on Paymos payment channel.");
  }
  const updatedAt = parseTimestampSeconds(raw.updated_at, createdAt);
  if (updatedAt === undefined) {
    throw new RangeError("Invalid updated_at timestamp on Paymos payment channel.");
  }

  const networks: PaymosPaymentChannelNetworkItem[] = [];
  if (Array.isArray(raw.networks)) {
    if (raw.networks.length > 11) {
      throw new RangeError("Payment channel cannot exceed 11 canonical Payment Channel networks.");
    }
    for (const rawNet of raw.networks) {
      if (!isPlainRecord(rawNet)) {
        throw new RangeError("Each payment channel network entry must be an object.");
      }
      if (!isPaymosPaymentChannelNetwork(rawNet.network)) {
        throw new RangeError(
          `Network "${String(rawNet.network)}" is not supported for Paymos Payment Channels (NEAR and SUI are deposit-only).`,
        );
      }
      const netStatus: PaymosPaymentChannelNetworkStatus = isPaymosPaymentChannelNetworkStatus(
        rawNet.status,
      )
        ? rawNet.status
        : "provisioning";

      const tokens: PaymosPaymentChannelTokenItem[] = [];
      if (Array.isArray(rawNet.tokens)) {
        for (const rawTok of rawNet.tokens.slice(0, 10)) {
          if (!isPlainRecord(rawTok) || !isPaymosCryptoAsset(rawTok.symbol)) {
            throw new RangeError("Invalid token symbol inside payment channel network.");
          }
          const tokItem: PaymosPaymentChannelTokenItem = { symbol: rawTok.symbol };
          if (typeof rawTok.minimum_deposit === "string" && rawTok.minimum_deposit.length > 0) {
            if (!CANONICAL_NON_NEG_DECIMAL_RE.test(rawTok.minimum_deposit)) {
              throw new RangeError("minimum_deposit must be a canonical fixed-decimal string.");
            }
            tokItem.minimum_deposit = rawTok.minimum_deposit;
          }
          tokens.push(tokItem);
        }
      }

      const netEntry: PaymosPaymentChannelNetworkItem = {
        network: rawNet.network,
        status: netStatus,
        tokens,
      };
      if (typeof rawNet.address === "string" && rawNet.address.length > 0) {
        netEntry.address = assertSafeOptionalString(rawNet.address, 256, "networks[].address");
      }
      networks.push(netEntry);
    }
  }

  const doc: RxWithDeleted<PaymosPaymentChannelDoc> = {
    id,
    project_id: projectId,
    external_id: externalId,
    status,
    is_accepting_payments: raw.is_accepting_payments === true,
    is_fully_provisioned: raw.is_fully_provisioned === true,
    is_test: isTest,
    networks,
    created_at: createdAt,
    updated_at: Math.max(createdAt, updatedAt),
    _deleted: raw._deleted === true,
  };

  if (raw.applied_fee_percent !== undefined && raw.applied_fee_percent !== null) {
    if (
      typeof raw.applied_fee_percent !== "string" ||
      raw.applied_fee_percent.length === 0 ||
      raw.applied_fee_percent.length > 16 ||
      !CANONICAL_NON_NEG_DECIMAL_RE.test(raw.applied_fee_percent)
    ) {
      throw new RangeError(
        "applied_fee_percent must be a canonical fixed-decimal string (max 16 characters; never float).",
      );
    }
    doc.applied_fee_percent = raw.applied_fee_percent;
  }

  if (
    typeof raw.customer_fee_percent === "number" &&
    Number.isSafeInteger(raw.customer_fee_percent) &&
    raw.customer_fee_percent >= 0 &&
    raw.customer_fee_percent <= 100
  ) {
    doc.customer_fee_percent = raw.customer_fee_percent;
  }

  if (typeof raw.primary_network === "string" && raw.primary_network.length > 0) {
    if (!isPaymosPaymentChannelNetwork(raw.primary_network)) {
      throw new RangeError(
        `primary_network "${raw.primary_network}" is not supported for Paymos Payment Channels.`,
      );
    }
    doc.primary_network = raw.primary_network as PaymosPaymentChannelNetwork;
  }

  return doc;
}

export interface CreatePaymosOutboxInput {
  readonly id?: string | undefined;
  readonly project_id: string;
  readonly external_order_id: string;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly is_test: boolean;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly payment_currency?: PaymosCryptoAsset | undefined;
  readonly products?: readonly PaymosInvoiceLineItem[] | undefined;
  readonly pos_note?: string | undefined;
  readonly nowSeconds?: number | undefined;
}

function generateLocalOutboxId(externalOrderId: string, nowSeconds: number): string {
  const sanitized = externalOrderId.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 48) || "order";
  const entropy =
    typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.randomUUID === "function"
      ? globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 12)
      : Math.floor(Math.random() * 1e12).toString(36).slice(0, 10);
  return `outbox_${nowSeconds}_${sanitized}_${entropy}`.slice(0, 128);
}

/**
 * Validates and constructs an offline-first POS invoice-creation outbox document
 * ready for insertion into an RxDB collection configured with {@link PAYMOS_OUTBOX_RX_SCHEMA}.
 */
export function createPaymosOutboxEntry(input: CreatePaymosOutboxInput): PaymosOutboxDoc {
  if (!isPlainRecord(input)) {
    throw new RangeError("createPaymosOutboxEntry input must be an object.");
  }
  const projectId = assertStrictProjectId(input.project_id, "project_id");
  const externalOrderId = assertSafeOptionalString(
    input.external_order_id,
    128,
    "external_order_id",
  ).trim();
  if (externalOrderId.length === 0) {
    throw new RangeError("external_order_id must be a non-empty string.");
  }
  const amountCheck = parseDecimalAmount(input.amount, input.currency);
  if (!amountCheck.valid) {
    throw new RangeError(amountCheck.message);
  }
  if (typeof input.is_test !== "boolean") {
    throw new RangeError("is_test must be an explicit boolean (true for Sandbox, false for Production).");
  }
  const nowSeconds = parseTimestampSeconds(
    input.nowSeconds ?? Math.floor(Date.now() / 1000),
  );
  if (nowSeconds === undefined) {
    throw new RangeError("nowSeconds must be a valid Unix timestamp in seconds.");
  }
  const id =
    input.id !== undefined
      ? assertSafeIdentifier(input.id, "id")
      : generateLocalOutboxId(externalOrderId, nowSeconds);

  const doc: PaymosOutboxDoc = {
    id,
    project_id: projectId,
    external_order_id: externalOrderId,
    amount: amountCheck.amount,
    currency: amountCheck.currency,
    sync_status: "pending",
    is_test: input.is_test,
    attempts: 0,
    created_at: nowSeconds,
    updated_at: nowSeconds,
  };

  if (input.network !== undefined) {
    if (!isPaymosDepositNetwork(input.network)) {
      throw new RangeError(`Unsupported Paymos deposit network "${String(input.network)}".`);
    }
    doc.network = input.network;
  }

  if (input.payment_currency !== undefined) {
    if (!isPaymosCryptoAsset(input.payment_currency)) {
      throw new RangeError(
        `Unsupported Paymos settlement asset "${String(input.payment_currency)}" (must be USDT, USDC, USD1, DAI, or XAUT).`,
      );
    }
    doc.payment_currency = input.payment_currency;
  }

  if (input.products !== undefined) {
    const normalized = normalizeLineItems(input.products, amountCheck.currency);
    if (normalized !== undefined) doc.products = normalized;
  }

  if (typeof input.pos_note === "string" && input.pos_note.length > 0) {
    doc.pos_note = redactAndTruncate(input.pos_note, 512);
  }

  return doc;
}

/**
 * Validates and normalizes an outbox document (preserving `_deleted`) for replication transport.
 */
export function normalizeOutboxDoc(raw: unknown): RxWithDeleted<PaymosOutboxDoc> {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos outbox payload must be a plain object.");
  }
  const syncStatusRaw = raw.sync_status;
  if (!isPaymosOutboxSyncStatus(syncStatusRaw)) {
    throw new RangeError(`Unsupported Paymos outbox sync_status "${String(syncStatusRaw)}".`);
  }
  const base = createPaymosOutboxEntry({
    id: typeof raw.id === "string" ? raw.id : undefined,
    project_id: raw.project_id as string,
    external_order_id: raw.external_order_id as string,
    amount: raw.amount as string,
    currency: raw.currency as PaymosCurrency,
    is_test: raw.is_test as boolean,
    network: raw.network as PaymosDepositNetwork | undefined,
    payment_currency: raw.payment_currency as PaymosCryptoAsset | undefined,
    products: raw.products as readonly PaymosInvoiceLineItem[] | undefined,
    pos_note: typeof raw.pos_note === "string" ? raw.pos_note : undefined,
    nowSeconds: parseTimestampSeconds(raw.created_at),
  });

  const updatedAt = parseTimestampSeconds(raw.updated_at, base.created_at);
  if (updatedAt === undefined) {
    throw new RangeError("Invalid updated_at timestamp on outbox document.");
  }
  const attempts =
    typeof raw.attempts === "number" &&
    Number.isSafeInteger(raw.attempts) &&
    raw.attempts >= 0 &&
    raw.attempts <= 1_000
      ? raw.attempts
      : 0;

  const doc: RxWithDeleted<PaymosOutboxDoc> = {
    ...base,
    sync_status: syncStatusRaw,
    attempts,
    updated_at: Math.max(base.created_at, updatedAt),
    _deleted: raw._deleted === true,
  };

  if (typeof raw.remote_invoice_id === "string" && raw.remote_invoice_id.length > 0) {
    doc.remote_invoice_id = assertStrictInvoiceId(raw.remote_invoice_id, "remote_invoice_id");
  }

  if (typeof raw.hosted_checkout_url === "string" && raw.hosted_checkout_url.length > 0) {
    const checked = validateCheckoutUrl(raw.hosted_checkout_url);
    if (!checked.valid) {
      throw new RangeError("Outbox hosted_checkout_url must be a valid Paymos Hosted Checkout URL.");
    }
    if (doc.remote_invoice_id !== undefined && checked.invoiceId !== doc.remote_invoice_id) {
      throw new RangeError("Outbox hosted_checkout_url invoice ID does not match remote_invoice_id.");
    }
    doc.hosted_checkout_url = checked.canonicalUrl;
  }

  if (typeof raw.last_error_code === "string" && raw.last_error_code.length > 0) {
    doc.last_error_code = assertSafeOptionalString(raw.last_error_code, 64, "last_error_code");
  }
  if (typeof raw.last_error_detail === "string" && raw.last_error_detail.length > 0) {
    doc.last_error_detail = redactAndTruncate(raw.last_error_detail, 512);
  }

  return doc;
}

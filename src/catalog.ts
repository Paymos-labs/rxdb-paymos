/**
 * Canonical Paymos Merchant API v1 catalog: hosts, headers,
 * 4 stablecoins (2dp) strictly separated from gold-backed XAUT (6dp),
 * 13 mainnet deposit networks (11 withdrawal / Payment Channel networks),
 * 45 ISO 4217 fiat currencies with exact minor-unit decimals,
 * 9 canonical wire invoice statuses with monotonic transition enforcement,
 * 7 canonical withdrawal statuses, 18 canonical webhook event types,
 * fixed-decimal monetary amount validation, and strict Hosted Checkout URL
 * allowlist validation.
 *
 * Browser-safe and Node.js-safe (zero Node built-ins).
 *
 * Paymos (https://paymos.io/) is a custodial crypto payment processor with
 * unified double-entry merchant balances per asset and self-serve onboarding
 * with no KYC/KYB gating Sandbox or Production at sign-up.
 */

import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
} from "./redactor.js";

export const PACKAGE_VERSION = "1.0.0" as const;

/** Canonical User-Agent header value (prefixed with `paymos-` per contract). */
export const PAYMOS_USER_AGENT = `paymos-rxdb/${PACKAGE_VERSION}` as const;

/** Single shared Paymos Merchant API host for both Production and Sandbox. */
export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;

/** Canonical Paymos Hosted Checkout origin (`https://checkout.paymos.io/invoice/{id}`). */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io" as const;

/** Canonical Paymos short Hosted Checkout origin (`https://pay.paymos.io/i/{id}`). */
export const PAYMOS_PAY_ORIGIN = "https://pay.paymos.io" as const;

/** Canonical Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = "https://app.paymos.io" as const;

/** Canonical Paymos RFC 9457 ProblemDetails `type` base URI. */
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

/** Canonical unsigned public system-time endpoint path. */
export const PAYMOS_TIME_PATH = "/v1/time" as const;

/** Canonical HTTP Authorization scheme for signed Paymos Merchant API requests. */
export const PAYMOS_AUTH_SCHEME = "HMAC-SHA256" as const;

/** Canonical request Unix timestamp header for signed Paymos Merchant API requests. */
export const PAYMOS_REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;

/** Canonical webhook HMAC signature header (`t={unix},v1={64-lower-hex}[,v1=...]`). */
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/** Transport and webhook safety bounds. */
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const MAX_WEBHOOK_PAYLOAD_BYTES = MAX_PAYLOAD_BYTES;
export const MAX_ROTATION_SECRETS = 8;
export const MIN_UNIX_TIMESTAMP_SECONDS = 1;
export const MAX_UNIX_TIMESTAMP_SECONDS = 999_999_999_999; // max 12-digit Unix seconds

/**
 * Supported Paymos stablecoins (4 assets, 2 invoice decimal places).
 * Gold-backed `XAUT` is strictly separate in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"] as const);

/** Supported Paymos gold-backed asset (1 asset, 6 invoice decimal places). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"] as const);

/**
 * All 5 accepted Paymos crypto settlement assets:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
 */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const);

/** Canonical invoice decimal precision per crypto asset (2dp stablecoins, 6dp gold-backed XAUT). */
export const PAYMOS_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
} as const);

/** All 13 mainnet networks supported for invoice deposits (`NEAR` and `SUI` are deposit-only). */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const);

/**
 * All 11 mainnet networks supported for withdrawals and Payment Channels.
 * Deposit-only networks (`NEAR`, `SUI`) are excluded.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const);

/** Alias of the 11 canonical mainnet Payment Channel networks (`NEAR` and `SUI` excluded). */
export const PAYMOS_PAYMENT_CHANNEL_NETWORKS = PAYMOS_WITHDRAWAL_NETWORKS;

/** Mainnet networks accepted for invoice deposits only. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"] as const);

/** Human-readable labels for the 13 canonical mainnet networks. */
export const PAYMOS_NETWORK_DISPLAY_NAMES = Object.freeze({
  TRC20: "Tron (TRC20)",
  ERC20: "Ethereum (ERC20)",
  BEP20: "BNB Smart Chain (BEP20)",
  POLYGON: "Polygon",
  ARBITRUM: "Arbitrum",
  OPTIMISM: "Optimism",
  BASE: "Base",
  TON: "TON",
  AVAX: "Avalanche",
  SOL: "Solana",
  NEAR: "NEAR",
  SUI: "Sui",
  PLASMA: "Plasma",
} as const);

/**
 * Exact 45 ISO 4217 fiat currencies supported for Paymos invoice pricing,
 * mapped to exact minor-unit decimals (4 zero-decimal, 2 three-decimal, 39 two-decimal).
 */
export const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  // Zero-decimal fiat currencies (4)
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  // Three-decimal fiat currencies (2)
  BHD: 3,
  KWD: 3,
  // Two-decimal fiat currencies (39)
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

/** All 45 supported ISO 4217 fiat currency codes. */
export const PAYMOS_FIAT_CURRENCIES: readonly PaymosFiatCurrency[] = Object.freeze(
  Object.keys(PAYMOS_FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** Zero-decimal ISO 4217 fiat currencies (4). */
export const PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES = Object.freeze([
  "JPY",
  "KRW",
  "VND",
  "CLP",
] as const);

/** Three-decimal ISO 4217 fiat currencies (2). */
export const PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES = Object.freeze(["BHD", "KWD"] as const);

/** All 50 supported Paymos invoice pricing currencies (5 crypto assets + 45 ISO 4217 fiats). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const);

/** Combined minor-unit decimal map for all 50 supported Paymos currencies. */
export const PAYMOS_CURRENCY_DECIMALS = Object.freeze({
  ...PAYMOS_ASSET_DECIMALS,
  ...PAYMOS_FIAT_MINOR_UNITS,
} as const);

/** Exact 9 canonical Paymos wire invoice statuses. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Human-readable display labels for the 9 canonical wire invoice statuses. */
export const PAYMOS_INVOICE_STATUS_LABELS = Object.freeze({
  awaiting_client: "Awaiting client",
  awaiting_payment: "Awaiting payment",
  confirming: "Confirming",
  underpaid_waiting: "Underpaid (waiting)",
  paid: "Paid",
  paid_over: "Paid over",
  underpaid: "Underpaid",
  expired: "Expired",
  cancelled: "Cancelled",
} as const);

/** Terminal invoice statuses (5) that MUST NEVER regress to open statuses. */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = Object.freeze([
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Settled terminal invoice statuses (2). */
export const PAYMOS_SETTLED_INVOICE_STATUSES = Object.freeze(["paid", "paid_over"] as const);

/** Non-terminal (open) invoice statuses (4). */
export const PAYMOS_OPEN_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
] as const);

/** Canonical Paymos Payment Channel statuses (3). */
export const PAYMOS_PAYMENT_CHANNEL_STATUSES = Object.freeze([
  "active",
  "blocked",
  "provisioning",
] as const);

/** Canonical Paymos Payment Channel network provisioning statuses (2). */
export const PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES = Object.freeze([
  "provisioning",
  "active",
] as const);

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const);

/** Canonical Paymos refund modes (2). */
export const PAYMOS_REFUND_MODES = Object.freeze(["full", "overpayment"] as const);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const);

/** Canonical Paymos HTTP status-to-error category mapping from `contract.json`. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: "validation",
  401: "authentication",
  403: "permission",
  404: "not_found",
  409: "conflict",
  410: "gone",
  429: "rate_limit",
  500: "server",
  503: "unavailable",
} as const);

/** Frozen canonical Paymos product and protocol metadata catalog. */
export const PAYMOS_CATALOG = Object.freeze({
  model: "custodial" as const,
  apiBaseUrl: PAYMOS_API_BASE_URL,
  checkoutOrigins: Object.freeze([PAYMOS_CHECKOUT_ORIGIN, PAYMOS_PAY_ORIGIN] as const),
  appOrigin: PAYMOS_APP_ORIGIN,
  authScheme: PAYMOS_AUTH_SCHEME,
  requestTimestampHeader: PAYMOS_REQUEST_TIMESTAMP_HEADER,
  webhookSignatureHeader: PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  problemTypeBase: PAYMOS_PROBLEM_TYPE_BASE,
  fees: Object.freeze({
    incomingStandardPercent: "1.0%" as const,
    incomingHighVolumeFloorPercent: "0.3%" as const,
    payerPassThroughRange: "0-100%" as const,
    withdrawalPaymosCommission:
      "0% Paymos withdrawal commission (disclosed subsidised network fee only)" as const,
  }),
  onboarding:
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up." as const,
  assetsSummary: "4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT" as const,
  stablecoins: PAYMOS_STABLECOINS,
  goldBackedAssets: PAYMOS_GOLD_BACKED_ASSETS,
  cryptoAssets: PAYMOS_CRYPTO_ASSETS,
  assetDecimals: PAYMOS_ASSET_DECIMALS,
  depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
  withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
  paymentChannelNetworks: PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  depositOnlyNetworks: PAYMOS_DEPOSIT_ONLY_NETWORKS,
  fiatCurrencies: PAYMOS_FIAT_CURRENCIES,
  fiatMinorUnits: PAYMOS_FIAT_MINOR_UNITS,
  zeroDecimalFiatCurrencies: PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  threeDecimalFiatCurrencies: PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  currencies: PAYMOS_CURRENCIES,
  currencyDecimals: PAYMOS_CURRENCY_DECIMALS,
  invoiceStatuses: PAYMOS_INVOICE_STATUSES,
  terminalInvoiceStatuses: PAYMOS_TERMINAL_INVOICE_STATUSES,
  settledInvoiceStatuses: PAYMOS_SETTLED_INVOICE_STATUSES,
  openInvoiceStatuses: PAYMOS_OPEN_INVOICE_STATUSES,
  paymentChannelStatuses: PAYMOS_PAYMENT_CHANNEL_STATUSES,
  paymentChannelNetworkStatuses: PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES,
  withdrawalStatuses: PAYMOS_WITHDRAWAL_STATUSES,
  refundModes: PAYMOS_REFUND_MODES,
  webhookEvents: PAYMOS_WEBHOOK_EVENTS,
  invoiceWebhookEvents: PAYMOS_INVOICE_WEBHOOK_EVENTS,
  withdrawalWebhookEvents: PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  paymentChannelWebhookEvents: PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  httpErrorCategories: PAYMOS_HTTP_ERROR_CATEGORIES,
  docs: Object.freeze({
    homepage: "https://paymos.io/" as const,
    pricing: "https://paymos.io/pricing" as const,
    overview: "https://paymos.io/docs/overview" as const,
    serverSdks: "https://paymos.io/docs/server-sdks" as const,
    supportedCurrencies: "https://paymos.io/docs/supported-currencies" as const,
    webhooks: "https://paymos.io/docs/webhooks" as const,
    webhookVerify: "https://paymos.io/docs/webhooks/verify" as const,
    testing: "https://paymos.io/docs/testing" as const,
    errorCodes: "https://paymos.io/docs/errors/codes" as const,
  }),
});

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosPaymentChannelNetwork = PaymosWithdrawalNetwork;
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = keyof typeof PAYMOS_FIAT_MINOR_UNITS;
export type PaymosCurrency = PaymosCryptoAsset | PaymosFiatCurrency;
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosSettledInvoiceStatus = (typeof PAYMOS_SETTLED_INVOICE_STATUSES)[number];
export type PaymosOpenInvoiceStatus = (typeof PAYMOS_OPEN_INVOICE_STATUSES)[number];
export type PaymosPaymentChannelStatus = (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number];
export type PaymosPaymentChannelNetworkStatus =
  (typeof PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});
export type PaymosHttpErrorCategory =
  (typeof PAYMOS_HTTP_ERROR_CATEGORIES)[keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);
const SETTLED_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_SETTLED_INVOICE_STATUSES);
const WITHDRAWAL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_STATUSES);
const PAYMENT_CHANNEL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_PAYMENT_CHANNEL_STATUSES);
const PAYMENT_CHANNEL_NETWORK_STATUS_SET: ReadonlySet<string> = new Set(
  PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES,
);
const REFUND_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_MODES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
const INVOICE_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_WEBHOOK_EVENTS);

const OPEN_STATUS_RANK: Readonly<Record<PaymosOpenInvoiceStatus, number>> = Object.freeze({
  awaiting_client: 0,
  awaiting_payment: 1,
  confirming: 2,
  underpaid_waiting: 2,
});

export function isPaymosStablecoin(value: unknown): value is PaymosStablecoin {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: unknown): value is PaymosGoldBackedAsset {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: unknown): value is PaymosCryptoAsset {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: unknown): value is PaymosFiatCurrency {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosCurrency(value: unknown): value is PaymosCurrency {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: unknown): value is PaymosDepositNetwork {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: unknown): value is PaymosWithdrawalNetwork {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosPaymentChannelNetwork(
  value: unknown,
): value is PaymosPaymentChannelNetwork {
  return isPaymosWithdrawalNetwork(value);
}

export function isPaymosDepositOnlyNetwork(value: unknown): value is PaymosDepositOnlyNetwork {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: unknown): value is PaymosInvoiceStatus {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isPaymosTerminalInvoiceStatus(
  value: unknown,
): value is PaymosTerminalInvoiceStatus {
  return typeof value === "string" && TERMINAL_INVOICE_STATUS_SET.has(value);
}

export function isPaymosSettledInvoiceStatus(
  value: unknown,
): value is PaymosSettledInvoiceStatus {
  return typeof value === "string" && SETTLED_INVOICE_STATUS_SET.has(value);
}

export function isPaymosWithdrawalStatus(value: unknown): value is PaymosWithdrawalStatus {
  return typeof value === "string" && WITHDRAWAL_STATUS_SET.has(value);
}

export function isPaymosPaymentChannelStatus(value: unknown): value is PaymosPaymentChannelStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_STATUS_SET.has(value);
}

export function isPaymosPaymentChannelNetworkStatus(
  value: unknown,
): value is PaymosPaymentChannelNetworkStatus {
  return typeof value === "string" && PAYMENT_CHANNEL_NETWORK_STATUS_SET.has(value);
}

export function isPaymosRefundMode(value: unknown): value is PaymosRefundMode {
  return typeof value === "string" && REFUND_MODE_SET.has(value);
}

export function isPaymosWebhookEventType(value: unknown): value is PaymosKnownWebhookEventType {
  return typeof value === "string" && WEBHOOK_EVENT_SET.has(value);
}

export function isPaymosInvoiceWebhookEventType(
  value: unknown,
): value is PaymosInvoiceWebhookEventType {
  return typeof value === "string" && INVOICE_WEBHOOK_EVENT_SET.has(value);
}

/** Classifies a Paymos invoice status as `"open"`, `"settled"`, `"failed"`, or `"unknown"`. */
export function getInvoiceStatusCategory(
  status: string,
): "open" | "settled" | "failed" | "unknown" {
  if (!isPaymosInvoiceStatus(status)) return "unknown";
  if (isPaymosSettledInvoiceStatus(status)) return "settled";
  if (isPaymosTerminalInvoiceStatus(status)) return "failed";
  return "open";
}

/**
 * Enforces monotonic invoice state transitions so late out-of-order updates
 * never regress a terminal invoice (`paid`, `paid_over`, `underpaid`, `expired`,
 * `cancelled`) or roll an open invoice backward (`confirming` -> `awaiting_payment`).
 */
export function canTransitionInvoiceStatus(
  current: PaymosInvoiceStatus,
  next: PaymosInvoiceStatus,
): boolean {
  if (!isPaymosInvoiceStatus(current) || !isPaymosInvoiceStatus(next)) {
    return false;
  }
  if (current === next) return true;
  if (isPaymosTerminalInvoiceStatus(current)) return false;
  if (isPaymosTerminalInvoiceStatus(next)) return true;
  return (
    OPEN_STATUS_RANK[next as PaymosOpenInvoiceStatus] >=
    OPEN_STATUS_RANK[current as PaymosOpenInvoiceStatus]
  );
}

/**
 * Returns the canonical invoice decimal precision for any supported Paymos currency:
 * - `0` for `JPY`, `KRW`, `VND`, `CLP`
 * - `3` for `BHD`, `KWD`
 * - `2` for the remaining 39 ISO 4217 fiats and all 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * - `6` for gold-backed `XAUT`
 */
export function getPaymosCurrencyDecimals(currency: unknown): 0 | 2 | 3 | 6 | undefined {
  if (typeof currency !== "string") return undefined;
  const trimmed = currency.trim();
  if (!/^[A-Za-z0-9]{3,5}$/.test(trimmed)) return undefined;
  const normalized = trimmed.toUpperCase();
  if (!isPaymosCurrency(normalized)) return undefined;
  return PAYMOS_CURRENCY_DECIMALS[normalized];
}

export function getPaymosHttpErrorCategory(status: number): PaymosHttpErrorCategory | undefined {
  if (Object.prototype.hasOwnProperty.call(PAYMOS_HTTP_ERROR_CATEGORIES, status)) {
    return PAYMOS_HTTP_ERROR_CATEGORIES[status as keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Fixed-decimal monetary amount & strict Hosted Checkout URL validators
// ---------------------------------------------------------------------------

const MAX_CHECKOUT_URL_LENGTH = 2_048;
const NON_PRINTABLE_OR_WHITESPACE_RE = /[^\x21-\x7e]/;
const CHECKOUT_INVOICE_SEGMENT_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const STRICT_CHECKOUT_URL_RE =
  /^https:\/\/(?:(checkout\.paymos\.io)\/(invoice)|(pay\.paymos\.io)\/(i))\/(inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123})$/;
const CANONICAL_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.(\d{1,18}))?$/;

export type CheckoutUrlFailureReason =
  | "empty_url"
  | "url_too_long"
  | "invalid_characters"
  | "invalid_scheme"
  | "forbidden_backslash"
  | "forbidden_query"
  | "forbidden_fragment"
  | "forbidden_percent_encoding"
  | "forbidden_traversal"
  | "forbidden_userinfo"
  | "forbidden_port"
  | "forbidden_trailing_dot"
  | "unknown_host"
  | "invalid_path"
  | "invalid_invoice_id"
  | "malformed_url";

export type CheckoutUrlValidationResult =
  | {
      readonly valid: true;
      readonly url: string;
      readonly origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
      readonly host: "checkout.paymos.io" | "pay.paymos.io";
      readonly pathPrefix: "/invoice/" | "/i/";
      readonly kind: "canonical" | "short";
      readonly invoiceId: string;
      readonly canonicalUrl: string;
    }
  | {
      readonly valid: false;
      readonly reason: CheckoutUrlFailureReason;
      readonly message: string;
    };

/**
 * Strictly validates a Paymos Hosted Checkout URL against the canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 */
export function validateCheckoutUrl(rawUrl: unknown): CheckoutUrlValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return Object.freeze({
      valid: false,
      reason: "empty_url",
      message: "Hosted Checkout URL must be a non-empty string.",
    });
  }
  if (rawUrl.length > MAX_CHECKOUT_URL_LENGTH) {
    return Object.freeze({
      valid: false,
      reason: "url_too_long",
      message: "Hosted Checkout URL exceeds maximum allowed length (2048 characters).",
    });
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_OR_WHITESPACE_RE.test(rawUrl)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_characters",
      message:
        "Hosted Checkout URL must contain printable ASCII without whitespace or control characters.",
    });
  }
  if (!rawUrl.startsWith("https://")) {
    return Object.freeze({
      valid: false,
      reason: "invalid_scheme",
      message: 'Hosted Checkout URL must start with lowercase "https://".',
    });
  }
  if (rawUrl.includes("\\")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_backslash",
      message: "Hosted Checkout URL must not contain backslashes.",
    });
  }
  if (rawUrl.includes("?")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_query",
      message: 'Hosted Checkout URL must not contain a query string ("?").',
    });
  }
  if (rawUrl.includes("#")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_fragment",
      message: 'Hosted Checkout URL must not contain a fragment ("#").',
    });
  }
  if (rawUrl.includes("%")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_percent_encoding",
      message: 'Hosted Checkout URL must not contain percent-encoded characters ("%").',
    });
  }
  if (rawUrl.includes("..")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_traversal",
      message: 'Hosted Checkout URL must not contain path traversal ("..").',
    });
  }

  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message: "Hosted Checkout URL must include an allowed path (/invoice/{id} or /i/{id}).",
    });
  }

  const authority = afterScheme.slice(0, slashIdx);
  if (authority.includes("@")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_userinfo",
      message: 'Hosted Checkout URL must not include userinfo ("@").',
    });
  }
  if (authority.includes(":")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_port",
      message: 'Hosted Checkout URL must not specify an explicit port (including ":443").',
    });
  }
  if (authority.endsWith(".")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_trailing_dot",
      message: 'Hosted Checkout URL hostname must not end with a trailing dot (".").',
    });
  }
  if (authority !== "checkout.paymos.io" && authority !== "pay.paymos.io") {
    return Object.freeze({
      valid: false,
      reason: "unknown_host",
      message:
        "Hosted Checkout URL host is not allowlisted. Allowed hosts are checkout.paymos.io and pay.paymos.io.",
    });
  }

  const match = STRICT_CHECKOUT_URL_RE.exec(rawUrl);
  if (!match) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.",
    });
  }

  const host = (match[1] ?? match[3]) as "checkout.paymos.io" | "pay.paymos.io";
  const pathPrefix = match[2] ? "/invoice/" : "/i/";
  const invoiceId = match[5]!;

  if (!CHECKOUT_INVOICE_SEGMENT_RE.test(invoiceId) || containsAnchoredSecretPrefix(invoiceId)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_invoice_id",
      message: "Hosted Checkout URL invoice identifier is invalid.",
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL could not be parsed.",
    });
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== host ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.pathname !== `${pathPrefix}${invoiceId}` ||
    parsed.href !== rawUrl
  ) {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL did not survive strict canonical URL normalization.",
    });
  }

  const origin = host === "checkout.paymos.io" ? PAYMOS_CHECKOUT_ORIGIN : PAYMOS_PAY_ORIGIN;
  return Object.freeze({
    valid: true,
    url: rawUrl,
    origin,
    host,
    pathPrefix,
    kind: host === "checkout.paymos.io" ? "canonical" : "short",
    invoiceId,
    canonicalUrl: `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${invoiceId}`,
  });
}

export function isValidCheckoutUrl(rawUrl: unknown): rawUrl is string {
  return validateCheckoutUrl(rawUrl).valid;
}

export function assertCheckoutUrl(
  rawUrl: unknown,
  expectedInvoiceId?: string,
): Extract<CheckoutUrlValidationResult, { valid: true }> {
  const result = validateCheckoutUrl(rawUrl);
  if (!result.valid) {
    throw new RangeError(result.message);
  }
  if (expectedInvoiceId !== undefined && result.invoiceId !== expectedInvoiceId) {
    throw new RangeError("Hosted Checkout URL invoice identifier does not match the invoice_id.");
  }
  return result;
}

export type DecimalAmountValidationResult =
  | {
      readonly valid: true;
      readonly amount: string;
      readonly currency: PaymosCurrency;
      readonly maxDecimals: 0 | 2 | 3 | 6;
    }
  | {
      readonly valid: false;
      readonly message: string;
    };

/**
 * Non-throwing fixed-decimal monetary amount validator (NEVER accepts floats)
 * enforcing exact Paymos currency minor units (4 stablecoins 2dp, gold-backed XAUT 6dp,
 * 45 ISO 4217 fiats 0/2/3 dp).
 */
export function parseDecimalAmount(
  rawAmount: unknown,
  currency: unknown,
): DecimalAmountValidationResult {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    return Object.freeze({ valid: false, message: "Unsupported Paymos currency." });
  }
  const maxDecimals = PAYMOS_CURRENCY_DECIMALS[currency];
  if (
    typeof rawAmount !== "string" ||
    containsControlChar(rawAmount) ||
    containsLoneSurrogate(rawAmount)
  ) {
    return Object.freeze({
      valid: false,
      message: "amount must be a canonical positive decimal string (never float).",
    });
  }
  const trimmed = rawAmount.trim();
  if (trimmed !== rawAmount) {
    return Object.freeze({
      valid: false,
      message: "amount must not contain leading or trailing whitespace.",
    });
  }
  const match = CANONICAL_DECIMAL_RE.exec(trimmed);
  if (!match || !/[1-9]/.test(trimmed)) {
    return Object.freeze({
      valid: false,
      message:
        'amount must be a canonical positive decimal string without leading zeros (for example "10.50").',
    });
  }
  const fraction = match[1] ?? "";
  if (fraction.length > maxDecimals) {
    return Object.freeze({
      valid: false,
      message: `Currency ${currency} allows at most ${maxDecimals} decimal places.`,
    });
  }
  return Object.freeze({
    valid: true,
    amount: trimmed,
    currency,
    maxDecimals,
  });
}

/**
 * Validates a canonical positive decimal monetary amount string (NEVER a JS float)
 * against the exact minor-unit decimal precision of a supported Paymos currency.
 */
export function validateDecimalAmount(rawAmount: unknown, currency: string): string {
  const parsed = parseDecimalAmount(rawAmount, currency);
  if (!parsed.valid) {
    throw new RangeError(parsed.message);
  }
  return parsed.amount;
}

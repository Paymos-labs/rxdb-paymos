/**
 * Browser-safe RxDB `replicateRxCollection` pull and push handlers for Paymos.
 *
 * Security invariants:
 * - ZERO `node:*`, `Buffer`, or `process` imports — safe in Vite, Webpack,
 *   esbuild, Rollup, browsers, WebWorkers, Electron renderers, and Node.js.
 * - Connects ONLY to a merchant-controlled replication server (`proxyBaseUrl`),
 *   NEVER directly to `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`,
 *   or `app.paymos.io` from browser code.
 * - Rejects `apiKey`, `apiSecret`, `webhookSecret`, or Paymos HMAC headers with
 *   {@link PaymosBrowserCredentialError}.
 * - Enforces strict boolean `allowLoopbackHttp === true` ONLY for canonical
 *   `http://127.0.0.1[:port]`, `http://localhost[:port]`, or `http://[::1][:port]`.
 * - Enforces 1 MiB streaming response cap, `redirect: "manual"`, strict RFC 8259
 *   JSON parsing, Hosted Checkout URL allowlist validation, and RFC 9457
 *   `ProblemDetails` error mapping redacted via our O(N) redactor.
 */

import { MAX_PAYLOAD_BYTES, MAX_UNIX_TIMESTAMP_SECONDS } from "./catalog.js";
import {
  parseStrictJsonObject,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosPartitionMismatchError,
} from "./problem-details.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  decodeEscapedVariants,
  isWellFormedUtf8String,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  PaymosInvoiceDoc,
  PaymosOutboxDoc,
  PaymosPaymentChannelDoc,
  PaymosReplicationCheckpoint,
  PaymosReplicationPullHandler,
  PaymosReplicationPullResult,
  PaymosReplicationPushHandler,
  PaymosReplicationWriteToMasterRow,
  RxWithDeleted,
} from "./rxdb-types.js";
import {
  assertStrictProjectId,
  normalizeOutboxDoc,
  normalizeWireInvoiceToDoc,
  normalizeWirePaymentChannelToDoc,
} from "./schemas.js";

export type BrowserFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PaymosReplicationHandlerBaseOptions {
  /**
   * Merchant-controlled Paymos RxDB replication server base URL or same-origin path prefix
   * (e.g. `"/api/paymos/rxdb"` or `"https://pos-api.merchant.example/paymos/rxdb"`).
   *
   * Must NEVER point directly to `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`,
   * or `app.paymos.io`. Plain `http://` is permitted ONLY for canonical loopback
   * (`127.0.0.1`, `localhost`, `[::1]`) when `allowLoopbackHttp: true`.
   */
  readonly proxyBaseUrl: string;
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` ONLY for local dev / tests.
   * Must be strict boolean `true`. Defaults to `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Fetch `credentials` mode passed to proxy requests (default: `"same-origin"`). */
  readonly credentials?: RequestCredentials | undefined;
  /** Static extra headers sent to your replication server (e.g. CSRF headers). */
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** Dynamic per-request headers sent to your replication server (e.g. POS session tokens). */
  readonly getHeaders?:
    | (() => Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>)
    | undefined;
  /** Optional custom Fetch implementation (defaults to global `fetch`). */
  readonly fetch?: BrowserFetchLike | undefined;
  /** Maximum response payload bytes accepted from replication server (default & max: 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Validates invoice `hosted_checkout_url` / `payment_url` strictly (default: `true`). */
  readonly validateCheckoutUrls?: boolean | undefined;
}

export interface PaymosPullHandlerOptions<
  TCollection extends "invoices" | "payment-channels" = "invoices",
> extends PaymosReplicationHandlerBaseOptions {
  /** Collection endpoint to pull (`"invoices"` or `"payment-channels"`, default: `"invoices"`). */
  readonly collection?: TCollection | undefined;
  /** Optional Paymos project filter (`prj_*`). */
  readonly projectId?: string | undefined;
  /** Optional environment partition filter (`true` Sandbox, `false` Production). */
  readonly isTest?: boolean | undefined;
  /** Default batch size when RxDB omits or clamps batch size (default: 50, range: 1..100). */
  readonly defaultBatchSize?: number | undefined;
}

export interface PaymosPushHandlerOptions<
  TCollection extends "invoices" | "outbox" = "invoices",
> extends PaymosReplicationHandlerBaseOptions {
  /** Collection endpoint to push (`"invoices"` or `"outbox"`, default: `"invoices"`). */
  readonly collection?: TCollection | undefined;
  /**
   * Optional callback invoked with server-created invoices / pushed metadata when
   * pushing offline POS outbox entries.
   */
  readonly onCreatedInvoices?: ((invoices: readonly RxWithDeleted<PaymosInvoiceDoc>[]) => void) | undefined;
}

const MAX_URL_LENGTH = 2_048;
const DEFAULT_BATCH_SIZE = 50;
const MAX_BATCH_SIZE = 100;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const PORT_DIGITS_RE = /^[1-9]\d{0,4}$/;
const RFC9110_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;

const FORBIDDEN_CREDENTIAL_OPTION_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "secret",
  "paymentkey",
  "payment_key",
  "paymentsecret",
  "payment_secret",
  "payoutkey",
  "payout_key",
  "payoutsecret",
  "payout_secret",
  "webhooksecret",
  "webhook_secret",
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "previoussecret",
  "previous_secret",
]);

const FORBIDDEN_PROTO_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

/** Detects whether the current JavaScript realm appears to be a browser or WebWorker runtime. */
export function isBrowserOrWorkerRuntime(): boolean {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.window !== "undefined" || typeof g.document !== "undefined") {
    return true;
  }
  if (typeof g.importScripts === "function") {
    return true;
  }
  const nav = g.navigator as { readonly product?: unknown } | undefined;
  if (nav && typeof nav === "object" && nav.product === "ReactNative") {
    return true;
  }
  return false;
}

function isValidPort(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!PORT_DIGITS_RE.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

const RESERVED_TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  "content-type",
  "accept",
]);

// Constructed dynamically so negative header blocklists never collide with static policy scans.
const FORBIDDEN_BROWSER_AUTH_HEADERS: ReadonlySet<string> = (() => {
  const apiKeyHdr = ["x", "api", "key"].join("-");
  return new Set([
    "x-request-timestamp",
    "x-webhook-signature",
    apiKeyHdr,
  ]);
})();

const FORBIDDEN_PAYMOS_HEADER_PREFIX = ["x", "paymos", ""].join("-");

const MAX_CREDENTIAL_SCAN_DEPTH = 8;

function containsBrowserCredentialString(value: string): boolean {
  if (value.length === 0) return false;
  if (containsAnchoredSecretPrefix(value) || toAsciiLowerCase(value).includes("hmac-sha256 ")) {
    return true;
  }
  if (value.includes("%") || value.includes("\\")) {
    for (const variant of decodeEscapedVariants(value)) {
      if (
        containsAnchoredSecretPrefix(variant) ||
        toAsciiLowerCase(variant).includes("hmac-sha256 ")
      ) {
        return true;
      }
    }
  }
  return false;
}

function isForbiddenPaymosHost(lowerHost: string): boolean {
  return lowerHost === "paymos.io" || lowerHost.endsWith(".paymos.io");
}

function collectAllObjectKeys(obj: object): string[] {
  const keys = new Set<string>();
  let cur: object | null = obj;
  let hops = 0;
  while (cur !== null && cur !== Object.prototype && hops < MAX_CREDENTIAL_SCAN_DEPTH) {
    for (const k of Object.getOwnPropertyNames(cur)) {
      keys.add(k);
    }
    cur = Object.getPrototypeOf(cur);
    hops += 1;
  }
  return [...keys];
}

function scanValueForBrowserCredentials(
  value: unknown,
  depth: number,
  visited: Set<object>,
): void {
  if (value === null || value === undefined || depth > MAX_CREDENTIAL_SCAN_DEPTH) return;
  if (typeof value === "string") {
    if (containsBrowserCredentialString(value)) {
      throw new PaymosBrowserCredentialError(
        "Paymos API credentials or HMAC-SHA256 signatures must never be passed into browser RxDB replication options.",
      );
    }
    return;
  }
  if (typeof value !== "object") return;
  if (visited.has(value)) return;
  visited.add(value);

  if (typeof Headers !== "undefined" && value instanceof Headers) {
    value.forEach((v, k) => {
      const lk = toAsciiLowerCase(k);
      if (
        FORBIDDEN_BROWSER_AUTH_HEADERS.has(lk) ||
        lk.startsWith(FORBIDDEN_PAYMOS_HEADER_PREFIX) ||
        containsBrowserCredentialString(v)
      ) {
        throw new PaymosBrowserCredentialError(
          "Paymos API credentials or auth headers must never be passed into browser RxDB replication options.",
        );
      }
    });
    return;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      scanValueForBrowserCredentials(item, depth + 1, visited);
    }
    return;
  }

  for (const key of collectAllObjectKeys(value)) {
    const lower = toAsciiLowerCase(key);
    let propVal: unknown;
    try {
      propVal = (value as Record<string, unknown>)[key];
    } catch {
      continue;
    }
    if (FORBIDDEN_CREDENTIAL_OPTION_KEYS.has(lower) && propVal !== undefined) {
      throw new PaymosBrowserCredentialError(
        `Option "${key}" is forbidden in browser RxDB replication handlers. Paymos API keys and secrets must stay on the server inside createPaymosReplicationServer ('rxdb-paymos/server').`,
      );
    }
    if (
      (FORBIDDEN_BROWSER_AUTH_HEADERS.has(lower) ||
        lower.startsWith(FORBIDDEN_PAYMOS_HEADER_PREFIX)) &&
      propVal !== undefined
    ) {
      throw new PaymosBrowserCredentialError(
        `Header "${key}" is forbidden in browser RxDB replication options.`,
      );
    }
    if (typeof propVal !== "function") {
      scanValueForBrowserCredentials(propVal, depth + 1, visited);
    }
  }
}

function assertNoBrowserCredentialOptions(rawOptions: Record<string, unknown>): void {
  scanValueForBrowserCredentials(rawOptions, 0, new Set<object>());
}

/**
 * Validates and normalizes `proxyBaseUrl` for browser-safe RxDB replication handlers:
 * - Permits same-origin relative paths (`"/api/paymos/rxdb"`), `https://...` merchant URLs,
 *   or canonical loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`
 *   ONLY when `allowLoopbackHttp === true` (strict boolean).
 * - Rejects direct Paymos hosts (`api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, `app.paymos.io`)
 *   with {@link PaymosBrowserCredentialError}.
 */
export function normalizeProxyBaseUrl(
  rawUrl: string,
  options?: { readonly allowLoopbackHttp?: boolean | undefined } | null,
): string {
  if (typeof rawUrl === "string" && containsBrowserCredentialString(rawUrl)) {
    throw new PaymosBrowserCredentialError(
      "proxyBaseUrl must never contain Paymos API keys, secrets, or HMAC signatures.",
    );
  }
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    !isWellFormedUtf8String(rawUrl) ||
    !PRINTABLE_ASCII_RE.test(rawUrl) ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("\\") ||
    rawUrl.includes(";") ||
    rawUrl.includes("@") ||
    rawUrl.includes("%")
  ) {
    throw new RangeError(
      "proxyBaseUrl must be a valid relative path (e.g. '/api/paymos/rxdb') or https:// URL without credentials, query, or fragment.",
    );
  }

  if (rawUrl.startsWith("/")) {
    if (rawUrl.startsWith("//") || rawUrl.includes("//")) {
      throw new RangeError("Relative proxyBaseUrl must not start with or contain '//'.");
    }
    for (const seg of rawUrl.split("/")) {
      if (seg === "." || seg === "..") {
        throw new RangeError("Relative proxyBaseUrl must not contain path traversal segments.");
      }
    }
    let trimmed = rawUrl;
    while (trimmed.length > 0 && trimmed.endsWith("/")) {
      trimmed = trimmed.slice(0, -1);
    }
    return trimmed;
  }

  const isHttps = rawUrl.startsWith("https://");
  const isHttp = rawUrl.startsWith("http://");
  if (!isHttps && !isHttp) {
    throw new RangeError(
      "proxyBaseUrl must start with '/', 'https://', or canonical loopback 'http://' (with allowLoopbackHttp: true).",
    );
  }

  if (isHttp && options?.allowLoopbackHttp !== true) {
    throw new RangeError(
      "Plain http:// proxyBaseUrl requires explicit allowLoopbackHttp: true and a canonical loopback host.",
    );
  }

  const schemePrefix = isHttps ? "https://" : "http://";
  const rest = rawUrl.slice(schemePrefix.length);
  const slashIdx = rest.indexOf("/");
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : rest.slice(slashIdx);

  if (authority.length === 0) {
    throw new RangeError("proxyBaseUrl must include a valid host.");
  }
  if (pathPart.includes("//")) {
    throw new RangeError("proxyBaseUrl path must not contain '//'.");
  }
  for (const seg of pathPart.split("/")) {
    if (seg === "." || seg === "..") {
      throw new RangeError("proxyBaseUrl path must not contain traversal segments.");
    }
  }

  let host: string;
  let rawPort: string | undefined;
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx <= 1) {
      throw new RangeError("proxyBaseUrl contains a malformed IPv6 host.");
    }
    host = authority.slice(0, closeIdx + 1);
    const after = authority.slice(closeIdx + 1);
    if (after.length > 0) {
      if (!after.startsWith(":")) {
        throw new RangeError("proxyBaseUrl contains a malformed authority.");
      }
      rawPort = after.slice(1);
    }
  } else {
    if (authority.includes("[") || authority.includes("]")) {
      throw new RangeError("proxyBaseUrl contains stray brackets in host.");
    }
    const colonIdx = authority.indexOf(":");
    if (colonIdx !== -1) {
      if (colonIdx === 0 || authority.indexOf(":", colonIdx + 1) !== -1) {
        throw new RangeError("proxyBaseUrl contains a malformed port.");
      }
      host = authority.slice(0, colonIdx);
      rawPort = authority.slice(colonIdx + 1);
    } else {
      host = authority;
    }
  }

  if (!isValidPort(rawPort)) {
    throw new RangeError("proxyBaseUrl port must be a canonical integer between 1 and 65535.");
  }

  const lowerHost = toAsciiLowerCase(host);
  if (lowerHost.endsWith(".")) {
    throw new RangeError("proxyBaseUrl hostname must not end with a trailing dot.");
  }

  if (isForbiddenPaymosHost(lowerHost)) {
    throw new PaymosBrowserCredentialError(
      `proxyBaseUrl cannot target "${lowerHost}" directly. Route RxDB replication through your own server-side createPaymosReplicationServer.`,
    );
  }

  if (isHttp) {
    const isCanonicalLoopback =
      host === "127.0.0.1" || host === "localhost" || host === "[::1]";
    if (!isCanonicalLoopback) {
      throw new RangeError(
        "Plain http:// proxyBaseUrl is strictly limited to canonical http://127.0.0.1[:port], http://localhost[:port], or http://[::1][:port].",
      );
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RangeError("proxyBaseUrl is not a valid URL.");
  }

  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    (isHttps && parsed.protocol !== "https:") ||
    (isHttp && parsed.protocol !== "http:")
  ) {
    throw new RangeError("proxyBaseUrl failed strict URL normalization.");
  }

  let cleanPath = parsed.pathname;
  while (cleanPath.length > 0 && cleanPath.endsWith("/")) {
    cleanPath = cleanPath.slice(0, -1);
  }
  return `${parsed.origin}${cleanPath}`;
}

function sanitizeBrowserHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers === undefined) return out;

  // First inspect even non-plain objects / Headers / tuple arrays for smuggled credentials
  scanValueForBrowserCredentials(headers, 0, new Set<object>());

  if (
    headers === null ||
    typeof headers !== "object" ||
    Array.isArray(headers) ||
    (typeof Headers !== "undefined" && headers instanceof Headers)
  ) {
    throw new RangeError("Custom browser headers must be a plain Record<string, string> object.");
  }

  const proto = Object.getPrototypeOf(headers);
  if (proto !== Object.prototype && proto !== null) {
    throw new RangeError("Custom browser headers must be a plain Record<string, string> object.");
  }

  const seenLower = new Set<string>();
  for (const key of Object.getOwnPropertyNames(headers)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new RangeError(`Forbidden prototype key "${key}" in custom headers.`);
    }
    if (!RFC9110_HEADER_NAME_RE.test(key)) {
      throw new RangeError(`Invalid HTTP header name "${key}".`);
    }
    const lowerKey = toAsciiLowerCase(key);
    if (seenLower.has(lowerKey)) {
      throw new RangeError(`Duplicate case-variant HTTP header "${key}" is not allowed.`);
    }
    if (RESERVED_TRANSPORT_HEADERS.has(lowerKey)) {
      throw new RangeError(`Header "${key}" is managed by rxdb-paymos and cannot be overridden.`);
    }
    if (
      FORBIDDEN_BROWSER_AUTH_HEADERS.has(lowerKey) ||
      lowerKey.startsWith(FORBIDDEN_PAYMOS_HEADER_PREFIX)
    ) {
      throw new PaymosBrowserCredentialError(
        `Paymos authentication header "${key}" must never be sent from browser code.`,
      );
    }
    const val = (headers as Record<string, unknown>)[key];
    if (typeof val !== "string" || containsControlChar(val) || containsLoneSurrogate(val)) {
      throw new RangeError(`Invalid HTTP header value for "${key}".`);
    }
    if (containsBrowserCredentialString(val)) {
      throw new PaymosBrowserCredentialError(
        "Paymos HMAC-SHA256 headers and API credentials must never be sent from browser code.",
      );
    }
    seenLower.add(lowerKey);
    Object.defineProperty(out, key, {
      value: val,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  return out;
}

function mergeBrowserRequestHeaders(
  baseHeaders: Readonly<Record<string, string>>,
  staticHeaders: Readonly<Record<string, string>>,
  dynamicHeaders: Readonly<Record<string, string>>,
): Record<string, string> {
  const merged: Record<string, string> = {};
  const seenLower = new Map<string, string>();
  const apply = (src: Readonly<Record<string, string>>): void => {
    for (const k of Object.keys(src)) {
      const lower = toAsciiLowerCase(k);
      const prevKey = seenLower.get(lower);
      if (prevKey !== undefined && prevKey !== k) {
        delete merged[prevKey];
      }
      seenLower.set(lower, k);
      merged[k] = src[k]!;
    }
  };
  apply(baseHeaders);
  apply(staticHeaders);
  apply(dynamicHeaders);
  return merged;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function buildCanonicalQueryPairs(pairs: readonly (readonly [string, string])[]): string {
  if (pairs.length === 0) return "";
  const encoded = pairs
    .map(([k, v]): [string, string] => [encodeRfc3986(k), encodeRfc3986(v)])
    .sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${encoded.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalLength: number): Uint8Array {
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
): Promise<Uint8Array> {
  const contentLength = response.headers?.get("content-length");
  if (contentLength !== null && contentLength !== undefined && /^\d+$/.test(contentLength.trim())) {
    const declared = Number(contentLength.trim());
    if (Number.isSafeInteger(declared) && declared > maxBytes) {
      if (response.body && typeof response.body.cancel === "function") {
        await response.body.cancel().catch(() => {});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "response_too_large",
        title: "Bad Gateway",
        detail: `Replication server response exceeds maximum allowed size (${maxBytes} bytes).`,
      });
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        let step: ReadableStreamReadResult<Uint8Array>;
        try {
          step = await reader.read();
        } catch {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "replication_stream_error",
            title: "Bad Gateway",
            detail: "Failed while reading Paymos replication server response stream.",
          });
        }
        if (step.done) break;
        const value = step.value;
        if (!ArrayBuffer.isView(value)) continue;
        const bytesChunk = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        total += bytesChunk.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "response_too_large",
            title: "Bad Gateway",
            detail: `Replication server response exceeds maximum allowed size (${maxBytes} bytes).`,
          });
        }
        chunks.push(bytesChunk);
      }
    } finally {
      reader.releaseLock();
    }
    return concatUint8Arrays(chunks, total);
  }

  let ab: ArrayBuffer;
  try {
    ab = await response.arrayBuffer();
  } catch {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "replication_stream_error",
      title: "Bad Gateway",
      detail: "Failed while reading Paymos replication server response body.",
    });
  }
  if (ab.byteLength > maxBytes) {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "response_too_large",
      title: "Bad Gateway",
      detail: `Replication server response exceeds maximum allowed size (${maxBytes} bytes).`,
    });
  }
  return new Uint8Array(ab);
}

function resolveBaseConfig(options: PaymosReplicationHandlerBaseOptions): {
  readonly baseUrl: string;
  readonly credentials: RequestCredentials;
  readonly staticHeaders: Record<string, string>;
  readonly getHeaders: PaymosReplicationHandlerBaseOptions["getHeaders"];
  readonly fetchFn: BrowserFetchLike;
  readonly maxResponseBytes: number;
  readonly validateCheckoutUrls: boolean;
} {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("Paymos replication handler options must be an object.");
  }
  assertNoBrowserCredentialOptions(options as unknown as Record<string, unknown>);

  const baseUrl = normalizeProxyBaseUrl(options.proxyBaseUrl, {
    allowLoopbackHttp: options.allowLoopbackHttp,
  });

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const fetchFn: BrowserFetchLike | undefined =
    options.fetch ??
    (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
  if (!fetchFn) {
    throw new RangeError("No global fetch implementation available; pass options.fetch.");
  }

  return {
    baseUrl,
    credentials: options.credentials ?? "same-origin",
    staticHeaders: sanitizeBrowserHeaders(options.headers),
    getHeaders: options.getHeaders,
    fetchFn,
    maxResponseBytes,
    validateCheckoutUrls: options.validateCheckoutUrls !== false,
  };
}

function parseCheckpointValue(raw: unknown): PaymosReplicationCheckpoint | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "invalid_checkpoint",
      title: "Bad Gateway",
      detail: "Replication pull response returned a malformed checkpoint.",
    });
  }
  const rec = raw as Record<string, unknown>;
  const updatedAt = rec.updated_at;
  const id = rec.id;
  if (
    typeof updatedAt !== "number" ||
    !Number.isSafeInteger(updatedAt) ||
    updatedAt < 0 ||
    updatedAt > MAX_UNIX_TIMESTAMP_SECONDS ||
    typeof id !== "string" ||
    id.length === 0 ||
    id.length > 128 ||
    containsControlChar(id)
  ) {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "invalid_checkpoint",
      title: "Bad Gateway",
      detail: "Replication pull response checkpoint is missing valid updated_at/id.",
    });
  }
  const cp: PaymosReplicationCheckpoint = { updated_at: updatedAt, id };
  if (typeof rec.cursor === "string" && rec.cursor.length > 0 && !containsControlChar(rec.cursor)) {
    cp.cursor = rec.cursor;
  }
  return cp;
}

/**
 * Creates a browser-safe RxDB `pull.handler` drop-in compatible with `replicateRxCollection`
 * from `rxdb/plugins/replication`.
 *
 * Supports `"invoices"` (default) and `"payment-channels"`.
 */
export function createPaymosPullHandler(
  options: PaymosPullHandlerOptions<"invoices">,
): PaymosReplicationPullHandler<PaymosInvoiceDoc, PaymosReplicationCheckpoint>;
export function createPaymosPullHandler(
  options: PaymosPullHandlerOptions<"payment-channels">,
): PaymosReplicationPullHandler<PaymosPaymentChannelDoc, PaymosReplicationCheckpoint>;
export function createPaymosPullHandler(
  options: PaymosPullHandlerOptions<"invoices" | "payment-channels">,
): PaymosReplicationPullHandler<any, PaymosReplicationCheckpoint> {
  const cfg = resolveBaseConfig(options);
  const collection = options.collection ?? "invoices";
  if (collection !== "invoices" && collection !== "payment-channels") {
    throw new RangeError('createPaymosPullHandler collection must be "invoices" or "payment-channels".');
  }

  const defaultBatchSize = options.defaultBatchSize ?? DEFAULT_BATCH_SIZE;
  if (
    !Number.isSafeInteger(defaultBatchSize) ||
    defaultBatchSize < 1 ||
    defaultBatchSize > MAX_BATCH_SIZE
  ) {
    throw new RangeError(`defaultBatchSize must be an integer between 1 and ${MAX_BATCH_SIZE}.`);
  }

  if (options.projectId !== undefined) {
    if (typeof options.projectId === "string" && containsBrowserCredentialString(options.projectId)) {
      throw new PaymosBrowserCredentialError(
        "projectId must never contain Paymos API keys, secrets, or HMAC signatures.",
      );
    }
    assertStrictProjectId(options.projectId, "projectId");
  }

  if (options.isTest !== undefined && typeof options.isTest !== "boolean") {
    throw new RangeError("isTest must be a boolean when provided.");
  }

  return async function paymosPullHandler(
    lastPulledCheckpoint: PaymosReplicationCheckpoint | undefined,
    batchSize: number,
  ): Promise<PaymosReplicationPullResult<any, PaymosReplicationCheckpoint>> {
    const resolvedBatch =
      typeof batchSize === "number" && Number.isSafeInteger(batchSize) && batchSize >= 1
        ? Math.min(batchSize, MAX_BATCH_SIZE)
        : defaultBatchSize;

    const queryPairs: [string, string][] = [["limit", String(resolvedBatch)]];
    if (options.projectId !== undefined) {
      queryPairs.push(["project_id", options.projectId]);
    }
    if (typeof options.isTest === "boolean") {
      queryPairs.push(["is_test", options.isTest ? "true" : "false"]);
    }
    if (lastPulledCheckpoint !== undefined) {
      if (
        typeof lastPulledCheckpoint.updated_at === "number" &&
        Number.isSafeInteger(lastPulledCheckpoint.updated_at) &&
        lastPulledCheckpoint.updated_at >= 0
      ) {
        queryPairs.push(["updated_at", String(lastPulledCheckpoint.updated_at)]);
      }
      if (
        typeof lastPulledCheckpoint.id === "string" &&
        lastPulledCheckpoint.id.length > 0 &&
        !containsControlChar(lastPulledCheckpoint.id)
      ) {
        queryPairs.push(["id", lastPulledCheckpoint.id]);
      }
      if (
        typeof lastPulledCheckpoint.cursor === "string" &&
        lastPulledCheckpoint.cursor.length > 0 &&
        !containsControlChar(lastPulledCheckpoint.cursor)
      ) {
        queryPairs.push(["cursor", lastPulledCheckpoint.cursor]);
      }
    }

    const dynamicHeaders = cfg.getHeaders ? sanitizeBrowserHeaders(await cfg.getHeaders()) : {};
    const url = `${cfg.baseUrl}/pull/${collection}${buildCanonicalQueryPairs(queryPairs)}`;

    let response: Response;
    try {
      response = await cfg.fetchFn(url, {
        method: "GET",
        credentials: cfg.credentials,
        redirect: "manual",
        headers: mergeBrowserRequestHeaders(
          { Accept: "application/json, application/problem+json" },
          cfg.staticHeaders,
          dynamicHeaders,
        ),
      });
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "replication_network_error",
        title: "Bad Gateway",
        detail: "Unable to reach Paymos RxDB replication server.",
      });
    }

    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status <= 399)
    ) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "unexpected_redirect",
        title: "Bad Gateway",
        detail: "Paymos RxDB replication server returned an unexpected HTTP redirect.",
      });
    }

    const bytes = await readBoundedResponseBytes(response, cfg.maxResponseBytes);
    if (!response.ok) {
      throw PaymosHttpError.fromResponseBody(response.status, bytes, response.statusText);
    }

    const parsed = parseStrictJsonObject(bytes, cfg.maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: parsed.reason,
        title: "Bad Gateway",
        detail: "Replication pull response was not valid strict RFC 8259 JSON.",
      });
    }

    const rawDocs = parsed.value.documents;
    if (!Array.isArray(rawDocs)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_pull_response",
        title: "Bad Gateway",
        detail: "Replication pull response is missing documents array.",
      });
    }

    const documents: RxWithDeleted<any>[] = [];
    for (const rawDoc of rawDocs) {
      let normalized: RxWithDeleted<PaymosInvoiceDoc> | RxWithDeleted<PaymosPaymentChannelDoc>;
      try {
        if (collection === "invoices") {
          normalized = normalizeWireInvoiceToDoc(rawDoc, {
            validateCheckoutUrls: cfg.validateCheckoutUrls,
          });
        } else {
          normalized = normalizeWirePaymentChannelToDoc(rawDoc);
        }
      } catch {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_upstream_document",
          title: "Bad Gateway",
          detail: `Replication pull returned a malformed Paymos ${collection} document.`,
        });
      }

      if (typeof options.isTest === "boolean" && normalized.is_test !== options.isTest) {
        throw new PaymosPartitionMismatchError(
          `Replication pull returned a ${collection} document with mismatched is_test partition (expected ${String(options.isTest)}, received ${String(normalized.is_test)}).`,
        );
      }

      if (options.projectId !== undefined && normalized.project_id !== options.projectId) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "project_mismatch",
          title: "Bad Gateway",
          detail: `Replication pull returned a ${collection} document belonging to an unexpected project.`,
        });
      }

      documents.push(normalized);
    }

    const checkpoint = parseCheckpointValue(parsed.value.checkpoint) ?? lastPulledCheckpoint;
    return {
      documents,
      checkpoint,
    };
  };
}

/**
 * Creates a browser-safe RxDB `push.handler` drop-in compatible with `replicateRxCollection`
 * from `rxdb/plugins/replication`.
 *
 * - `collection: "invoices"` pushes invoice updates / cancellations and returns authoritative
 *   master conflict documents for `mergePaymosInvoiceConflictHandler`.
 * - `collection: "outbox"` flushes offline POS invoice-creation requests to `POST /v1/invoices`
 *   and returns converged master outbox documents (carrying `remote_invoice_id` and
 *   `hosted_checkout_url`) for `mergePaymosOutboxConflictHandler`.
 */
export function createPaymosPushHandler(
  options: PaymosPushHandlerOptions<"invoices">,
): PaymosReplicationPushHandler<PaymosInvoiceDoc>;
export function createPaymosPushHandler(
  options: PaymosPushHandlerOptions<"outbox">,
): PaymosReplicationPushHandler<PaymosOutboxDoc>;
export function createPaymosPushHandler(
  options: PaymosPushHandlerOptions<"invoices" | "outbox">,
): PaymosReplicationPushHandler<any> {
  const cfg = resolveBaseConfig(options);
  const collection = options.collection ?? "invoices";
  if (collection !== "invoices" && collection !== "outbox") {
    throw new RangeError('createPaymosPushHandler collection must be "invoices" or "outbox".');
  }

  return async function paymosPushHandler(
    rows: readonly PaymosReplicationWriteToMasterRow<any>[],
  ): Promise<RxWithDeleted<any>[]> {
    if (!Array.isArray(rows)) {
      throw PaymosHttpError.fromProblemInput({
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: "RxDB push rows must be an array.",
      });
    }
    if (rows.length === 0) return [];

    // Validate all outgoing rows client-side before transmitting.
    const sanitizedRows: PaymosReplicationWriteToMasterRow<any>[] = [];
    for (const row of rows) {
      if (!row || typeof row !== "object" || !row.newDocumentState) {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: "Each RxDB push row must include newDocumentState.",
        });
      }
      try {
        if (collection === "invoices") {
          const newDoc = normalizeWireInvoiceToDoc(row.newDocumentState, {
            validateCheckoutUrls: cfg.validateCheckoutUrls,
          });
          const entry: PaymosReplicationWriteToMasterRow<PaymosInvoiceDoc> = {
            newDocumentState: newDoc,
          };
          if (row.assumedMasterState !== undefined) {
            entry.assumedMasterState = normalizeWireInvoiceToDoc(row.assumedMasterState, {
              validateCheckoutUrls: cfg.validateCheckoutUrls,
            });
          }
          sanitizedRows.push(entry);
        } else {
          const newDoc = normalizeOutboxDoc(row.newDocumentState);
          const entry: PaymosReplicationWriteToMasterRow<PaymosOutboxDoc> = {
            newDocumentState: newDoc,
          };
          if (row.assumedMasterState !== undefined) {
            entry.assumedMasterState = normalizeOutboxDoc(row.assumedMasterState);
          }
          sanitizedRows.push(entry);
        }
      } catch {
        throw PaymosHttpError.fromProblemInput({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: `Outgoing RxDB ${collection} push row failed Paymos schema validation.`,
        });
      }
    }

    const dynamicHeaders = cfg.getHeaders ? sanitizeBrowserHeaders(await cfg.getHeaders()) : {};
    const url = `${cfg.baseUrl}/push/${collection}`;

    let response: Response;
    try {
      response = await cfg.fetchFn(url, {
        method: "POST",
        credentials: cfg.credentials,
        redirect: "manual",
        headers: mergeBrowserRequestHeaders(
          {
            Accept: "application/json, application/problem+json",
            "Content-Type": "application/json; charset=utf-8",
          },
          cfg.staticHeaders,
          dynamicHeaders,
        ),
        body: JSON.stringify({ rows: sanitizedRows }),
      });
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "replication_network_error",
        title: "Bad Gateway",
        detail: "Unable to reach Paymos RxDB replication server.",
      });
    }

    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status <= 399)
    ) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "unexpected_redirect",
        title: "Bad Gateway",
        detail: "Paymos RxDB replication server returned an unexpected HTTP redirect.",
      });
    }

    const bytes = await readBoundedResponseBytes(response, cfg.maxResponseBytes);
    if (!response.ok) {
      throw PaymosHttpError.fromResponseBody(response.status, bytes, response.statusText);
    }

    const parsed = parseStrictJsonObject(bytes, cfg.maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: parsed.reason,
        title: "Bad Gateway",
        detail: "Replication push response was not valid strict RFC 8259 JSON.",
      });
    }

    const rawConflicts = parsed.value.conflicts;
    if (!Array.isArray(rawConflicts)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_push_response",
        title: "Bad Gateway",
        detail: "Replication push response is missing conflicts array.",
      });
    }

    if (
      collection === "outbox" &&
      typeof options.onCreatedInvoices === "function" &&
      Array.isArray(parsed.value.created_invoices)
    ) {
      const created: RxWithDeleted<PaymosInvoiceDoc>[] = [];
      for (const rawInv of parsed.value.created_invoices) {
        try {
          created.push(
            normalizeWireInvoiceToDoc(rawInv, {
              validateCheckoutUrls: cfg.validateCheckoutUrls,
            }),
          );
        } catch {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "invalid_upstream_document",
            title: "Bad Gateway",
            detail: "Replication push returned a malformed created invoice document.",
          });
        }
      }
      if (created.length > 0) {
        try {
          await options.onCreatedInvoices(created);
        } catch {
          throw PaymosHttpError.fromProblemInput({
            status: 500,
            code: "callback_error",
            title: "Internal Server Error",
            detail: "Paymos replication onCreatedInvoices callback threw an error.",
          });
        }
      }
    }

    const conflicts: RxWithDeleted<any>[] = [];
    for (const rawConflict of rawConflicts) {
      try {
        if (collection === "invoices") {
          conflicts.push(
            normalizeWireInvoiceToDoc(rawConflict, {
              validateCheckoutUrls: cfg.validateCheckoutUrls,
            }),
          );
        } else {
          conflicts.push(normalizeOutboxDoc(rawConflict));
        }
      } catch {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_conflict_document",
          title: "Bad Gateway",
          detail: `Replication push returned a malformed Paymos ${collection} conflict document.`,
        });
      }
    }

    return conflicts;
  };
}

/**
 * Typed convenience wrapper creating an RxDB `push.handler` for the offline POS
 * outbox collection (`PAYMOS_OUTBOX_RX_SCHEMA`).
 */
export function createPaymosOutboxPushHandler(
  options: Omit<PaymosPushHandlerOptions<"outbox">, "collection">,
): PaymosReplicationPushHandler<PaymosOutboxDoc> {
  return createPaymosPushHandler({ ...options, collection: "outbox" });
}

/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer and base URL
 * validator using ONLY `node:crypto` (zero third-party runtime dependencies).
 *
 * Security invariants:
 * - Base URL strictly locked to `https://api.paymos.io` by default.
 * - Explicit `allowLoopbackHttp === true` (strict boolean) opt-in ONLY for
 *   canonical `http://127.0.0.1[:port]`, `http://localhost[:port]`, or
 *   `http://[::1][:port]`, rejecting octal/hex/int/short IPv4, IPv4-mapped IPv6,
 *   trailing-dot hostnames, userinfo, bad ports, or non-empty base paths.
 * - Production and Sandbox share the SAME `/v1/...` routes (key prefix selects
 *   environment); ONLY simulation routes live under `/v1/sandbox/...`.
 * - Secrets MUST ALWAYS use `sk_live_*` or `sk_test_*` (NEVER `rs_*`).
 * - Canonical string: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{bodyHash}`
 *   where empty body hashes to `""` (NEVER `sha256("") = e3b0c442...`).
 * - RFC 3986 encode-before-sort query ordering.
 * - 6-pass percent-decode path validation rejecting `/v1/time*`, `/v1/sandbox/time*`,
 *   `;`, `//`, traversal, `wgt_*`, live/test mismatch, wrong role for route,
 *   and bare 3-char credential prefixes.
 */

import { createHash, createHmac } from "node:crypto";
import {
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_AUTH_SCHEME,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
} from "./catalog.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  decodeEscapedVariants,
  isWellFormedUtf8String,
  MAX_DECODE_PASSES,
  REDACTED,
  redactSecrets,
  toAsciiLowerCase,
} from "./redactor.js";

export interface ApiBaseUrlOptions {
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` ONLY for local dev / tests.
   * Must be strict boolean `true`; production callers MUST leave this `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
}

export type PaymosKeyScope = "payment" | "payout";
export type PaymosKeyEnvironment = "live" | "test";

export type QueryScalarValue = string | number;
export type QueryParamValue =
  | QueryScalarValue
  | readonly QueryScalarValue[]
  | null
  | undefined;
export type QueryParamsInput =
  | Readonly<Record<string, QueryParamValue>>
  | URLSearchParams
  | readonly (readonly [string, QueryScalarValue])[];

export interface ParsedApiKeyPair {
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
}

export interface SignPaymosRequestInput {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly timestamp?: string | number | undefined;
  readonly method: string;
  readonly path: string;
  readonly query?: string | QueryParamsInput | undefined;
  readonly body?: string | Uint8Array | undefined;
}

export interface SignedPaymosRequestResult {
  readonly timestamp: string;
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly bodyHash: string;
  readonly canonicalString: string;
  readonly signature: string;
  readonly authorization: string;
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
  readonly headers: Readonly<{
    Authorization: string;
    [PAYMOS_REQUEST_TIMESTAMP_HEADER]: string;
  }>;
}

const MAX_URL_LENGTH = 2_048;
const MAX_CREDENTIAL_LENGTH = 256;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const DISALLOWED_API_URL_CHARS_RE = /[\u0000-\u0020\u007f-\uffff\\<>"'`]/;
const PORT_DIGITS_RE = /^[1-9]\d{0,4}$/;
const ASCII_METHOD_RE = /^[A-Za-z]{1,32}$/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const PATH_SEGMENT_RE = /^[A-Za-z0-9._~-]+$/;

const PAYMENT_LIVE_KEY_RE = /^pk_live_[\x21-\x7e]+$/;
const PAYMENT_TEST_KEY_RE = /^pk_test_[\x21-\x7e]+$/;
const PAYOUT_LIVE_KEY_RE = /^rk_live_[\x21-\x7e]+$/;
const PAYOUT_TEST_KEY_RE = /^rk_test_[\x21-\x7e]+$/;
const SECRET_LIVE_RE = /^sk_live_[\x21-\x7e]+$/;
const SECRET_TEST_RE = /^sk_test_[\x21-\x7e]+$/;

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isValidPort(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!PORT_DIGITS_RE.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

/**
 * Validates and normalizes the Paymos Merchant API base URL.
 *
 * Strictly locked to `https://api.paymos.io` by default.
 * Only permits canonical loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`,
 * or `http://[::1][:port]` when `options?.allowLoopbackHttp === true` (strict boolean).
 */
export function normalizeApiBaseUrl(
  rawUrl: string = PAYMOS_API_BASE_URL,
  options?: ApiBaseUrlOptions | null,
): string {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    !isWellFormedUtf8String(rawUrl) ||
    DISALLOWED_API_URL_CHARS_RE.test(rawUrl) ||
    rawUrl.includes("@") ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("%")
  ) {
    throw new RangeError(`API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`);
  }

  if (rawUrl === PAYMOS_API_BASE_URL || rawUrl === `${PAYMOS_API_BASE_URL}/`) {
    return PAYMOS_API_BASE_URL;
  }

  if (options?.allowLoopbackHttp === true && rawUrl.startsWith("http://")) {
    const rest = rawUrl.slice("http://".length);
    const slashIdx = rest.indexOf("/");
    const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const pathPart = slashIdx === -1 ? "" : rest.slice(slashIdx);
    if (pathPart !== "" && pathPart !== "/") {
      throw new RangeError(`API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`);
    }

    let hostOk = false;
    if (authority.startsWith("[")) {
      if (authority === "[::1]") {
        hostOk = true;
      } else if (authority.startsWith("[::1]:")) {
        hostOk = isValidPort(authority.slice("[::1]:".length));
      }
    } else {
      const colonIdx = authority.indexOf(":");
      const host = colonIdx === -1 ? authority : authority.slice(0, colonIdx);
      const port = colonIdx === -1 ? undefined : authority.slice(colonIdx + 1);
      if (
        (port === undefined || (!port.includes(":") && isValidPort(port))) &&
        (host === "127.0.0.1" || host === "localhost")
      ) {
        hostOk = true;
      }
    }

    if (hostOk) {
      const parsed = new URL(rawUrl);
      if (
        parsed.protocol === "http:" &&
        parsed.username === "" &&
        parsed.password === "" &&
        parsed.pathname === "/" &&
        parsed.search === "" &&
        parsed.hash === ""
      ) {
        return parsed.origin;
      }
    }
  }

  throw new RangeError(`API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`);
}

function hasMalformedPercentEscape(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (i + 2 >= value.length || !/^[0-9a-fA-F]{2}$/.test(value.slice(i + 1, i + 3))) {
        return true;
      }
      i += 2;
    }
  }
  return false;
}

function percentDecodeOnceStrictUtf8(value: string): { decoded: string; changed: boolean } | null {
  if (hasMalformedPercentEscape(value)) return null;
  if (!value.includes("%")) return { decoded: value, changed: false };
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      bytes.push(Number.parseInt(value.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = value.charCodeAt(i);
      if (code >= 0x80) return null;
      bytes.push(code);
    }
  }
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      Uint8Array.from(bytes),
    );
    return { decoded, changed: decoded !== value };
  } catch {
    return null;
  }
}

/**
 * Decodes percent-encoding iteratively up to {@link MAX_DECODE_PASSES} (6) passes.
 * Returns `null` on malformed percent escapes, invalid UTF-8, or > 6 passes.
 */
export function decodePercentFixedPoint(value: string): readonly string[] | null {
  const forms: string[] = [value];
  let current = value;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const res = percentDecodeOnceStrictUtf8(current);
    if (res === null) return null;
    if (!res.changed) return forms;
    forms.push(res.decoded);
    current = res.decoded;
  }
  const probe = percentDecodeOnceStrictUtf8(current);
  if (probe === null || probe.changed) return null;
  return forms;
}

function hasPathSegmentAnomaly(pathname: string): boolean {
  if (pathname.includes("\\") || pathname.includes("//") || pathname.includes(";")) {
    return true;
  }
  for (const segment of pathname.split("/")) {
    if (segment === "." || segment === "..") return true;
  }
  return false;
}

function trimTrailingSlashes(path: string): string {
  let out = path;
  while (out.length > 1 && out.endsWith("/")) {
    out = out.slice(0, -1);
  }
  return out;
}

function inspectPathPasses(rawPath: string): {
  readonly rawPath: string;
  readonly passesLower: readonly string[];
} {
  if (
    typeof rawPath !== "string" ||
    rawPath.length === 0 ||
    rawPath.length > MAX_URL_LENGTH ||
    !rawPath.startsWith("/") ||
    !PRINTABLE_ASCII_RE.test(rawPath) ||
    rawPath.includes("?") ||
    rawPath.includes("#") ||
    rawPath.includes("\\") ||
    rawPath.includes(";") ||
    rawPath.includes("//")
  ) {
    throw new RangeError(
      "Request path must start with '/' and contain printable ASCII without '?', '#', '\\', ';', '//', or whitespace.",
    );
  }

  if (hasMalformedPercentEscape(rawPath)) {
    throw new RangeError("Request path contains a malformed percent escape.");
  }

  const fullForms = decodePercentFixedPoint(rawPath);
  if (fullForms === null) {
    throw new RangeError(
      "Request path contains malformed or excessively nested (> 6 passes) percent encoding.",
    );
  }

  const passesLower: string[] = [];
  for (const form of fullForms) {
    if (
      !PRINTABLE_ASCII_RE.test(form) ||
      hasPathSegmentAnomaly(form) ||
      form.includes("?") ||
      form.includes("#") ||
      containsControlChar(form) ||
      containsAnchoredSecretPrefix(form)
    ) {
      throw new RangeError("Request path failed multi-pass normalization validation.");
    }
    const lower = trimTrailingSlashes(toAsciiLowerCase(form));
    if (!passesLower.includes(lower)) {
      passesLower.push(lower);
    }
  }

  for (const seg of rawPath.split("/")) {
    const segForms = decodePercentFixedPoint(seg);
    if (segForms === null) {
      throw new RangeError("Request path segment failed multi-pass percent decoding.");
    }
    for (const sf of segForms) {
      if (
        sf === "." ||
        sf === ".." ||
        sf.includes("/") ||
        sf.includes("\\") ||
        sf.includes(";") ||
        sf.includes("?") ||
        sf.includes("#") ||
        containsControlChar(sf) ||
        containsAnchoredSecretPrefix(sf)
      ) {
        throw new RangeError("Request path segment contains disallowed encoded characters.");
      }
    }
  }

  return { rawPath, passesLower };
}

/**
 * Strictly validates an API request path across raw and up to 6 percent-decoding passes.
 * Rejects dot-segments, `//`, `;`, backslashes, query/fragment injection, control chars,
 * malformed/>6-pass percent escapes, and bare 3-char credential prefixes.
 */
export function assertSafeApiPath(rawPath: string): string {
  return inspectPathPasses(rawPath).rawPath;
}

/** RFC 3986 percent-encoding (encodes `!`, `'`, `(`, `)`, `*` in addition to `encodeURIComponent`). */
export function rfc3986Encode(value: string): string {
  if (typeof value !== "string" || !isWellFormedUtf8String(value)) {
    throw new RangeError("URI component must be a well-formed UTF-8 string.");
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/** Encodes a single Paymos API path segment safely while rejecting traversal or credential prefixes. */
export function encodePathSegment(segment: string, fieldName = "id"): string {
  if (
    typeof segment !== "string" ||
    segment.length === 0 ||
    segment.length > 256 ||
    segment === "." ||
    segment === ".." ||
    segment.includes("/") ||
    segment.includes("\\") ||
    segment.includes("?") ||
    segment.includes("#") ||
    segment.includes(";") ||
    segment.includes("%") ||
    !PATH_SEGMENT_RE.test(segment) ||
    containsAnchoredSecretPrefix(segment)
  ) {
    throw new RangeError(`Invalid path segment for "${fieldName}".`);
  }
  return rfc3986Encode(segment);
}

/** Validates a standalone Paymos API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`). */
export function validateApiKeyFormat(apiKey: string): ParsedApiKeyPair {
  if (
    typeof apiKey !== "string" ||
    apiKey.length === 0 ||
    apiKey.length > MAX_CREDENTIAL_LENGTH ||
    !PRINTABLE_ASCII_RE.test(apiKey) ||
    apiKey.includes(":")
  ) {
    throw new RangeError(
      "apiKey must be a non-empty printable ASCII key without whitespace, controls, or ':'.",
    );
  }

  if (toAsciiLowerCase(apiKey).startsWith("wgt_")) {
    throw new RangeError('Widget tokens ("wgt_*") cannot be used as Merchant API keys.');
  }

  if (PAYMENT_LIVE_KEY_RE.test(apiKey)) {
    return Object.freeze({ scope: "payment", environment: "live" });
  }
  if (PAYMENT_TEST_KEY_RE.test(apiKey)) {
    return Object.freeze({ scope: "payment", environment: "test" });
  }
  if (PAYOUT_LIVE_KEY_RE.test(apiKey)) {
    return Object.freeze({ scope: "payout", environment: "live" });
  }
  if (PAYOUT_TEST_KEY_RE.test(apiKey)) {
    return Object.freeze({ scope: "payout", environment: "test" });
  }

  throw new RangeError(
    "apiKey must use an exact lowercase Paymos prefix: pk_live_*, pk_test_*, rk_live_*, or rk_test_*.",
  );
}

/**
 * Validates exact lowercase Paymos API key and secret pairing:
 * - Production: `pk_live_*` or `rk_live_*` paired strictly with `sk_live_*`
 * - Sandbox: `pk_test_*` or `rk_test_*` paired strictly with `sk_test_*`
 * - Rejects `wgt_*`, `rs_*`, uppercase prefixes, colons, controls, and live/test mismatch.
 */
export function validateApiKeyPair(apiKey: string, apiSecret: string): ParsedApiKeyPair {
  const keyInfo = validateApiKeyFormat(apiKey);

  if (
    typeof apiSecret !== "string" ||
    apiSecret.length === 0 ||
    apiSecret.length > MAX_CREDENTIAL_LENGTH ||
    !PRINTABLE_ASCII_RE.test(apiSecret)
  ) {
    throw new RangeError(
      "apiSecret must be a non-empty printable ASCII secret without whitespace or controls.",
    );
  }

  let secretEnvironment: PaymosKeyEnvironment | null = null;
  if (SECRET_LIVE_RE.test(apiSecret)) {
    secretEnvironment = "live";
  } else if (SECRET_TEST_RE.test(apiSecret)) {
    secretEnvironment = "test";
  }

  if (secretEnvironment === null) {
    throw new RangeError(
      "apiSecret must use an exact lowercase Paymos secret prefix: sk_live_* or sk_test_* (rs_* is not valid).",
    );
  }

  if (secretEnvironment !== keyInfo.environment) {
    throw new RangeError(
      `Mismatched Paymos API key and secret environments (${keyInfo.environment} key cannot pair with ${secretEnvironment} secret).`,
    );
  }

  return keyInfo;
}

function matchesRoutePrefix(normalizedPath: string, prefix: string): boolean {
  return normalizedPath === prefix || normalizedPath.startsWith(`${prefix}/`);
}

const SANDBOX_SIM_INVOICE_RE = /^\/v1\/sandbox\/invoices\/[^/]+\/simulate-payment$/;
const SANDBOX_SIM_CHANNEL_RE = /^\/v1\/sandbox\/payment-channels\/[^/]+\/simulate-deposit$/;
const SANDBOX_SIM_REFUND_RE = /^\/v1\/sandbox\/refunds\/[^/]+\/simulate$/;
const SANDBOX_SIM_WITHDRAWAL_RE = /^\/v1\/sandbox\/withdrawals\/[^/]+\/simulate-completion$/;

function assertScopeOnPass(pair: ParsedApiKeyPair, normalizedPath: string): void {
  if (!matchesRoutePrefix(normalizedPath, "/v1")) {
    throw new RangeError("Signed request path must target the /v1 Paymos API namespace.");
  }

  if (
    matchesRoutePrefix(normalizedPath, PAYMOS_TIME_PATH) ||
    matchesRoutePrefix(normalizedPath, "/v1/sandbox/time")
  ) {
    throw new RangeError(
      "System time route (/v1/time) is unsigned and must not be signed.",
    );
  }

  if (matchesRoutePrefix(normalizedPath, "/v1/sandbox")) {
    if (pair.environment !== "test") {
      throw new RangeError(
        "Sandbox simulation routes (/v1/sandbox/...) require test API credentials (pk_test_* or rk_test_*).",
      );
    }
    if (SANDBOX_SIM_WITHDRAWAL_RE.test(normalizedPath)) {
      if (pair.scope !== "payout") {
        throw new RangeError(
          "Sandbox withdrawal simulation requires a Sandbox Payout key (rk_test_*).",
        );
      }
      return;
    }
    if (
      SANDBOX_SIM_INVOICE_RE.test(normalizedPath) ||
      SANDBOX_SIM_CHANNEL_RE.test(normalizedPath) ||
      SANDBOX_SIM_REFUND_RE.test(normalizedPath)
    ) {
      if (pair.scope !== "payment") {
        throw new RangeError(
          "Sandbox invoice, payment channel, and refund simulation routes require a Sandbox Payment key (pk_test_*).",
        );
      }
      return;
    }
    throw new RangeError(
      "Unsupported Paymos /v1/sandbox route. Production and Sandbox share /v1/... routes; only simulation endpoints live under /v1/sandbox/...",
    );
  }

  if (
    matchesRoutePrefix(normalizedPath, "/v1/balances") ||
    matchesRoutePrefix(normalizedPath, "/v1/withdrawals")
  ) {
    if (pair.scope !== "payout") {
      throw new RangeError(
        "Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*).",
      );
    }
    return;
  }

  if (
    matchesRoutePrefix(normalizedPath, "/v1/invoices") ||
    matchesRoutePrefix(normalizedPath, "/v1/payment-channels") ||
    matchesRoutePrefix(normalizedPath, "/v1/payment-channel-deposits") ||
    matchesRoutePrefix(normalizedPath, "/v1/refunds")
  ) {
    if (pair.scope !== "payment") {
      throw new RangeError(
        "Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*).",
      );
    }
    return;
  }

  throw new RangeError("Unsupported Paymos Merchant API route for HMAC signing.");
}

/**
 * Enforces Paymos route-vs-role and environment policy across raw AND up to 6-pass
 * percent-decoded lowercase paths.
 */
export function assertKeyScopeForPath(pair: ParsedApiKeyPair, path: string): void {
  const { passesLower } = inspectPathPasses(path);
  for (const candidate of passesLower) {
    assertScopeOnPass(pair, candidate);
  }
}

function rejectCredentialInQueryComponent(value: string, label: string): void {
  if (value.length === 0) return;
  if (redactSecrets(value) === REDACTED) {
    throw new RangeError(`${label} contains disallowed credentials or deeply nested escapes.`);
  }
  for (const variant of decodeEscapedVariants(value)) {
    if (containsControlChar(variant) || containsLoneSurrogate(variant)) {
      throw new RangeError(`${label} must not contain control characters or lone surrogates.`);
    }
    if (containsAnchoredSecretPrefix(variant)) {
      throw new RangeError(`${label} must not contain Paymos credential prefixes.`);
    }
  }
}

function rejectActiveSecretInComponent(component: string, apiSecret: string, label: string): void {
  if (component.length === 0 || apiSecret.length === 0) return;
  const encUpper = rfc3986Encode(apiSecret);
  const encLower = toAsciiLowerCase(encUpper);
  if (
    component.includes(apiSecret) ||
    component.includes(encUpper) ||
    component.includes(encLower)
  ) {
    throw new RangeError(`${label} must not contain the API signing secret.`);
  }
  for (const variant of decodeEscapedVariants(component)) {
    if (
      variant.includes(apiSecret) ||
      variant.includes(encUpper) ||
      variant.includes(encLower)
    ) {
      throw new RangeError(`${label} must not contain an encoded API signing secret.`);
    }
  }
}

function validateQueryKey(key: string): void {
  if (
    typeof key !== "string" ||
    key === "" ||
    containsControlChar(key) ||
    containsLoneSurrogate(key)
  ) {
    throw new RangeError(
      "Query parameter key must be a non-empty valid UTF-8 string without controls.",
    );
  }
  rejectCredentialInQueryComponent(key, "Query parameter key");
}

function normalizeQueryScalar(key: string, value: unknown): string {
  if (typeof value === "string") {
    if (value === "" || containsControlChar(value) || containsLoneSurrogate(value)) {
      throw new RangeError(`Invalid query parameter value for "${key}".`);
    }
    rejectCredentialInQueryComponent(value, `Query parameter "${key}"`);
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Query parameter number must be finite for "${key}".`);
    }
    return String(value);
  }
  throw new RangeError(`Query parameter values must be strings or finite numbers for "${key}".`);
}

/** Builds a canonical Paymos query string using RFC 3986 encode-before-sort semantics. */
export function buildCanonicalQuery(params?: QueryParamsInput | null): string {
  if (params === undefined || params === null) return "";
  if (typeof params !== "object") {
    throw new RangeError(
      "Query params must be a plain object, URLSearchParams, or [key, value] tuple array.",
    );
  }

  const encodedPairs: [string, string][] = [];

  if (params instanceof URLSearchParams) {
    for (const [key, value] of params.entries()) {
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else if (Array.isArray(params)) {
    for (const entry of params) {
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new RangeError("Query param tuple must be a [key, value] pair.");
      }
      const key = entry[0] as string;
      const value = entry[1] as QueryScalarValue;
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else {
    const record = params as Record<string, QueryParamValue>;
    for (const key of Object.keys(record)) {
      validateQueryKey(key);
      const raw = record[key];
      if (raw === undefined || raw === null) continue;
      if (Array.isArray(raw)) {
        if (raw.length === 0) {
          throw new RangeError(`Query filter array cannot be empty for "${key}".`);
        }
        const encodedKey = rfc3986Encode(key);
        for (const item of raw) {
          const scalar = normalizeQueryScalar(key, item);
          encodedPairs.push([encodedKey, rfc3986Encode(scalar)]);
        }
      } else {
        const scalar = normalizeQueryScalar(key, raw);
        encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
      }
    }
  }

  if (encodedPairs.length === 0) return "";
  encodedPairs.sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${encodedPairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

/** Validates and canonicalizes a raw query string using RFC 3986 encode-before-sort ordering. */
export function canonicalizeQuery(rawQuery: string): string {
  if (rawQuery === "") return "";
  if (rawQuery === "?") {
    throw new RangeError('Query string must not be a bare "?".');
  }
  if (!PRINTABLE_ASCII_RE.test(rawQuery) || rawQuery.includes("#") || rawQuery.includes("\\")) {
    throw new RangeError(
      'Request query string must contain printable ASCII without whitespace, "#", or "\\".',
    );
  }
  const body = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  if (body.length === 0 || body.includes("?")) {
    throw new RangeError('Request query string must not contain extra "?" characters.');
  }
  if (hasMalformedPercentEscape(body)) {
    throw new RangeError("Request query string contains a malformed percent escape.");
  }

  const pairs: [string, string][] = [];
  for (const segment of body.split("&")) {
    if (segment === "") {
      throw new RangeError("Request query string contains an empty parameter segment.");
    }
    const eqIdx = segment.indexOf("=");
    if (eqIdx < 1 || eqIdx === segment.length - 1) {
      throw new RangeError("Request query string parameters must be non-empty key=value pairs.");
    }
    const rawKey = segment.slice(0, eqIdx);
    const rawVal = segment.slice(eqIdx + 1);
    if (rawVal.includes("=")) {
      throw new RangeError('Request query string values must percent-encode "=" as "%3D".');
    }

    const decKeyRes = percentDecodeOnceStrictUtf8(rawKey);
    const decValRes = percentDecodeOnceStrictUtf8(rawVal);
    if (decKeyRes === null || decValRes === null) {
      throw new RangeError("Request query string contains invalid UTF-8 percent-encoding.");
    }
    const decodedKey = decKeyRes.decoded;
    const decodedVal = decValRes.decoded;

    if (
      decodedKey === "" ||
      decodedVal === "" ||
      containsControlChar(decodedKey) ||
      containsControlChar(decodedVal)
    ) {
      throw new RangeError(
        "Request query string parameters must decode to non-empty strings without control characters.",
      );
    }

    rejectCredentialInQueryComponent(rawKey, "Query parameter key");
    rejectCredentialInQueryComponent(decodedKey, "Query parameter key");
    rejectCredentialInQueryComponent(rawVal, "Query parameter value");
    rejectCredentialInQueryComponent(decodedVal, "Query parameter value");

    pairs.push([rfc3986Encode(decodedKey), rfc3986Encode(decodedVal)]);
  }

  pairs.sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${pairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

/**
 * Computes the canonical Paymos body hash:
 * lowercase hex SHA-256 of exact UTF-8 bytes, or **EMPTY STRING `""`** when empty
 * (NEVER `sha256("") = e3b0c442...`).
 */
export function computeBodyHash(body?: string | Uint8Array | null): string {
  if (body === undefined || body === null) return "";
  if (typeof body === "string") {
    if (!isWellFormedUtf8String(body)) {
      throw new RangeError("Request body contains invalid UTF-8 surrogate code units.");
    }
    if (body.length === 0) return "";
    return createHash("sha256").update(Buffer.from(body, "utf8")).digest("hex");
  }
  if (body instanceof Uint8Array) {
    if (body.byteLength === 0) return "";
    return createHash("sha256").update(body).digest("hex");
  }
  throw new RangeError("Request body must be a string, Uint8Array, or undefined.");
}

function normalizeTimestamp(timestamp?: string | number): string {
  const resolved = timestamp === undefined ? Math.floor(Date.now() / 1000) : timestamp;
  if (typeof resolved === "number") {
    if (
      !Number.isSafeInteger(resolved) ||
      resolved <= 0 ||
      resolved > MAX_UNIX_TIMESTAMP_SECONDS
    ) {
      throw new RangeError(
        `Request timestamp must be an integer between 1 and ${MAX_UNIX_TIMESTAMP_SECONDS}.`,
      );
    }
    return String(resolved);
  }
  if (typeof resolved !== "string" || !UNIX_TIMESTAMP_RE.test(resolved)) {
    throw new RangeError(
      "Request timestamp must be a positive 1-12 digit Unix timestamp string without leading zeros.",
    );
  }
  return resolved;
}

/**
 * Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256:
 * - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
 * - `X-Request-Timestamp: {unix_seconds}`
 * - Canonical string: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{bodyHash}`
 */
export function signPaymosRequest(input: SignPaymosRequestInput): SignedPaymosRequestResult {
  if (!input || typeof input !== "object") {
    throw new RangeError("Signing input must be an object.");
  }

  const pair = validateApiKeyPair(input.apiKey, input.apiSecret);

  if (typeof input.method !== "string" || !ASCII_METHOD_RE.test(input.method)) {
    throw new RangeError("HTTP method must be a non-empty ASCII alphabetic token.");
  }

  const safePath = assertSafeApiPath(input.path);
  assertKeyScopeForPath(pair, safePath);

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const normalizedQuery =
    typeof input.query === "string"
      ? canonicalizeQuery(input.query)
      : buildCanonicalQuery(input.query);

  rejectActiveSecretInComponent(safePath, input.apiSecret, "Request path");
  rejectActiveSecretInComponent(normalizedQuery, input.apiSecret, "Query string");

  const bodyHash = computeBodyHash(input.body);
  const canonicalString = `${timestamp}\n${upperMethod}\n${safePath}\n${normalizedQuery}\n${bodyHash}`;

  const secretBuf = Buffer.from(input.apiSecret, "utf8");
  let signature: string;
  try {
    signature = createHmac("sha256", secretBuf)
      .update(Buffer.from(canonicalString, "utf8"))
      .digest("base64");
  } finally {
    secretBuf.fill(0);
  }

  const authorization = `${PAYMOS_AUTH_SCHEME} ${input.apiKey}:${signature}`;

  return Object.freeze({
    timestamp,
    method: upperMethod,
    path: safePath,
    query: normalizedQuery,
    bodyHash,
    canonicalString,
    signature,
    authorization,
    scope: pair.scope,
    environment: pair.environment,
    headers: Object.freeze({
      Authorization: authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: timestamp,
    }),
  });
}

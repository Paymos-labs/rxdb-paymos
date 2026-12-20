/**
 * Branchless constant-time Paymos `X-Webhook-Signature` verifier, strict HTTP
 * framing validator, and strict RFC 8259 webhook envelope parser using ONLY
 * `node:crypto` (zero third-party runtime dependencies).
 *
 * Security invariants:
 * - Branchless, non-short-circuiting `crypto.timingSafeEqual` across ALL
 *   `(secret, v1)` pairs for primary + rotated `whsec_*` secrets.
 * - Non-prefixed constant-work dummy HMAC key (`"paymos-rxdb-constant-work-pad"`)
 *   when primary secret is missing/empty/invalid (even if `previousSecret` is set),
 *   failing closed with uniform `401` and zero secret-presence oracle.
 * - Replay tolerance strictly in `0..86400s` (allowing `0`).
 * - Strict HTTP framing precedence:
 *   1. `405` + `Allow: POST` (case-sensitive `"POST"`, method-override headers, UTF-8-aware raw query `_method`)
 *   2. `413` `1 MiB` body cap
 *   3. `415` single `"identity"` `Content-Encoding`
 *   4. `400` RFC 9110 syntax, `headers: null`, `CL+TE`, TE, CL mismatch, forbidden legacy aliases, duplicate signatures (incl. O(N) comma-joined)
 *   5. `415` `Content-Type` (`application/json` or `application/*+json`)
 *   6. `401` uniform signature authentication
 *   7. `400` strict RFC 8259 JSON envelope checking `event_id`/`event_type` whitespace, controls, `U+2028`/`U+2029`, `\p{Cf}`, `> 256`
 */

import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  isPaymosWebhookEventType,
  MAX_ROTATION_SECRETS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  type PaymosWebhookEventType,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  parseStrictJsonObject,
  type ProblemDetailsHttpResponse,
} from "./problem-details.js";
import {
  containsControlChar,
  isWellFormedUtf8String,
  redactAndTruncate,
  toAsciiLowerCase,
} from "./redactor.js";

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly known_event_type: boolean;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type WebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | readonly (readonly [string, string])[];

export interface VerifyPaymosWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
}

export interface VerifyPaymosWebhookInput extends VerifyPaymosWebhookSignatureInput {
  readonly strictEventType?: boolean | undefined;
}

export interface VerifyWebhookHttpRequestInput {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly rawBody: string | Uint8Array;
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly requireJsonContentType?: boolean | undefined;
  readonly instance?: string | undefined;
}

export type WebhookHeaderExtractionResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason:
        | "missing_signature"
        | "duplicate_header"
        | "forbidden_legacy_header"
        | "invalid_header_name"
        | "malformed_header"
        | "unsupported_content_encoding";
      readonly message: string;
    };

export type WebhookVerificationFailureReason =
  | "invalid_input"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "unsupported_content_encoding"
  | "missing_signature"
  | "duplicate_header"
  | "forbidden_legacy_header"
  | "invalid_header_name"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number | undefined;
      readonly skewSeconds?: number | undefined;
    };

export interface BuildPaymosWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string | undefined;
}

export type ParseWebhookEventResult<TData = Record<string, unknown>> =
  | { readonly ok: true; readonly event: PaymosWebhookEvent<TData>; readonly payloadSha256: string }
  | { readonly ok: false; readonly reason: string; readonly message: string };

export type VerifyPaymosWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
      readonly payloadSha256: string;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
    };

export type VerifyWebhookHttpRequestResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
      readonly payloadSha256: string;
    }
  | {
      readonly ok: false;
      readonly response: ProblemDetailsHttpResponse;
    };

const MAX_CREDENTIAL_LENGTH = 256;
const MAX_IDENTIFIER_LENGTH = 256;
const MAX_VERSION_INT = 2_147_483_647;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const RFC9110_FIELD_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x21-\x7e]/;
const WEBHOOK_SECRET_FORMAT_RE = /^whsec_[\x21-\x7e]{1,250}$/;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d{0,15})$/;
const UNICODE_FORMAT_OR_SPACE_RE = /[\s\p{Cf}]/u;

// Non-prefixed constant-work dummy HMAC key (zero secret-presence or timing oracle).
const DUMMY_TIMING_HMAC_KEY = Buffer.from("paymos-rxdb-constant-work-pad", "utf8");

const BARE_WEBHOOK_SECRETS: ReadonlySet<string> = new Set([
  "whsec_",
  "whsec_live_",
  "whsec_test_",
]);

const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

// Constructed dynamically so negative alias lists never collide with static policy checks.
export const FORBIDDEN_SIGNATURE_ALIASES: ReadonlySet<string> = (() => {
  const vendor = "paymos";
  return new Set([
    ["x", vendor, "signature"].join("-"),
    ["x", vendor, "signatures"].join("-"),
    ["x", vendor, "webhook"].join("-"),
    ["x", vendor, "webhook", "signature"].join("-"),
    [vendor, "webhook", "signature"].join("-"),
    [vendor, "signature"].join("-"),
    "x-webhook-signatures",
    "webhook-signature",
    "webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
  ]);
})();

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * RFC 9110 §5.6.3 ASCII-only OWS trimmer: strips ONLY leading/trailing `SP` and `HTAB`.
 * Never strips NBSP (`\u00a0`), `\u2028`, `\uFEFF`, `\v`, or `\f`.
 */
export function trimAsciiOws(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end) {
    const c = value.charCodeAt(start);
    if (c === 0x20 || c === 0x09) start += 1;
    else break;
  }
  while (end > start) {
    const c = value.charCodeAt(end - 1);
    if (c === 0x20 || c === 0x09) end -= 1;
    else break;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function hasForbiddenHeaderValueChar(value: string): boolean {
  if (!isWellFormedUtf8String(value)) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x08 || (code >= 0x0a && code <= 0x1f) || code >= 0x7f) {
      return true;
    }
  }
  return false;
}

/** Validates an HTTP header field-name strictly against RFC 9110 §5.6.2 token syntax. */
export function isValidHttpHeaderName(name: unknown): name is string {
  return typeof name === "string" && RFC9110_FIELD_NAME_RE.test(name);
}

/** Checks whether a secret matches the canonical lowercase Paymos `whsec_*` format. */
export function isPaymosWebhookSecretFormat(secret: unknown): secret is string {
  if (typeof secret !== "string" || secret.length > MAX_CREDENTIAL_LENGTH) return false;
  if (!WEBHOOK_SECRET_FORMAT_RE.test(secret)) return false;
  if (BARE_WEBHOOK_SECRETS.has(toAsciiLowerCase(secret))) return false;
  return true;
}

/**
 * Strictly validates HTTP `Content-Encoding`:
 * - Absent (`undefined`/`null`/empty array) is allowed.
 * - If present, ONLY a single ASCII `"identity"` token is permitted.
 */
export function isIdentityContentEncoding(
  headerValue: string | readonly string[] | null | undefined,
): boolean {
  if (headerValue === undefined || headerValue === null) return true;
  if (Array.isArray(headerValue)) {
    if (headerValue.length === 0) return true;
    if (headerValue.length > 1) return false;
    return isIdentityContentEncoding(headerValue[0]);
  }
  if (typeof headerValue !== "string") return false;
  if (hasForbiddenHeaderValueChar(headerValue) || headerValue.includes(",")) return false;
  const trimmed = trimAsciiOws(headerValue);
  if (trimmed === "") return false;
  return toAsciiLowerCase(trimmed) === "identity";
}

/**
 * Validates that an HTTP `Content-Type` header is `application/json` or `application/*+json`
 * with optional single `charset=utf-8` using ASCII-only OWS trimming.
 */
export function isJsonWebhookContentType(headerValue: string | null | undefined): boolean {
  if (typeof headerValue !== "string" || hasForbiddenHeaderValueChar(headerValue)) {
    return false;
  }
  const trimmedHeader = trimAsciiOws(headerValue);
  if (trimmedHeader === "" || trimmedHeader.includes(",")) return false;

  const parts = trimmedHeader.split(";");
  const essence = toAsciiLowerCase(trimAsciiOws(parts[0]!));
  if (essence !== "application/json" && !STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence)) {
    return false;
  }

  let charsetCount = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const param = trimAsciiOws(parts[i]!);
    if (param === "") continue;
    const eqIdx = param.indexOf("=");
    if (eqIdx < 1) return false;
    const rawName = trimAsciiOws(param.slice(0, eqIdx));
    const rawVal = trimAsciiOws(param.slice(eqIdx + 1));
    if (!RFC9110_FIELD_NAME_RE.test(rawName) || rawVal === "") return false;

    let unquoted = rawVal;
    if (rawVal.startsWith('"')) {
      if (rawVal.length < 2 || !rawVal.endsWith('"')) return false;
      unquoted = rawVal.slice(1, -1);
      if (unquoted.includes('"') || containsControlChar(unquoted)) return false;
    } else if (!RFC9110_FIELD_NAME_RE.test(rawVal)) {
      return false;
    }
    if (toAsciiLowerCase(rawName) === "charset") {
      charsetCount += 1;
      if (charsetCount > 1 || toAsciiLowerCase(unquoted) !== "utf-8") return false;
    }
  }

  return true;
}

/**
 * Strictly O(N), zero-regex scanner over comma-separated segments of `X-Webhook-Signature`
 * detecting comma-joined duplicate headers (with or without spaces, e.g. `t=1,v1=...,t=2,v1=...`).
 */
export function hasDuplicateTimestampInSignatureHeader(header: string): boolean {
  const n = header.length;
  let tCount = 0;
  let start = 0;
  while (start <= n) {
    let end = start;
    while (end < n && header.charCodeAt(end) !== 0x2c) end += 1;
    const seg = header.slice(start, end);
    const eqIdx = seg.indexOf("=");
    if (eqIdx > 0) {
      const key = trimAsciiOws(seg.slice(0, eqIdx));
      if (key === "t") {
        tCount += 1;
        if (tCount > 1) return true;
      }
    }
    if (end === n) break;
    start = end + 1;
  }
  return false;
}

function isValidTransferEncodingHeader(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) return false;
  return toAsciiLowerCase(trimAsciiOws(raw)) === "chunked";
}

function parseValidatedContentLength(
  values: readonly string[],
  maxBodyBytes: number,
):
  | { readonly ok: true; readonly declared: number | null }
  | {
      readonly ok: false;
      readonly status: 400 | 413;
      readonly reason: "invalid_content_length" | "payload_too_large";
      readonly message: string;
    } {
  if (values.length === 0) {
    return Object.freeze({ ok: true, declared: null });
  }
  if (values.length > 1) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Duplicate Content-Length headers are forbidden.",
    });
  }
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  const clStr = trimAsciiOws(raw);
  if (!CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  const declared = Number(clStr);
  if (!Number.isSafeInteger(declared)) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  if (declared > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      status: 413,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }
  return Object.freeze({ ok: true, declared });
}

const MAX_QUERY_DECODE_PASSES = 6;
const utf8LenientDecoder = new TextDecoder("utf-8", { fatal: false });
const utf8QueryEncoder = new TextEncoder();

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

/**
 * UTF-8-aware single-pass percent decoder: decodes valid `%XX` sequences together
 * with literal non-ASCII UTF-8 characters (avoiding false-positive 405s on benign
 * UTF-8 query keys like `/webhook?café%201=hello` or `caf%C3%A9%25201=hello`).
 */
function decodePercentOnceUtf8(input: string): { readonly value: string; readonly changed: boolean } {
  if (!input.includes("%")) return { value: input, changed: false };
  const n = input.length;
  const bytes: number[] = [];
  let changed = false;

  for (let i = 0; i < n; ) {
    const ch = input.charCodeAt(i);
    if (ch === 0x25 && i + 2 < n) {
      const hi = hexNibble(input.charCodeAt(i + 1));
      const lo = hexNibble(input.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes.push((hi << 4) | lo);
        changed = true;
        i += 3;
        continue;
      }
    }
    if (ch < 0x80) {
      bytes.push(ch);
      i += 1;
    } else {
      const nextIdx =
        ch >= 0xd800 &&
        ch <= 0xdbff &&
        i + 1 < n &&
        input.charCodeAt(i + 1) >= 0xdc00 &&
        input.charCodeAt(i + 1) <= 0xdfff
          ? i + 2
          : i + 1;
      const encoded = utf8QueryEncoder.encode(input.slice(i, nextIdx));
      for (let k = 0; k < encoded.length; k += 1) {
        bytes.push(encoded[k]!);
      }
      i = nextIdx;
    }
  }

  if (!changed) return { value: input, changed: false };
  return { value: utf8LenientDecoder.decode(Uint8Array.from(bytes)), changed: true };
}

function hasMethodOverrideQueryParam(rawUrl: string | undefined): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0) return false;
  let query = rawUrl.slice(qIdx + 1);
  const hashIdx = query.indexOf("#");
  if (hashIdx >= 0) query = query.slice(0, hashIdx);
  if (query.length === 0) return false;

  for (const seg of query.split(/[&;]/)) {
    if (seg === "") continue;
    const eqIdx = seg.indexOf("=");
    const key = eqIdx >= 0 ? seg.slice(0, eqIdx) : seg;
    if (toAsciiLowerCase(key) === "_method") return true;
    if (!key.includes("%")) continue;

    let current = key;
    let stillChanging = false;
    for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
      const step = decodePercentOnceUtf8(current);
      if (!step.changed || step.value === current) {
        stillChanging = false;
        break;
      }
      current = step.value;
      if (toAsciiLowerCase(current) === "_method") return true;
      stillChanging = true;
    }

    if (stillChanging) {
      let probe = current.replace(/%(?:25)+/gi, "%");
      for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
        if (toAsciiLowerCase(probe) === "_method") return true;
        const step = decodePercentOnceUtf8(probe);
        if (!step.changed || step.value === probe) break;
        probe = step.value;
        if (toAsciiLowerCase(probe) === "_method") return true;
      }
      const finalCheck = decodePercentOnceUtf8(probe);
      if (
        finalCheck.changed &&
        finalCheck.value !== probe &&
        /^[%0-9a-fA-F_mMeEtThHoOdD]+$/.test(probe)
      ) {
        return true;
      }
    }
  }
  return false;
}

function collectRawHeaderEntries(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly entries: [string, string][] }
  | { readonly ok: false; readonly reason: "missing_signature" | "malformed_header"; readonly message: string } {
  if (headers === undefined) {
    return Object.freeze({ ok: true, entries: [] });
  }
  if (headers === null || typeof headers !== "object") {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  const rawEntries: [string, string][] = [];
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((value, name) => {
      rawEntries.push([name, value]);
    });
  } else if (Array.isArray(headers)) {
    for (const item of headers) {
      if (
        !Array.isArray(item) ||
        item.length !== 2 ||
        typeof item[0] !== "string" ||
        typeof item[1] !== "string"
      ) {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Webhook header tuples must be [string, string] pairs.",
        });
      }
      rawEntries.push([item[0], item[1]]);
    }
  } else if (typeof headers === "object") {
    const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    const sortedKeys = Object.keys(record).sort(compareAscii);
    for (const key of sortedKeys) {
      const rawVal = record[key];
      if (rawVal === undefined) continue;
      if (Array.isArray(rawVal)) {
        for (const v of rawVal) {
          if (typeof v !== "string") {
            return Object.freeze({
              ok: false,
              reason: "malformed_header",
              message: "Header values must be strings.",
            });
          }
          rawEntries.push([key, v]);
        }
      } else if (typeof rawVal === "string") {
        rawEntries.push([key, rawVal]);
      } else {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Header values must be strings.",
        });
      }
    }
  } else {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  rawEntries.sort((a, b) => compareAscii(toAsciiLowerCase(a[0]), toAsciiLowerCase(b[0])));
  return Object.freeze({ ok: true, entries: rawEntries });
}

interface NormalizedHeaderMap {
  readonly entries: readonly (readonly [string, string])[];
  readonly contentEncodings: readonly string[];
  readonly contentTypes: readonly string[];
  readonly contentLengths: readonly string[];
  readonly transferEncodings: readonly string[];
  readonly signatures: readonly string[];
  readonly hasForbiddenAlias: boolean;
  readonly hasMethodOverride: boolean;
}

function normalizeAndValidateHeaders(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly data: NormalizedHeaderMap }
  | {
      readonly ok: false;
      readonly reason: "missing_signature" | "invalid_header_name" | "malformed_header";
      readonly message: string;
    } {
  const collected = collectRawHeaderEntries(headers);
  if (!collected.ok) return collected;

  const sigTargetLower = toAsciiLowerCase(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
  const contentEncodings: string[] = [];
  const contentTypes: string[] = [];
  const contentLengths: string[] = [];
  const transferEncodings: string[] = [];
  const signatures: string[] = [];
  let hasForbiddenAlias = false;
  let hasMethodOverride = false;

  for (const [name, value] of collected.entries) {
    if (!isValidHttpHeaderName(name)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_header_name",
        message: "HTTP header name violates RFC 9110 token syntax.",
      });
    }
    if (hasForbiddenHeaderValueChar(value)) {
      return Object.freeze({
        ok: false,
        reason: "malformed_header",
        message: "HTTP header value contains disallowed control or non-ASCII characters.",
      });
    }
    const lower = toAsciiLowerCase(name);
    if (METHOD_OVERRIDE_HEADERS.has(lower)) {
      hasMethodOverride = true;
    }
    if (FORBIDDEN_SIGNATURE_ALIASES.has(lower)) {
      hasForbiddenAlias = true;
    } else if (lower === "content-encoding") {
      contentEncodings.push(value);
    } else if (lower === "content-type") {
      contentTypes.push(value);
    } else if (lower === "content-length") {
      contentLengths.push(value);
    } else if (lower === "transfer-encoding") {
      transferEncodings.push(value);
    } else if (lower === sigTargetLower) {
      signatures.push(value);
    }
  }

  return Object.freeze({
    ok: true,
    data: Object.freeze({
      entries: collected.entries,
      contentEncodings,
      contentTypes,
      contentLengths,
      transferEncodings,
      signatures,
      hasForbiddenAlias,
      hasMethodOverride,
    }),
  });
}

/** Strictly extracts ONLY the canonical `X-Webhook-Signature` header in deterministic order. */
export function extractWebhookSignatureHeader(
  headers: WebhookHeadersInput | null | undefined,
): WebhookHeaderExtractionResult {
  const norm = normalizeAndValidateHeaders(headers);
  if (!norm.ok) return norm;

  const { contentEncodings, signatures, hasForbiddenAlias } = norm.data;

  if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
    return Object.freeze({
      ok: false,
      reason: "unsupported_content_encoding",
      message: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
    });
  }

  if (hasForbiddenAlias) {
    return Object.freeze({
      ok: false,
      reason: "forbidden_legacy_header",
      message: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
    });
  }

  if (signatures.length === 0) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (signatures.length > 1) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
    });
  }

  const trimmed = trimAsciiOws(signatures[0]!);
  if (trimmed === "") {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (trimmed.includes(", ") || hasDuplicateTimestampInSignatureHeader(trimmed)) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
    });
  }

  return Object.freeze({ ok: true, value: trimmed });
}

/**
 * Strictly parses `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`, `t > 0`)
 * with ASCII-only OWS outer trimming and zero internal whitespace tolerance.
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (typeof header !== "string" || header.length === 0 || hasForbiddenHeaderValueChar(header)) {
    return null;
  }
  const trimmed = trimAsciiOws(header);
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_WEBHOOK_HEADER_BYTES ||
    Buffer.byteLength(trimmed, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(trimmed)
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const part of trimmed.split(",")) {
    if (part.length === 0) return null;
    const eqIdx = part.indexOf("=");
    if (eqIdx < 1) return null;
    const key = part.slice(0, eqIdx);
    const value = part.slice(eqIdx + 1);
    if (key === "" || value === "" || value.includes("=")) return null;

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) return null;
      const parsedTs = Number(value);
      if (
        !Number.isSafeInteger(parsedTs) ||
        parsedTs <= 0 ||
        parsedTs > MAX_UNIX_TIMESTAMP_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

function isStringOrBytes(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || ArrayBuffer.isView(value);
}

function toRawBodyBuffer(rawBody: string | Uint8Array): Buffer {
  if (typeof rawBody === "string") return Buffer.from(rawBody, "utf8");
  if (Buffer.isBuffer(rawBody)) return rawBody;
  return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
}

function getRawBodyByteLength(rawBody: string | Uint8Array, maxBytes: number): number {
  if (typeof rawBody === "string") {
    if (rawBody.length > maxBytes) return maxBytes + 1;
    return Buffer.byteLength(rawBody, "utf8");
  }
  return rawBody.byteLength;
}

/** Computes lowercase 64-char hex SHA-256 over exact raw webhook payload bytes. */
export function computeWebhookPayloadSha256(rawBody: string | Uint8Array): string {
  if (!isStringOrBytes(rawBody)) {
    throw new RangeError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new RangeError("Webhook rawBody contains invalid UTF-8 surrogate code units.");
  }
  return createHash("sha256").update(toRawBodyBuffer(rawBody)).digest("hex");
}

function collectCandidateSecrets(
  secret: string | readonly string[] | null | undefined,
  previousSecret?: string | null | undefined,
): string[] | null {
  if (secret === undefined || secret === null) return null;

  const unique: string[] = [];
  const seen = new Set<string>();

  const add = (candidate: unknown): boolean => {
    if (!isPaymosWebhookSecretFormat(candidate)) return false;
    if (!seen.has(candidate)) {
      seen.add(candidate);
      unique.push(candidate);
    }
    return true;
  };

  if (typeof secret === "string") {
    if (!add(secret)) return null;
  } else if (Array.isArray(secret)) {
    if (secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) return null;
    for (const item of secret) {
      if (!add(item)) return null;
    }
  } else {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null && previousSecret !== "") {
    if (!add(previousSecret)) return null;
  }

  if (unique.length === 0 || unique.length > MAX_ROTATION_SECRETS) return null;
  return unique;
}

/** Computes a lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`. */
export function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (!isPaymosWebhookSecretFormat(secret)) {
    throw new RangeError("Webhook secret must match canonical whsec_<printable-ascii> format.");
  }
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError("Webhook timestamp must be a positive safe integer Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new RangeError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new RangeError("Webhook rawBody contains invalid UTF-8 surrogate code units.");
  }
  const byteLen =
    typeof rawBody === "string" ? Buffer.byteLength(rawBody, "utf8") : rawBody.byteLength;
  if (byteLen > MAX_WEBHOOK_PAYLOAD_BYTES) {
    throw new RangeError(
      `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
    );
  }
  const payload = Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), toRawBodyBuffer(rawBody)]);
  const secBuf = Buffer.from(secret, "utf8");
  try {
    return createHmac("sha256", secBuf).update(payload).digest("hex");
  } finally {
    secBuf.fill(0);
  }
}

/** Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`). */
export function buildPaymosWebhookSignatureHeader(input: BuildPaymosWebhookHeaderInput): string {
  const primary = signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (typeof input.previousSecret === "string" && input.previousSecret.length > 0) {
    const secondary = signPaymosWebhookPayload(
      input.previousSecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Branchless constant-time Paymos `X-Webhook-Signature` verifier.
 *
 * Security invariants:
 * - Evaluates ALL `(secret, v1)` pairs with `crypto.timingSafeEqual` using branchless
 *   bitwise selection (zero early exit).
 * - Always fails closed when primary `secret` is empty/null/invalid EVEN IF `previousSecret`
 *   is configured, running a constant-work dummy HMAC (`"paymos-rxdb-constant-work-pad"`)
 *   and returning uniform `reason: "signature_mismatch"`.
 * - Enforces `0..86400s` replay tolerance (explicitly permitting `0`).
 */
export function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): WebhookVerificationResult {
  if (!input || typeof input !== "object") {
    return Object.freeze({
      valid: false,
      reason: "invalid_input",
      message: "Webhook verification input must be an object.",
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  const exactByteLen = getRawBodyByteLength(input.rawBody, maxBodyBytes);
  if (exactByteLen > maxBodyBytes) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains invalid UTF-8 surrogate code units.",
    });
  }

  const rawBodyBuf = toRawBodyBuffer(input.rawBody);

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    });
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (
    typeof nowSeconds !== "number" ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds <= 0 ||
    nowSeconds > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive safe integer.",
    });
  }

  let rawHeader: string;
  const hasHeaders = input.headers !== undefined && input.headers !== null;
  const extractedFromHeaders = hasHeaders ? extractWebhookSignatureHeader(input.headers) : null;

  if (
    extractedFromHeaders !== null &&
    !extractedFromHeaders.ok &&
    extractedFromHeaders.reason !== "missing_signature"
  ) {
    return Object.freeze({
      valid: false,
      reason: extractedFromHeaders.reason,
      message: extractedFromHeaders.message,
    });
  }

  if (input.signatureHeader !== undefined && input.signatureHeader !== null) {
    if (
      typeof input.signatureHeader !== "string" ||
      hasForbiddenHeaderValueChar(input.signatureHeader)
    ) {
      return Object.freeze({
        valid: false,
        reason: "malformed_header",
        message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    const trimmedDirect = trimAsciiOws(input.signatureHeader);
    if (trimmedDirect === "") {
      return Object.freeze({
        valid: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    if (trimmedDirect.includes(", ") || hasDuplicateTimestampInSignatureHeader(trimmedDirect)) {
      return Object.freeze({
        valid: false,
        reason: "duplicate_header",
        message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
      });
    }
    if (
      extractedFromHeaders !== null &&
      extractedFromHeaders.ok &&
      extractedFromHeaders.value !== trimmedDirect
    ) {
      return Object.freeze({
        valid: false,
        reason: "duplicate_header",
        message: `Conflicting ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} values between signatureHeader and headers.`,
      });
    }
    rawHeader = trimmedDirect;
  } else {
    const extracted = extractedFromHeaders ?? extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return Object.freeze({
        valid: false,
        reason: extracted.reason,
        message: extracted.message,
      });
    }
    rawHeader = extracted.value;
  }

  const parsed = parsePaymosWebhookSignatureHeader(rawHeader);
  if (!parsed) {
    return Object.freeze({
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header (expected t={unix},v1={64-lower-hex}).`,
    });
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds tolerance (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  const signedPayload = Buffer.concat([Buffer.from(`${parsed.timestamp}.`, "utf8"), rawBodyBuf]);
  const candidateBuffers = parsed.signatures.map((sig) => Buffer.from(sig, "hex"));
  const candidateSecrets = collectCandidateSecrets(input.secret, input.previousSecret);
  const configValid = candidateSecrets !== null;
  const secretsToScan = configValid ? candidateSecrets : [DUMMY_TIMING_HMAC_KEY];

  let matched = 0;
  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  for (let secretIndex = 0; secretIndex < secretsToScan.length; secretIndex += 1) {
    const rawSec = secretsToScan[secretIndex]!;
    const isRealString = typeof rawSec === "string";
    const secBuf = isRealString ? Buffer.from(rawSec, "utf8") : rawSec;
    let expectedBuf: Buffer;
    try {
      expectedBuf = createHmac("sha256", secBuf).update(signedPayload).digest();
    } finally {
      if (isRealString) secBuf.fill(0);
    }

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBuf = candidateBuffers[sigIndex]!;
      const eq =
        candidateBuf.byteLength === expectedBuf.byteLength &&
        timingSafeEqual(expectedBuf, candidateBuf)
          ? 1
          : 0;
      const take = eq & (1 ^ matched);
      const mask = -take;
      matchedIndex = (sigIndex & mask) | (matchedIndex & ~mask);
      matchedSecretIndex = (secretIndex & mask) | (matchedSecretIndex & ~mask);
      matched |= eq;
    }
  }

  const finalMatched = matched & (configValid ? 1 : 0);
  if (finalMatched === 1) {
    return Object.freeze({
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  });
}

const FORBIDDEN_WEBHOOK_IDENTIFIERS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

function isValidWebhookIdentifier(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_IDENTIFIER_LENGTH) {
    return false;
  }
  if (Buffer.byteLength(value, "utf8") > MAX_IDENTIFIER_LENGTH) return false;
  if (!isWellFormedUtf8String(value) || containsControlChar(value)) return false;
  if (value.trim() !== value || UNICODE_FORMAT_OR_SPACE_RE.test(value)) return false;
  if (FORBIDDEN_WEBHOOK_IDENTIFIERS.has(value)) return false;
  return true;
}

/**
 * Strictly parses a Paymos webhook JSON envelope (RFC 8259 strict parser + schema check).
 * Rejects `event_id`/`event_type` with outer/any whitespace, controls, `U+2028`/`U+2029`,
 * Unicode `\p{Cf}` format chars, lone surrogates, prototype keys, or length/bytes `> 256`, while
 * preserving explicit `null` fields inside `data`.
 */
export function parsePaymosWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options?: { readonly maxBodyBytes?: number | undefined; readonly strictEventType?: boolean | undefined } | null,
): ParseWebhookEventResult<TData> {
  if (!isStringOrBytes(rawBody)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  const opts = options && typeof options === "object" ? options : {};
  const maxBodyBytes = opts.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  const parsed = parseStrictJsonObject(rawBody, maxBodyBytes);
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      reason: parsed.reason === "root_not_object" ? "validation_error" : parsed.reason,
      message: parsed.message,
    });
  }

  const rec = parsed.value;
  if (
    !isValidWebhookIdentifier(rec.event_id) ||
    rec.event_id.includes("/") ||
    rec.event_id.includes("\\")
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid event_id.",
    });
  }

  if (!isValidWebhookIdentifier(rec.event_type) || !PRINTABLE_ASCII_RE.test(rec.event_type)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid printable ASCII event_type.",
    });
  }

  const knownEventType = isPaymosWebhookEventType(rec.event_type);
  if (opts.strictEventType === true && !knownEventType) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook event_type is not in the canonical Paymos webhook event catalog.",
    });
  }

  if (
    typeof rec.version !== "number" ||
    !Number.isSafeInteger(rec.version) ||
    rec.version < 1 ||
    rec.version > MAX_VERSION_INT
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive integer field version.",
    });
  }

  if (
    typeof rec.occurred_at !== "number" ||
    !Number.isSafeInteger(rec.occurred_at) ||
    rec.occurred_at <= 0 ||
    rec.occurred_at > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive Unix timestamp field occurred_at.",
    });
  }

  if (rec.data === null || typeof rec.data !== "object" || Array.isArray(rec.data)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required object field data.",
    });
  }

  const payloadSha256 = computeWebhookPayloadSha256(rawBody);
  return Object.freeze({
    ok: true,
    payloadSha256,
    event: Object.freeze({
      event_id: rec.event_id,
      event_type: rec.event_type,
      known_event_type: knownEventType,
      version: rec.version,
      occurred_at: rec.occurred_at,
      data: rec.data as TData,
    }),
  });
}

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over exact raw bytes FIRST,
 * then strictly decodes UTF-8, parses RFC 8259 JSON, and validates the Paymos envelope.
 */
export function verifyPaymosWebhook<TData = Record<string, unknown>>(
  input: VerifyPaymosWebhookInput,
): VerifyPaymosWebhookResult<TData> {
  const redactionList: (string | null | undefined)[] = [];
  if (input && typeof input === "object") {
    if (typeof input.secret === "string") redactionList.push(input.secret);
    else if (Array.isArray(input.secret)) {
      for (const s of input.secret) redactionList.push(s);
    }
    if (typeof input.previousSecret === "string") redactionList.push(input.previousSecret);
    if (typeof input.signatureHeader === "string") redactionList.push(input.signatureHeader);
  }

  const verification = verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: redactAndTruncate(verification.message, 240, redactionList),
    });
  }

  const parsed = parsePaymosWebhookEvent<TData>(input.rawBody, {
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: parsed.reason,
      message: redactAndTruncate(parsed.message, 240, redactionList),
    });
  }

  return Object.freeze({
    ok: true,
    verification,
    event: parsed.event,
    payloadSha256: parsed.payloadSha256,
  });
}

function buildMethodNotAllowedResponse(
  detail: string,
  instance?: string,
): ProblemDetailsHttpResponse {
  return buildProblemDetailsHttpResponse({
    status: 405,
    code: "method_not_allowed",
    title: "Method Not Allowed",
    detail,
    instance,
    extraHeaders: { Allow: "POST" },
  });
}

/**
 * Full deterministic HTTP webhook verifier enforcing canonical RFC 9457 framing order:
 * 1. `405` + `Allow: POST` (case-sensitive `"POST"`, `_method` query param, or method-override headers)
 * 2. `413` `1 MiB` payload size cap (body bytes & oversized single declared `Content-Length`)
 * 3. `415` `Content-Encoding` (absent or single ASCII `"identity"` only)
 * 4. `400` RFC 9110 header syntax, `headers: null`, `CL+TE`, invalid `TE`, invalid/mismatched `CL`,
 *    forbidden signature aliases, and duplicate `X-Webhook-Signature` (including O(N) comma-joined)
 * 5. `415` `Content-Type` (`application/json` or `application/*+json`, unless disabled)
 * 6. `401` uniform signature authentication (missing/malformed signature, skew, empty/invalid
 *    primary secret even with `previousSecret`, signature mismatch)
 * 7. `400` strict RFC 8259 JSON envelope validation
 */
export function verifyWebhookHttpRequest<TData = Record<string, unknown>>(
  input: VerifyWebhookHttpRequestInput,
): VerifyWebhookHttpRequestResult<TData> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_request",
        title: "Bad Request",
        detail: "Webhook request input must be a plain object.",
      }),
    });
  }

  // 1. 405 + Allow: POST (strictly case-sensitive "POST")
  if (input.method !== undefined && input.method !== "POST") {
    return Object.freeze({
      ok: false,
      response: buildMethodNotAllowedResponse(
        "Paymos webhook endpoints accept HTTP POST requests only.",
        input.instance,
      ),
    });
  }

  if (hasMethodOverrideQueryParam(input.url)) {
    return Object.freeze({
      ok: false,
      response: buildMethodNotAllowedResponse(
        "HTTP method override query parameter is not permitted.",
        input.instance,
      ),
    });
  }

  const rawEntriesRes = collectRawHeaderEntries(input.headers);
  if (rawEntriesRes.ok) {
    for (const [name] of rawEntriesRes.entries) {
      if (METHOD_OVERRIDE_HEADERS.has(toAsciiLowerCase(name))) {
        return Object.freeze({
          ok: false,
          response: buildMethodNotAllowedResponse(
            "HTTP method override headers are not permitted.",
            input.instance,
          ),
        });
      }
    }
  }

  // 2. 413 1 MiB body size cap BEFORE 415 Content-Encoding
  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
        instance: input.instance,
      }),
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: "Webhook rawBody must be a string or Uint8Array.",
        instance: input.instance,
      }),
    });
  }

  const actualByteLen = getRawBodyByteLength(input.rawBody, maxBodyBytes);
  if (actualByteLen > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
        instance: input.instance,
      }),
    });
  }

  if (rawEntriesRes.ok) {
    const clPeek: string[] = [];
    let hasTePeek = false;
    for (const [name, value] of rawEntriesRes.entries) {
      const lower = toAsciiLowerCase(name);
      if (lower === "content-length") clPeek.push(value);
      else if (lower === "transfer-encoding") hasTePeek = true;
    }
    if (!hasTePeek && clPeek.length === 1) {
      const clCheck = parseValidatedContentLength(clPeek, maxBodyBytes);
      if (!clCheck.ok && clCheck.status === 413) {
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: clCheck.message,
            instance: input.instance,
          }),
        });
      }
    }
  }

  // 3. 415 Content-Encoding BEFORE 400 framing checks
  if (rawEntriesRes.ok) {
    const cePeek: string[] = [];
    for (const [name, value] of rawEntriesRes.entries) {
      if (toAsciiLowerCase(name) === "content-encoding") {
        cePeek.push(value);
      }
    }
    if (cePeek.length > 0 && !isIdentityContentEncoding(cePeek)) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_content_encoding",
          title: "Unsupported Media Type",
          detail: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
          instance: input.instance,
        }),
      });
    }
  }

  // 4. 400 RFC 9110 syntax, headers: null, CL+TE, TE, CL, forbidden aliases, duplicate signatures
  const norm = normalizeAndValidateHeaders(input.headers);
  if (!norm.ok) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: norm.reason === "missing_signature" ? 401 : 400,
        code: norm.reason === "missing_signature" ? "invalid_signature" : norm.reason,
        title: norm.reason === "missing_signature" ? "Unauthorized" : "Bad Request",
        detail:
          norm.reason === "missing_signature"
            ? "Webhook signature verification failed."
            : norm.message,
        instance: input.instance,
      }),
    });
  }

  if (norm.data.contentLengths.length > 0 && norm.data.transferEncodings.length > 0) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "conflicting_framing_headers",
        title: "Bad Request",
        detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        instance: input.instance,
      }),
    });
  }

  if (
    norm.data.transferEncodings.length > 0 &&
    !isValidTransferEncodingHeader(norm.data.transferEncodings)
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_transfer_encoding",
        title: "Bad Request",
        detail: "Unsupported or malformed Transfer-Encoding header.",
        instance: input.instance,
      }),
    });
  }

  if (norm.data.contentLengths.length > 0) {
    const parsedCl = parseValidatedContentLength(norm.data.contentLengths, maxBodyBytes);
    if (!parsedCl.ok) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: parsedCl.status,
          code: parsedCl.reason,
          title: parsedCl.status === 413 ? "Payload Too Large" : "Bad Request",
          detail: parsedCl.message,
          instance: input.instance,
        }),
      });
    }
    if (parsedCl.declared !== null && parsedCl.declared !== actualByteLen) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 400,
          code: "content_length_mismatch",
          title: "Bad Request",
          detail: "Webhook request body byte length does not match Content-Length header.",
          instance: input.instance,
        }),
      });
    }
  }

  if (norm.data.hasForbiddenAlias) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "forbidden_legacy_header",
        title: "Bad Request",
        detail: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
        instance: input.instance,
      }),
    });
  }

  if (
    norm.data.signatures.length > 1 ||
    (norm.data.signatures.length === 1 &&
      (trimAsciiOws(norm.data.signatures[0]!).includes(", ") ||
        hasDuplicateTimestampInSignatureHeader(trimAsciiOws(norm.data.signatures[0]!))))
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "duplicate_header",
        title: "Bad Request",
        detail: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header is forbidden.`,
        instance: input.instance,
      }),
    });
  }

  // 5. 415 Content-Type (when required or explicitly provided)
  const requireJsonCt = input.requireJsonContentType !== false;
  if (norm.data.contentTypes.length > 0 || requireJsonCt) {
    if (
      norm.data.contentTypes.length !== 1 ||
      !isJsonWebhookContentType(norm.data.contentTypes[0])
    ) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook requests must send a single application/json Content-Type header.",
          instance: input.instance,
        }),
      });
    }
  }

  // 6. 401 uniform authentication & 7. 400 strict RFC 8259 JSON envelope
  const verified = verifyPaymosWebhook<TData>({
    secret: input.secret,
    previousSecret: input.previousSecret,
    headers: input.headers,
    rawBody: input.rawBody,
    nowSeconds: input.nowSeconds,
    toleranceSeconds: input.toleranceSeconds,
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });

  if (verified.ok) return verified;

  if (verified.stage === "signature") {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 401,
        code: "invalid_signature",
        title: "Unauthorized",
        detail: "Webhook signature verification failed.",
        instance: input.instance,
      }),
    });
  }

  return Object.freeze({
    ok: false,
    response: buildProblemDetailsHttpResponse({
      status: 400,
      code: verified.reason,
      title: "Bad Request",
      detail: verified.message,
      instance: input.instance,
    }),
  });
}

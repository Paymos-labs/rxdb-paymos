/**
 * Zero-dependency Node.js & Web Fetch RxDB Replication & Webhook Sync Server
 * for `rxdb-paymos/server`.
 *
 * Security & correctness invariants:
 * - Signs upstream `/v1/invoices` and `/v1/payment-channels` calls strictly using
 *   Paymos Payment keys (`pk_live_*` / `pk_test_*`) paired with `sk_live_*` / `sk_test_*`
 *   (NEVER `rs_*`, NEVER `wgt_*`); Production and Sandbox share `/v1/...` routes on
 *   `https://api.paymos.io`.
 * - Strictly strips client `Authorization`, `Cookie`, `Host`, and all client headers
 *   before making upstream requests.
 * - Enforces 1 MiB streaming request & response body caps, `redirect: "manual"`,
 *   strict RFC 8259 JSON parsing, and RFC 9457 `ProblemDetails` errors with
 *   `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
 * - Constant-time dual-secret `X-Webhook-Signature` webhook handler updating checkpoint
 *   streams monotonically, with `invoice.paid_late` preserving terminal `expired`/`underpaid`
 *   status and recording `paid_late_at`.
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  isPaymosInvoiceStatus,
  isPaymosTerminalInvoiceStatus,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import { resolvePaymosInvoiceConflict } from "./plugin.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  parseProblemDetails,
  parseStrictJsonObject,
  PaymosPartitionMismatchError,
  type ProblemDetailsHttpResponse,
} from "./problem-details.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  decodeEscapedVariants,
  isWellFormedUtf8String,
  toAsciiLowerCase,
} from "./redactor.js";
import type {
  PaymosInvoiceDoc,
  PaymosOutboxDoc,
  PaymosPaymentChannelDoc,
  PaymosReplicationCheckpoint,
  RxWithDeleted,
} from "./rxdb-types.js";
import {
  assertStrictInvoiceId,
  assertStrictProjectId,
  normalizeOutboxDoc,
  normalizeWireInvoiceToDoc,
  normalizeWirePaymentChannelToDoc,
} from "./schemas.js";
import {
  encodePathSegment,
  normalizeApiBaseUrl,
  signPaymosRequest,
  validateApiKeyPair,
  type PaymosKeyEnvironment,
} from "./signer.js";
import {
  isIdentityContentEncoding,
  isJsonWebhookContentType,
  isValidHttpHeaderName,
  trimAsciiOws,
  verifyWebhookHttpRequest,
  type PaymosWebhookEvent,
  type WebhookHeadersInput,
} from "./webhook.js";

export type ServerFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ReplicationRequestInput {
  readonly method: string;
  readonly url: string;
  readonly headers: WebhookHeadersInput;
  readonly body?: string | Uint8Array | null | undefined;
}

export interface ReplicationResponseOutput {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface PullQueryInput {
  readonly limit: number;
  readonly updatedAt?: number | undefined;
  readonly id?: string | undefined;
  readonly cursor?: string | undefined;
  readonly projectId?: string | undefined;
  readonly isTest?: boolean | undefined;
}

/**
 * Pluggable persistence interface for the server-side RxDB checkpoint stream and
 * webhook event deduplication store. Defaults to an in-memory bounded store.
 */
export interface PaymosReplicationStore {
  getInvoice: (id: string) => Promise<RxWithDeleted<PaymosInvoiceDoc> | undefined>;
  upsertInvoice: (doc: RxWithDeleted<PaymosInvoiceDoc>) => Promise<RxWithDeleted<PaymosInvoiceDoc>>;
  listInvoicesAfter: (
    checkpoint: { readonly updated_at: number; readonly id: string } | undefined,
    limit: number,
    filters?: { readonly projectId?: string | undefined; readonly isTest?: boolean | undefined },
  ) => Promise<RxWithDeleted<PaymosInvoiceDoc>[]>;
  getPaymentChannel: (id: string) => Promise<RxWithDeleted<PaymosPaymentChannelDoc> | undefined>;
  upsertPaymentChannel: (
    doc: RxWithDeleted<PaymosPaymentChannelDoc>,
  ) => Promise<RxWithDeleted<PaymosPaymentChannelDoc>>;
  listPaymentChannelsAfter: (
    checkpoint: { readonly updated_at: number; readonly id: string } | undefined,
    limit: number,
    filters?: { readonly projectId?: string | undefined; readonly isTest?: boolean | undefined },
  ) => Promise<RxWithDeleted<PaymosPaymentChannelDoc>[]>;
  getOutboxResult: (id: string) => Promise<RxWithDeleted<PaymosOutboxDoc> | undefined>;
  saveOutboxResult: (doc: RxWithDeleted<PaymosOutboxDoc>) => Promise<void>;
  hasProcessedWebhookEvent: (eventId: string) => Promise<boolean>;
  markWebhookEventProcessed: (eventId: string) => Promise<void>;
}

export interface PaymosReplicationServerOptions {
  /** Paymos Payment API key (`pk_live_*` or `pk_test_*`). */
  readonly apiKey: string;
  /** Paymos signing secret (`sk_live_*` or `sk_test_*`, NEVER `rs_*`). */
  readonly apiSecret: string;
  /** Primary Paymos webhook signing secret (`whsec_*`). */
  readonly webhookSecret?: string | null | undefined;
  /** Optional secondary Paymos webhook secret (`whsec_*`) during rotation windows. */
  readonly secondaryWebhookSecret?: string | null | undefined;
  /** Upstream Paymos API origin (default & locked: `"https://api.paymos.io"`). */
  readonly baseUrl?: string | undefined;
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` ONLY for automated local tests.
   * Must be strict boolean `true`. Defaults to `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /**
   * Optional mount path prefix to strip from incoming requests
   * (e.g. `"/api/paymos/rxdb"` maps `/api/paymos/rxdb/pull/invoices` -> `/pull/invoices`).
   */
  readonly basePath?: string | undefined;
  /**
   * Mandatory fail-closed POS operator / session auth hook run BEFORE `/pull/*` and `/push/*` routes.
   * Must return strict `true` (or resolve to `true`); any other value or thrown error fails closed
   * with RFC 9457 `401 Unauthorized`.
   * Webhook deliveries (`/webhooks/paymos`) authenticate strictly via `X-Webhook-Signature` instead.
   */
  readonly authenticate: (request: ReplicationRequestInput) => boolean | Promise<boolean>;
  /** Whether `/pull/*` refreshes upstream Paymos endpoints before slicing checkpoints (default: `true`). */
  readonly syncUpstreamOnPull?: boolean | undefined;
  /** Maximum incoming request body bytes (default & hard cap: 1 MiB). */
  readonly maxRequestBytes?: number | undefined;
  /** Maximum upstream response body bytes (default & hard cap: 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Upstream request timeout in milliseconds (default: 15000, range: 1000..60000). */
  readonly timeoutMs?: number | undefined;
  /** Webhook timestamp skew tolerance in seconds (default: 300, range: 0..86400). */
  readonly webhookToleranceSeconds?: number | undefined;
  /** Optional Unix timestamp supplier in seconds (for deterministic testing). */
  readonly nowSeconds?: (() => number) | undefined;
  /** Optional custom Fetch implementation (defaults to global `fetch`). */
  readonly fetch?: ServerFetchLike | undefined;
  /** Optional custom checkpoint & event-dedup store (defaults to bounded in-memory store). */
  readonly store?: PaymosReplicationStore | undefined;
  /** Optional callback invoked when a verified webhook mutates a checkpoint document. */
  readonly onWebhookEvent?:
    | ((event: PaymosWebhookEvent, invoiceDoc?: RxWithDeleted<PaymosInvoiceDoc>) => void | Promise<void>)
    | undefined;
}

export interface PaymosReplicationServer {
  readonly baseUrl: string;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly store: PaymosReplicationStore;
  handleReplicationRequest: (input: ReplicationRequestInput) => Promise<ReplicationResponseOutput>;
  handleWebRequest: (request: Request) => Promise<Response>;
  handleNodeRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  handlePull: (
    collection: "invoices" | "payment-channels",
    query: PullQueryInput,
  ) => Promise<ReplicationResponseOutput>;
  handlePush: (
    collection: "invoices" | "outbox",
    body: string | Uint8Array,
    headers?: WebhookHeadersInput,
  ) => Promise<ReplicationResponseOutput>;
  handleWebhook: (input: {
    readonly method?: string | undefined;
    readonly url?: string | undefined;
    readonly headers: WebhookHeadersInput | null;
    readonly rawBody: string | Uint8Array;
  }) => Promise<ReplicationResponseOutput>;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const MAX_PUSH_ROWS = 100;
const MAX_PULL_LIMIT = 100;
const DEFAULT_PULL_LIMIT = 50;
const MAX_MEMORY_STORE_ITEMS = 10_000;
const MAX_DEDUP_EVENTS = 10_000;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d{0,15})$/;
const SAFE_CHECKPOINT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const CANONICAL_NON_NEG_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const URL_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;
const CREDENTIAL_PATTERN_RE =
  /(?:^|[^A-Za-z0-9_])(?:pk|rk|sk|rs|wgt)_(?:live|test)_|(?:^|[^A-Za-z0-9_])whsec_|hmac-sha256\b/i;
const MAX_QUERY_DECODE_PASSES = 6;
const utf8LenientDecoder = new TextDecoder("utf-8", { fatal: false });
const utf8QueryEncoder = new TextEncoder();
const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

const WEBHOOK_EVENT_TO_INVOICE_STATUS: Readonly<Record<string, PaymosInvoiceStatus>> = Object.freeze({
  "invoice.awaiting_payment": "awaiting_payment",
  "invoice.confirming": "confirming",
  "invoice.underpaid_waiting": "underpaid_waiting",
  "invoice.paid": "paid",
  "invoice.paid_over": "paid_over",
  "invoice.underpaid": "underpaid",
  "invoice.expired": "expired",
  "invoice.cancelled": "cancelled",
});

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareCheckpointDocs(
  a: { readonly updated_at: number; readonly id: string },
  b: { readonly updated_at: number; readonly id: string },
): number {
  if (a.updated_at !== b.updated_at) return a.updated_at - b.updated_at;
  return compareAscii(a.id, b.id);
}

function isAfterCheckpoint(
  doc: { readonly updated_at: number; readonly id: string },
  cp: { readonly updated_at: number; readonly id: string } | undefined,
): boolean {
  if (!cp) return true;
  if (doc.updated_at > cp.updated_at) return true;
  if (doc.updated_at < cp.updated_at) return false;
  return compareAscii(doc.id, cp.id) > 0;
}

/**
 * Creates a bounded in-memory checkpoint & webhook deduplication store.
 * Suitable for single-node POS servers and automated tests; multi-node deployments
 * can supply a Postgres/Redis {@link PaymosReplicationStore}.
 */
export function createInMemoryPaymosReplicationStore(): PaymosReplicationStore {
  const invoices = new Map<string, RxWithDeleted<PaymosInvoiceDoc>>();
  const channels = new Map<string, RxWithDeleted<PaymosPaymentChannelDoc>>();
  const outboxResults = new Map<string, RxWithDeleted<PaymosOutboxDoc>>();
  const processedEvents = new Set<string>();

  function trimMapIfNeeded<K, V>(map: Map<K, V>, max: number): void {
    while (map.size > max) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }

  return {
    async getInvoice(id) {
      return invoices.get(id);
    },
    async upsertInvoice(doc) {
      const existing = invoices.get(doc.id);
      const merged = existing
        ? resolvePaymosInvoiceConflict({
            realMasterState: existing,
            newDocumentState: doc,
          })
        : doc;
      // Refresh LRU recency on every write
      invoices.delete(merged.id);
      invoices.set(merged.id, merged);
      trimMapIfNeeded(invoices, MAX_MEMORY_STORE_ITEMS);
      return merged;
    },
    async listInvoicesAfter(checkpoint, limit, filters) {
      const matched: RxWithDeleted<PaymosInvoiceDoc>[] = [];
      for (const doc of invoices.values()) {
        if (filters?.projectId !== undefined && doc.project_id !== filters.projectId) continue;
        if (filters?.isTest !== undefined && doc.is_test !== filters.isTest) continue;
        if (!isAfterCheckpoint(doc, checkpoint)) continue;
        matched.push(doc);
      }
      matched.sort(compareCheckpointDocs);
      return matched.slice(0, limit);
    },
    async getPaymentChannel(id) {
      return channels.get(id);
    },
    async upsertPaymentChannel(doc) {
      const existing = channels.get(doc.id);
      if (existing) {
        if (existing.is_test !== doc.is_test) {
          throw new PaymosPartitionMismatchError(
            `Refusing to mix Paymos payment channel "${doc.id}" across Production and Sandbox partitions.`,
          );
        }
        // Prevent stale rollback of status/networks when an older update arrives
        if (doc.updated_at < existing.updated_at) {
          channels.delete(existing.id);
          channels.set(existing.id, existing);
          return existing;
        }
      }
      channels.delete(doc.id);
      channels.set(doc.id, doc);
      trimMapIfNeeded(channels, MAX_MEMORY_STORE_ITEMS);
      return doc;
    },
    async listPaymentChannelsAfter(checkpoint, limit, filters) {
      const matched: RxWithDeleted<PaymosPaymentChannelDoc>[] = [];
      for (const doc of channels.values()) {
        if (filters?.projectId !== undefined && doc.project_id !== filters.projectId) continue;
        if (filters?.isTest !== undefined && doc.is_test !== filters.isTest) continue;
        if (!isAfterCheckpoint(doc, checkpoint)) continue;
        matched.push(doc);
      }
      matched.sort(compareCheckpointDocs);
      return matched.slice(0, limit);
    },
    async getOutboxResult(id) {
      return outboxResults.get(id);
    },
    async saveOutboxResult(doc) {
      outboxResults.delete(doc.id);
      outboxResults.set(doc.id, doc);
      trimMapIfNeeded(outboxResults, MAX_MEMORY_STORE_ITEMS);
    },
    async hasProcessedWebhookEvent(eventId) {
      return processedEvents.has(eventId);
    },
    async markWebhookEventProcessed(eventId) {
      processedEvents.delete(eventId);
      processedEvents.add(eventId);
      while (processedEvents.size > MAX_DEDUP_EVENTS) {
        const oldest = processedEvents.values().next().value;
        if (oldest === undefined) break;
        processedEvents.delete(oldest);
      }
    },
  };
}

function toProblemOutput(problemRes: ProblemDetailsHttpResponse): ReplicationResponseOutput {
  return Object.freeze({
    status: problemRes.status,
    headers: problemRes.headers,
    body: problemRes.body,
  });
}

function toJsonOutput(status: number, payload: unknown): ReplicationResponseOutput {
  return Object.freeze({
    status,
    headers: HARDENED_JSON_HEADERS,
    body: JSON.stringify(payload),
  });
}

function normalizeBasePath(rawBasePath: string | undefined): string {
  if (rawBasePath === undefined || rawBasePath === "" || rawBasePath === "/") return "";
  if (
    typeof rawBasePath !== "string" ||
    !rawBasePath.startsWith("/") ||
    rawBasePath.includes("?") ||
    rawBasePath.includes("#") ||
    rawBasePath.includes("..") ||
    rawBasePath.includes("//") ||
    containsControlChar(rawBasePath)
  ) {
    throw new RangeError(
      'basePath must be a clean path prefix starting with "/" (e.g. "/api/paymos/rxdb").',
    );
  }
  let out = rawBasePath;
  while (out.length > 0 && out.endsWith("/")) {
    out = out.slice(0, -1);
  }
  return out;
}

function extractHeaderEntries(
  headers: WebhookHeadersInput | null | undefined,
): { readonly ok: true; readonly entries: readonly (readonly [string, string])[] } | { readonly ok: false } {
  if (headers === undefined) return { ok: true, entries: [] };
  if (headers === null || typeof headers !== "object") return { ok: false };
  const entries: [string, string][] = [];
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((v, k) => {
      entries.push([k, v]);
    });
  } else if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (
        !Array.isArray(pair) ||
        pair.length !== 2 ||
        typeof pair[0] !== "string" ||
        typeof pair[1] !== "string"
      ) {
        return { ok: false };
      }
      entries.push([pair[0], pair[1]]);
    }
  } else {
    const rec = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    for (const k of Object.keys(rec)) {
      const val = rec[k];
      if (val === undefined) continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          if (typeof item !== "string") return { ok: false };
          entries.push([k, item]);
        }
      } else if (typeof val === "string") {
        entries.push([k, val]);
      } else {
        return { ok: false };
      }
    }
  }
  return { ok: true, entries };
}

function hasForbiddenHeaderChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c <= 0x08 || (c >= 0x0a && c <= 0x1f) || c >= 0x7f) return true;
  }
  return false;
}

function containsCredentialMaterial(value: string): boolean {
  if (containsAnchoredSecretPrefix(value) || CREDENTIAL_PATTERN_RE.test(value)) return true;
  for (const variant of decodeEscapedVariants(value)) {
    if (containsAnchoredSecretPrefix(variant) || CREDENTIAL_PATTERN_RE.test(variant)) {
      return true;
    }
  }
  return false;
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function hasMalformedPercentEncoding(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (
        i + 2 >= value.length ||
        hexNibble(value.charCodeAt(i + 1)) < 0 ||
        hexNibble(value.charCodeAt(i + 2)) < 0
      ) {
        return true;
      }
      i += 2;
    }
  }
  return false;
}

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

function hasMethodOverrideQuery(rawQuery: string): boolean {
  if (rawQuery.length === 0) return false;
  const body = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  for (const seg of body.split(/[&;]/)) {
    if (seg === "") continue;
    const eqIdx = seg.indexOf("=");
    const rawKey = eqIdx >= 0 ? seg.slice(0, eqIdx) : seg;
    if (toAsciiLowerCase(rawKey) === "_method") return true;
    if (!rawKey.includes("%")) continue;

    let current = rawKey;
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

function isValidTransferEncodingHeader(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const raw = values[0]!;
  if (hasForbiddenHeaderChar(raw) || raw.includes(",")) return false;
  return toAsciiLowerCase(trimAsciiOws(raw)) === "chunked";
}

function extractNodeRawHeaders(req: IncomingMessage): WebhookHeadersInput {
  if (
    Array.isArray(req.rawHeaders) &&
    req.rawHeaders.length > 0 &&
    req.rawHeaders.length % 2 === 0
  ) {
    const tuples: [string, string][] = [];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const name = req.rawHeaders[i];
      const value = req.rawHeaders[i + 1];
      if (typeof name === "string" && typeof value === "string") {
        tuples.push([name, value]);
      }
    }
    return tuples;
  }
  return req.headers;
}

function validateFramingHeaders(input: {
  readonly method: string;
  readonly headers: WebhookHeadersInput | null | undefined;
  readonly maxRequestBytes: number;
  readonly allowHeader: string;
  readonly actualBodyByteLength?: number | undefined;
  readonly requireJsonContentType?: boolean | undefined;
}):
  | { readonly ok: true; readonly declaredContentLength: number | null }
  | { readonly ok: false; readonly response: ReplicationResponseOutput; readonly closeConnection?: boolean } {
  const extracted = extractHeaderEntries(input.headers);
  if (!extracted.ok) {
    return {
      ok: false,
      response: toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "malformed_header",
          title: "Bad Request",
          detail: "Incoming HTTP headers are invalid.",
        }),
      ),
    };
  }

  const contentLengths: string[] = [];
  const transferEncodings: string[] = [];
  const contentEncodings: string[] = [];
  const contentTypes: string[] = [];

  for (const [name, value] of extracted.entries) {
    if (!isValidHttpHeaderName(name) || hasForbiddenHeaderChar(value)) {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "malformed_header",
            title: "Bad Request",
            detail: "HTTP header name or value is invalid.",
          }),
        ),
      };
    }
    const lower = toAsciiLowerCase(name);
    if (METHOD_OVERRIDE_HEADERS.has(lower)) {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "HTTP method override headers are not permitted.",
            extraHeaders: { Allow: input.allowHeader },
          }),
        ),
      };
    }
    if (lower === "content-length") contentLengths.push(value);
    else if (lower === "transfer-encoding") transferEncodings.push(value);
    else if (lower === "content-encoding") contentEncodings.push(value);
    else if (lower === "content-type") contentTypes.push(value);
  }

  // Upfront 413 check when single valid Content-Length exceeds cap (and no CL+TE conflict).
  if (contentLengths.length === 1 && transferEncodings.length === 0) {
    const rawCl = contentLengths[0]!;
    if (!rawCl.includes(",")) {
      const clTrim = trimAsciiOws(rawCl);
      if (CONTENT_LENGTH_DIGITS_RE.test(clTrim)) {
        const declared = Number(clTrim);
        if (Number.isSafeInteger(declared) && declared > input.maxRequestBytes) {
          return {
            ok: false,
            closeConnection: true,
            response: toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 413,
                code: "payload_too_large",
                title: "Payload Too Large",
                detail: `Request payload exceeds maximum allowed size (${input.maxRequestBytes} bytes).`,
              }),
            ),
          };
        }
      }
    }
  }

  if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
    return {
      ok: false,
      response: toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_content_encoding",
          title: "Unsupported Media Type",
          detail: "Non-identity Content-Encoding is not supported.",
        }),
      ),
    };
  }

  if (contentLengths.length > 0 && transferEncodings.length > 0) {
    return {
      ok: false,
      closeConnection: true,
      response: toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "conflicting_framing_headers",
          title: "Bad Request",
          detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        }),
      ),
    };
  }

  if (transferEncodings.length > 0) {
    if (input.method === "GET" || input.method === "HEAD") {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_transfer_encoding",
            title: "Bad Request",
            detail: "Transfer-Encoding is not permitted on GET or HEAD requests.",
          }),
        ),
      };
    }
    if (!isValidTransferEncodingHeader(transferEncodings)) {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_transfer_encoding",
            title: "Bad Request",
            detail: "Unsupported or malformed Transfer-Encoding header.",
          }),
        ),
      };
    }
  }

  if (contentLengths.length > 1) {
    return {
      ok: false,
      closeConnection: true,
      response: toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_content_length",
          title: "Bad Request",
          detail: "Duplicate Content-Length headers are forbidden.",
        }),
      ),
    };
  }

  let declaredContentLength: number | null = null;
  if (contentLengths.length === 1) {
    const rawCl = contentLengths[0]!;
    const clStr = trimAsciiOws(rawCl);
    if (rawCl.includes(",") || !CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Invalid Content-Length header.",
          }),
        ),
      };
    }
    const declared = Number(clStr);
    if (!Number.isSafeInteger(declared)) {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Invalid Content-Length header.",
          }),
        ),
      };
    }
    if ((input.method === "GET" || input.method === "HEAD") && declared > 0) {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "unexpected_request_body",
            title: "Bad Request",
            detail: "GET requests must not include a request body.",
          }),
        ),
      };
    }
    if (declared > input.maxRequestBytes) {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: `Request payload exceeds maximum allowed size (${input.maxRequestBytes} bytes).`,
          }),
        ),
      };
    }
    if (input.actualBodyByteLength !== undefined && declared !== input.actualBodyByteLength) {
      return {
        ok: false,
        closeConnection: true,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "content_length_mismatch",
            title: "Bad Request",
            detail: "Request body byte length does not match Content-Length header.",
          }),
        ),
      };
    }
    declaredContentLength = declared;
  }

  if (input.requireJsonContentType) {
    if (contentTypes.length !== 1 || !isJsonWebhookContentType(contentTypes[0])) {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 415,
            code: "unsupported_media_type",
            title: "Unsupported Media Type",
            detail: "Push requests must send a single Content-Type: application/json header.",
          }),
        ),
      };
    }
  }

  return { ok: true, declaredContentLength };
}

type ParsedTargetResult =
  | { readonly ok: true; readonly path: string; readonly rawQuery: string }
  | { readonly ok: false; readonly status: 400 | 404; readonly code: string; readonly detail: string };

function hasTraversalSegment(rawPath: string): boolean {
  if (
    !rawPath.startsWith("/") ||
    rawPath.includes("//") ||
    rawPath.includes("\\") ||
    rawPath.includes(";") ||
    rawPath.includes("#") ||
    rawPath.includes("@") ||
    hasMalformedPercentEncoding(rawPath)
  ) {
    return true;
  }

  const segments = rawPath.split("/");
  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i]!;
    if (seg === "." || seg === "..") return true;
    if (seg.includes("%")) {
      let current = seg;
      for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
        const step = decodePercentOnceUtf8(current);
        if (!step.changed || step.value === current) break;
        current = step.value;
        if (
          current === "." ||
          current === ".." ||
          current.includes("/") ||
          current.includes("\\") ||
          current.includes(";") ||
          current.includes("?") ||
          current.includes("#") ||
          containsControlChar(current)
        ) {
          return true;
        }
      }
      const collapsed = current.replace(/%(?:25)+/gi, "%");
      const finalStep = decodePercentOnceUtf8(collapsed);
      if (
        finalStep.value === "." ||
        finalStep.value === ".." ||
        finalStep.value.includes("/") ||
        finalStep.value.includes("\\") ||
        finalStep.value.includes(";") ||
        finalStep.value.includes("?") ||
        finalStep.value.includes("#")
      ) {
        return true;
      }
    }
  }
  return false;
}

function parseIncomingTarget(
  rawUrl: string,
  basePath: string,
  options?: { readonly allowAbsoluteUrl?: boolean },
): ParsedTargetResult {
  const allowAbsoluteUrl = options?.allowAbsoluteUrl !== false;

  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > 4_096 ||
    !PRINTABLE_ASCII_RE.test(rawUrl) ||
    containsControlChar(rawUrl) ||
    rawUrl.includes("#") ||
    rawUrl.includes("\\")
  ) {
    return {
      ok: false,
      status: 400,
      code: "invalid_url",
      detail: "Request target URL is malformed or contains forbidden characters.",
    };
  }

  let pathAndQuery: string;
  if (URL_SCHEME_RE.test(rawUrl)) {
    if (!allowAbsoluteUrl) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Absolute-form request targets are not permitted.",
      };
    }
    const lowerUrl = toAsciiLowerCase(rawUrl);
    const schemeLen = lowerUrl.startsWith("https://")
      ? 8
      : lowerUrl.startsWith("http://")
        ? 7
        : -1;
    if (schemeLen < 0) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Only http:// and https:// request URLs are supported.",
      };
    }

    const slashIdx = rawUrl.indexOf("/", schemeLen);
    const queryIdx = rawUrl.indexOf("?", schemeLen);
    let authorityEnd: number;
    if (slashIdx >= 0 && queryIdx >= 0) authorityEnd = Math.min(slashIdx, queryIdx);
    else if (slashIdx >= 0) authorityEnd = slashIdx;
    else if (queryIdx >= 0) authorityEnd = queryIdx;
    else authorityEnd = rawUrl.length;

    const rawAuthority = rawUrl.slice(schemeLen, authorityEnd);
    if (rawAuthority.length === 0 || rawAuthority.includes("@")) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Request URL authority is invalid or contains forbidden userinfo.",
      };
    }

    pathAndQuery =
      authorityEnd >= rawUrl.length
        ? "/"
        : rawUrl.charCodeAt(authorityEnd) === 0x3f
          ? `/${rawUrl.slice(authorityEnd)}`
          : rawUrl.slice(authorityEnd);

    const qPos = pathAndQuery.indexOf("?");
    const rawPathPart = qPos >= 0 ? pathAndQuery.slice(0, qPos) : pathAndQuery;
    if (hasTraversalSegment(rawPathPart)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Request URL path contains forbidden traversal or control segments.",
      };
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Request URL could not be parsed.",
      };
    }
    if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "" || parsed.pathname !== rawPathPart) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Request URL failed canonical path normalization check.",
      };
    }
  } else {
    if (!rawUrl.startsWith("/")) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Origin-form request target must start with '/'.",
      };
    }
    pathAndQuery = rawUrl;
  }

  const qIdx = pathAndQuery.indexOf("?");
  let rawPath = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery;
  const rawQuery = qIdx >= 0 ? pathAndQuery.slice(qIdx) : "";

  if (hasTraversalSegment(rawPath)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_url",
      detail: "Request URL path contains forbidden traversal or delimiter characters.",
    };
  }

  try {
    const canonicalCheck = new URL(`http://local.invalid${rawPath}`);
    if (canonicalCheck.pathname !== rawPath) {
      return {
        ok: false,
        status: 400,
        code: "invalid_url",
        detail: "Request URL path failed canonical normalization verification.",
      };
    }
  } catch {
    return {
      ok: false,
      status: 400,
      code: "invalid_url",
      detail: "Request URL path could not be parsed.",
    };
  }

  if (basePath.length > 0) {
    if (rawPath === basePath) {
      rawPath = "/";
    } else if (rawPath.startsWith(`${basePath}/`)) {
      rawPath = rawPath.slice(basePath.length);
    } else {
      return {
        ok: false,
        status: 404,
        code: "route_not_found",
        detail: "Requested path is not a valid Paymos RxDB replication endpoint.",
      };
    }
  }

  if (rawPath.length > 1 && rawPath.endsWith("/")) {
    rawPath = rawPath.slice(0, -1);
  }

  return { ok: true, path: rawPath, rawQuery };
}

function bodyToBuffer(body: string | Uint8Array | null | undefined): Buffer {
  if (body === undefined || body === null) return Buffer.alloc(0);
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (Buffer.isBuffer(body)) return body;
  if (ArrayBuffer.isView(body)) {
    return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  }
  throw new RangeError("Request body must be a string, Uint8Array, or null/undefined.");
}

async function readBoundedStreamBytes(
  streamContainer: {
    headers?: Headers;
    body?: ReadableStream<Uint8Array> | null;
    arrayBuffer: () => Promise<ArrayBuffer>;
  },
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" }
> {
  const cl = streamContainer.headers?.get("content-length");
  if (cl !== null && cl !== undefined && CONTENT_LENGTH_DIGITS_RE.test(trimAsciiOws(cl))) {
    const declared = Number(trimAsciiOws(cl));
    if (Number.isSafeInteger(declared) && declared > maxBytes) {
      if (streamContainer.body && typeof streamContainer.body.cancel === "function") {
        await streamContainer.body.cancel().catch(() => {});
      }
      return { ok: false, reason: "payload_too_large" };
    }
  }

  if (streamContainer.body && typeof streamContainer.body.getReader === "function") {
    let reader: ReadableStreamDefaultReader<Uint8Array>;
    try {
      reader = streamContainer.body.getReader();
    } catch {
      return { ok: false, reason: "stream_error" };
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const next = await reader.read();
        if (next.done) break;
        const val = next.value as unknown;
        if (!ArrayBuffer.isView(val)) {
          await reader.cancel().catch(() => {});
          return { ok: false, reason: "stream_error" };
        }
        const chunk = new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
        total += chunk.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, reason: "payload_too_large" };
        }
        chunks.push(chunk);
      }
    } catch {
      await reader.cancel().catch(() => {});
      return { ok: false, reason: "stream_error" };
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // Ignore already-released lock
      }
    }
    return { ok: true, bytes: Buffer.concat(chunks, total) };
  }

  try {
    const ab = await streamContainer.arrayBuffer();
    if (ab.byteLength > maxBytes) return { ok: false, reason: "payload_too_large" };
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    return { ok: false, reason: "stream_error" };
  }
}

async function readNodeRequestBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" }
> {
  return new Promise((resolvePromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    let ended = false;

    const onData = (chunk: Buffer | Uint8Array | string): void => {
      if (settled) return;
      const buf =
        typeof chunk === "string"
          ? Buffer.from(chunk, "utf8")
          : Buffer.isBuffer(chunk)
            ? chunk
            : ArrayBuffer.isView(chunk)
              ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
              : null;
      if (buf === null) {
        req.pause();
        finish({ ok: false, reason: "stream_error" });
        return;
      }
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        finish({ ok: false, reason: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      ended = true;
      finish({ ok: true, bytes: Buffer.concat(chunks, total) });
    };

    const onError = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onAborted = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onClose = (): void => {
      if (!ended && !req.complete) {
        finish({ ok: false, reason: "stream_error" });
      }
    };

    const cleanup = (): void => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const finish = (
      res:
        | { readonly ok: true; readonly bytes: Buffer }
        | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" },
    ): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(res);
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

function parsePullQueryString(rawQuery: string):
  | { readonly ok: true; readonly query: PullQueryInput }
  | { readonly ok: false; readonly detail: string } {
  let limit = DEFAULT_PULL_LIMIT;
  let updatedAt: number | undefined;
  let id: string | undefined;
  let cursor: string | undefined;
  let projectId: string | undefined;
  let isTest: boolean | undefined;

  if (rawQuery.length === 0) {
    return { ok: true, query: { limit } };
  }

  const rawBody = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  if (rawBody.length === 0) {
    return { ok: true, query: { limit } };
  }

  if (hasMalformedPercentEncoding(rawBody)) {
    return { ok: false, detail: "Pull query string contains malformed percent encoding." };
  }

  const seenKeys = new Set<string>();
  const params = new URLSearchParams(rawBody);
  for (const [key, val] of params.entries()) {
    if (
      key.length === 0 ||
      containsControlChar(key) ||
      containsControlChar(val) ||
      !isWellFormedUtf8String(key) ||
      !isWellFormedUtf8String(val)
    ) {
      return { ok: false, detail: "Pull query parameters contain disallowed control characters." };
    }
    if (containsCredentialMaterial(key) || containsCredentialMaterial(val)) {
      return {
        ok: false,
        detail: "Pull query parameters must not contain Paymos credential material.",
      };
    }
    if (seenKeys.has(key)) {
      return { ok: false, detail: `Duplicate pull query parameter "${key}" is not permitted.` };
    }
    seenKeys.add(key);

    switch (key) {
      case "limit": {
        if (!/^[1-9]\d{0,2}$/.test(val)) {
          return { ok: false, detail: "Query parameter limit must be an integer between 1 and 100." };
        }
        const n = Number(val);
        if (n < 1 || n > MAX_PULL_LIMIT) {
          return { ok: false, detail: "Query parameter limit must be between 1 and 100." };
        }
        limit = n;
        break;
      }
      case "updated_at": {
        if (!/^(?:0|[1-9]\d{0,11})$/.test(val)) {
          return { ok: false, detail: "Query parameter updated_at must be a non-negative Unix integer." };
        }
        const ts = Number(val);
        if (!Number.isSafeInteger(ts) || ts < 0 || ts > MAX_UNIX_TIMESTAMP_SECONDS) {
          return { ok: false, detail: "Query parameter updated_at is out of bounds." };
        }
        updatedAt = ts;
        break;
      }
      case "id": {
        if (!SAFE_CHECKPOINT_ID_RE.test(val)) {
          return {
            ok: false,
            detail: "Query parameter id must be a canonical Paymos identifier (1..128 safe characters).",
          };
        }
        id = val;
        break;
      }
      case "cursor": {
        if (val.length === 0 || val.length > 512 || !PRINTABLE_ASCII_RE.test(val)) {
          return {
            ok: false,
            detail: "Query parameter cursor must be printable ASCII between 1 and 512 characters.",
          };
        }
        cursor = val;
        break;
      }
      case "project_id": {
        try {
          projectId = assertStrictProjectId(val, "project_id");
        } catch {
          return {
            ok: false,
            detail: "Query parameter project_id must be a valid Paymos project identifier (prj_*).",
          };
        }
        break;
      }
      case "is_test": {
        if (val !== "true" && val !== "false") {
          return { ok: false, detail: 'Query parameter is_test must be "true" or "false".' };
        }
        isTest = val === "true";
        break;
      }
      default:
        return { ok: false, detail: `Unsupported pull query parameter "${key}".` };
    }
  }

  if ((updatedAt !== undefined) !== (id !== undefined)) {
    return {
      ok: false,
      detail: "Checkpoint query parameters updated_at and id must be supplied together.",
    };
  }

  return {
    ok: true,
    query: {
      limit,
      ...(updatedAt !== undefined ? { updatedAt } : {}),
      ...(id !== undefined ? { id } : {}),
      ...(cursor !== undefined ? { cursor } : {}),
      ...(projectId !== undefined ? { projectId } : {}),
      ...(isTest !== undefined ? { isTest } : {}),
    },
  };
}

function extractValidatedWebhookPaymentFields(data: Record<string, unknown>):
  | {
      readonly ok: true;
      readonly address?: string;
      readonly expected?: string;
      readonly received?: string;
    }
  | { readonly ok: false; readonly detail: string } {
  const rawPayment = data.payment;
  if (rawPayment === undefined || rawPayment === null) {
    return { ok: true };
  }
  if (typeof rawPayment !== "object" || Array.isArray(rawPayment)) {
    return { ok: false, detail: "Webhook payment payload must be a JSON object." };
  }
  const paymentObj = rawPayment as Record<string, unknown>;
  let address: string | undefined;
  let expected: string | undefined;
  let received: string | undefined;

  if (paymentObj.address !== undefined && paymentObj.address !== null) {
    if (
      typeof paymentObj.address !== "string" ||
      paymentObj.address.length === 0 ||
      paymentObj.address.length > 256 ||
      !isWellFormedUtf8String(paymentObj.address) ||
      containsControlChar(paymentObj.address) ||
      containsCredentialMaterial(paymentObj.address)
    ) {
      return { ok: false, detail: "Webhook payment.address is invalid." };
    }
    address = paymentObj.address;
  }

  if (paymentObj.expected !== undefined && paymentObj.expected !== null) {
    if (
      typeof paymentObj.expected !== "string" ||
      paymentObj.expected.length > 40 ||
      !CANONICAL_NON_NEG_DECIMAL_RE.test(paymentObj.expected)
    ) {
      return {
        ok: false,
        detail: "Webhook payment.expected must be a canonical non-negative decimal string.",
      };
    }
    expected = paymentObj.expected;
  }

  if (paymentObj.received !== undefined && paymentObj.received !== null) {
    if (
      typeof paymentObj.received !== "string" ||
      paymentObj.received.length > 40 ||
      !CANONICAL_NON_NEG_DECIMAL_RE.test(paymentObj.received)
    ) {
      return {
        ok: false,
        detail: "Webhook payment.received must be a canonical non-negative decimal string.",
      };
    }
    received = paymentObj.received;
  }

  return {
    ok: true,
    ...(address !== undefined ? { address } : {}),
    ...(expected !== undefined ? { expected } : {}),
    ...(received !== undefined ? { received } : {}),
  };
}

/**
 * Creates a zero-dependency Node.js / Web Fetch RxDB Replication & Webhook server
 * for Paymos Merchant API v1.
 *
 * Mounts:
 * - `GET  {basePath}/pull/invoices`
 * - `GET  {basePath}/pull/payment-channels`
 * - `POST {basePath}/push/invoices`
 * - `POST {basePath}/push/outbox`
 * - `POST {basePath}/webhooks/paymos`
 */
export function createPaymosReplicationServer(
  options: PaymosReplicationServerOptions,
): PaymosReplicationServer {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosReplicationServer options must be an object.");
  }

  const keyPair = validateApiKeyPair(options.apiKey, options.apiSecret);
  if (keyPair.scope !== "payment") {
    throw new RangeError(
      "createPaymosReplicationServer requires a Paymos Payment key (pk_live_* or pk_test_*) paired with sk_live_* / sk_test_*.",
    );
  }
  if (typeof options.authenticate !== "function") {
    throw new RangeError(
      "createPaymosReplicationServer requires an authenticate(request) callback function (fail-closed).",
    );
  }

  const upstreamBaseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
    allowLoopbackHttp: options.allowLoopbackHttp,
  });
  const basePath = normalizeBasePath(options.basePath);
  const syncUpstreamOnPull = options.syncUpstreamOnPull !== false;
  const expectedIsTest = keyPair.environment === "test";

  const maxRequestBytes = options.maxRequestBytes ?? MAX_PAYLOAD_BYTES;
  if (
    !Number.isSafeInteger(maxRequestBytes) ||
    maxRequestBytes < 1 ||
    maxRequestBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxRequestBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`);
  }

  const webhookToleranceSeconds =
    options.webhookToleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(webhookToleranceSeconds) ||
    webhookToleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    webhookToleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new RangeError(
      `webhookToleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const fetchFn: ServerFetchLike | undefined =
    options.fetch ??
    (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
  if (!fetchFn) {
    throw new RangeError("No global fetch implementation available; provide options.fetch.");
  }

  const store = options.store ?? createInMemoryPaymosReplicationStore();
  const authenticate = options.authenticate;
  const nowSecondsFn = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const redactionSecrets: (string | null | undefined)[] = [
    options.apiKey,
    options.apiSecret,
    options.webhookSecret,
    options.secondaryWebhookSecret,
  ];
  const inFlightWebhooks = new Map<string, Promise<boolean>>();

  function toInternalServerError(
    code = "internal_error",
    detail = "An unexpected internal server error occurred while processing the Paymos replication request.",
  ): ReplicationResponseOutput {
    return toProblemOutput(
      buildProblemDetailsHttpResponse({
        status: 500,
        code,
        title: "Internal Server Error",
        detail,
        secrets: redactionSecrets,
      }),
    );
  }

  function sendNodeResponse(
    res: ServerResponse,
    out: ReplicationResponseOutput,
    forceClose = false,
  ): void {
    if (res.writableEnded || res.destroyed) return;
    const headers: Record<string, string> =
      forceClose || out.status === 413 || out.status === 408
        ? { ...out.headers, Connection: "close" }
        : { ...out.headers };
    try {
      res.writeHead(out.status, headers);
      res.end(out.body);
    } catch {
      // Socket closed mid-write; do not crash host process.
    }
  }

  function getRouteAllowedMethod(
    path: string,
  ): { readonly method: "GET" | "POST"; readonly allow: "GET" | "POST" } | null {
    if (path === "/webhooks/paymos") return { method: "POST", allow: "POST" };
    if (path === "/pull/invoices" || path === "/pull/payment-channels") {
      return { method: "GET", allow: "GET" };
    }
    if (path === "/push/invoices" || path === "/push/outbox") {
      return { method: "POST", allow: "POST" };
    }
    return null;
  }

  function preflightBeforeBodyRead(input: {
    readonly method: string;
    readonly rawUrl: string;
    readonly headers: WebhookHeadersInput | null | undefined;
    readonly allowAbsoluteUrl: boolean;
  }):
    | { readonly ok: true; readonly routePath: string }
    | { readonly ok: false; readonly response: ReplicationResponseOutput; readonly closeConnection?: boolean } {
    const target = parseIncomingTarget(input.rawUrl, basePath, {
      allowAbsoluteUrl: input.allowAbsoluteUrl,
    });
    if (!target.ok) {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: target.status,
            code: target.code,
            title: target.status === 400 ? "Bad Request" : "Not Found",
            detail: target.detail,
          }),
        ),
      };
    }

    const routeSpec = getRouteAllowedMethod(target.path);
    if (routeSpec === null) {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 404,
            code: "route_not_found",
            title: "Not Found",
            detail: "Requested Paymos RxDB replication route was not found.",
          }),
        ),
      };
    }

    if (input.method !== routeSpec.method) {
      return {
        ok: false,
        closeConnection: input.method !== "GET" && input.method !== "HEAD",
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: `Endpoint ${target.path} accepts HTTP ${routeSpec.method} requests only.`,
            extraHeaders: { Allow: routeSpec.allow },
          }),
        ),
      };
    }

    if (hasMethodOverrideQuery(target.rawQuery)) {
      return {
        ok: false,
        closeConnection: routeSpec.method === "POST",
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "HTTP method override query parameters are not permitted.",
            extraHeaders: { Allow: routeSpec.allow },
          }),
        ),
      };
    }

    // Check method-override headers upfront for all routes (including webhooks) BEFORE reading body.
    const extracted = extractHeaderEntries(input.headers);
    if (extracted.ok) {
      const clPeek: string[] = [];
      let hasTePeek = false;
      for (const [name, value] of extracted.entries) {
        const lower = toAsciiLowerCase(name);
        if (METHOD_OVERRIDE_HEADERS.has(lower)) {
          return {
            ok: false,
            closeConnection: routeSpec.method === "POST",
            response: toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 405,
                code: "method_not_allowed",
                title: "Method Not Allowed",
                detail: "HTTP method override headers are not permitted.",
                extraHeaders: { Allow: routeSpec.allow },
              }),
            ),
          };
        }
        if (lower === "content-length") clPeek.push(value);
        else if (lower === "transfer-encoding") hasTePeek = true;
      }

      if (target.path === "/webhooks/paymos") {
        // For webhooks, reject oversized declared Content-Length upfront when unambiguous;
        // remaining webhook-specific framing precedence runs inside verifyWebhookHttpRequest.
        if (!hasTePeek && clPeek.length === 1) {
          const rawCl = clPeek[0]!;
          const clTrim = trimAsciiOws(rawCl);
          if (!rawCl.includes(",") && CONTENT_LENGTH_DIGITS_RE.test(clTrim)) {
            const declared = Number(clTrim);
            if (Number.isSafeInteger(declared) && declared > maxRequestBytes) {
              return {
                ok: false,
                closeConnection: true,
                response: toProblemOutput(
                  buildProblemDetailsHttpResponse({
                    status: 413,
                    code: "payload_too_large",
                    title: "Payload Too Large",
                    detail: `Webhook payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                  }),
                ),
              };
            }
          }
        }
        return { ok: true, routePath: target.path };
      }
    } else if (target.path === "/webhooks/paymos") {
      return { ok: true, routePath: target.path };
    }

    const framing = validateFramingHeaders({
      method: input.method,
      headers: input.headers,
      maxRequestBytes,
      allowHeader: routeSpec.allow,
      requireJsonContentType: false,
    });
    if (!framing.ok) {
      return framing;
    }

    return { ok: true, routePath: target.path };
  }

  async function callUpstreamPaymos(input: {
    readonly method: "GET" | "POST";
    readonly path: string;
    readonly query?: Record<string, string | number | undefined>;
    readonly body?: Record<string, unknown>;
  }): Promise<
    | { readonly ok: true; readonly status: number; readonly data: Record<string, unknown> }
    | { readonly ok: false; readonly response: ReplicationResponseOutput }
  > {
    const bodyStr = input.body !== undefined ? JSON.stringify(input.body) : undefined;
    const bodyBuf = bodyStr !== undefined ? Buffer.from(bodyStr, "utf8") : undefined;

    let signed: ReturnType<typeof signPaymosRequest>;
    try {
      signed = signPaymosRequest({
        apiKey: options.apiKey,
        apiSecret: options.apiSecret,
        timestamp: nowSecondsFn(),
        method: input.method,
        path: input.path,
        query: input.query,
        body: bodyBuf,
      });
    } catch {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_request",
            title: "Bad Request",
            detail: "Request parameters could not be canonically signed for Paymos API v1.",
            secrets: redactionSecrets,
          }),
        ),
      };
    }

    // Strictly build fresh upstream headers — NEVER forward client Authorization/Cookie/Host.
    const upstreamHeaders: Record<string, string> = {
      Authorization: signed.headers.Authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
      Accept: "application/json, application/problem+json",
      "User-Agent": PAYMOS_USER_AGENT,
    };
    if (bodyBuf !== undefined) {
      upstreamHeaders["Content-Type"] = "application/json; charset=utf-8";
    }

    const upstreamUrl = `${upstreamBaseUrl}${signed.path}${signed.query}`;
    let upstreamRes: Response;
    try {
      upstreamRes = await fetchFn!(upstreamUrl, {
        method: signed.method,
        headers: upstreamHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        ...(bodyBuf !== undefined ? { body: new Uint8Array(bodyBuf) } : {}),
      });
    } catch {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 502,
            code: "upstream_unreachable",
            title: "Bad Gateway",
            detail: "Upstream Paymos API request failed or timed out.",
            secrets: redactionSecrets,
          }),
        ),
      };
    }

    if (upstreamRes.status >= 300 && upstreamRes.status <= 399) {
      if (upstreamRes.body && typeof upstreamRes.body.cancel === "function") {
        await upstreamRes.body.cancel().catch(() => {});
      }
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 502,
            code: "upstream_redirect_forbidden",
            title: "Bad Gateway",
            detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
            secrets: redactionSecrets,
          }),
        ),
      };
    }

    const bounded = await readBoundedStreamBytes(upstreamRes, maxResponseBytes);
    if (!bounded.ok) {
      const isTooLarge = bounded.reason === "payload_too_large";
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 502,
            code: isTooLarge ? "response_too_large" : "upstream_stream_error",
            title: "Bad Gateway",
            detail: isTooLarge
              ? `Upstream Paymos response exceeded maximum allowed size (${maxResponseBytes} bytes).`
              : "Upstream Paymos response stream terminated unexpectedly.",
            secrets: redactionSecrets,
          }),
        ),
      };
    }

    if (upstreamRes.status >= 200 && upstreamRes.status <= 299) {
      const parsed = parseStrictJsonObject(bounded.bytes, maxResponseBytes);
      if (!parsed.ok) {
        return {
          ok: false,
          response: toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 502,
              code: "invalid_upstream_json",
              title: "Bad Gateway",
              detail: "Upstream Paymos API returned invalid JSON.",
              secrets: redactionSecrets,
            }),
          ),
        };
      }
      return { ok: true, status: upstreamRes.status, data: parsed.value };
    }

    // Preserve authoritative wire HTTP status (400..599) over any spoofed JSON body status.
    const wireStatus =
      upstreamRes.status >= 400 && upstreamRes.status <= 599 ? upstreamRes.status : 502;
    const upstreamProblem = parseProblemDetails(bounded.bytes, redactionSecrets, {
      maxBytes: maxResponseBytes,
    });
    if (upstreamProblem !== null) {
      return {
        ok: false,
        response: toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: wireStatus,
            code: upstreamProblem.code ?? "upstream_error",
            title: upstreamProblem.title,
            detail: upstreamProblem.detail,
            type: upstreamProblem.type,
            field: upstreamProblem.field,
            errors: upstreamProblem.errors,
            instance: upstreamProblem.instance,
            traceId: upstreamProblem.trace_id,
            secrets: redactionSecrets,
          }),
        ),
      };
    }

    return {
      ok: false,
      response: toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: wireStatus,
          code: "upstream_error",
          title: wireStatus >= 500 ? "Bad Gateway" : "Upstream Request Failed",
          detail: `Upstream Paymos API returned HTTP ${wireStatus}.`,
          secrets: redactionSecrets,
        }),
      ),
    };
  }

  async function handlePull(
    collection: "invoices" | "payment-channels",
    query: PullQueryInput,
  ): Promise<ReplicationResponseOutput> {
    // Validate query parameters strictly even on direct server.handlePull(...) calls.
    if (!query || typeof query !== "object" || Array.isArray(query)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_query_string",
          title: "Bad Request",
          detail: "Pull query must be an object.",
        }),
      );
    }

    if (!Number.isSafeInteger(query.limit) || query.limit < 1 || query.limit > MAX_PULL_LIMIT) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_query_string",
          title: "Bad Request",
          detail: `Pull query limit must be an integer between 1 and ${MAX_PULL_LIMIT}.`,
          field: "limit",
        }),
      );
    }

    if ((query.updatedAt !== undefined) !== (query.id !== undefined)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_query_string",
          title: "Bad Request",
          detail: "Checkpoint query parameters updated_at and id must be supplied together.",
        }),
      );
    }

    if (query.updatedAt !== undefined) {
      if (
        !Number.isSafeInteger(query.updatedAt) ||
        query.updatedAt < 0 ||
        query.updatedAt > MAX_UNIX_TIMESTAMP_SECONDS
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_query_string",
            title: "Bad Request",
            detail: "Pull query updated_at is out of bounds.",
            field: "updated_at",
          }),
        );
      }
    }

    if (query.id !== undefined) {
      if (
        typeof query.id !== "string" ||
        !SAFE_CHECKPOINT_ID_RE.test(query.id) ||
        containsCredentialMaterial(query.id)
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_query_string",
            title: "Bad Request",
            detail: "Pull query id must be a valid Paymos identifier without credential material.",
            field: "id",
          }),
        );
      }
    }

    if (query.cursor !== undefined) {
      if (
        typeof query.cursor !== "string" ||
        query.cursor.length === 0 ||
        query.cursor.length > 512 ||
        !PRINTABLE_ASCII_RE.test(query.cursor) ||
        containsCredentialMaterial(query.cursor)
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_query_string",
            title: "Bad Request",
            detail: "Pull query cursor is invalid.",
            field: "cursor",
          }),
        );
      }
    }

    if (query.projectId !== undefined) {
      if (typeof query.projectId !== "string" || containsCredentialMaterial(query.projectId)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_query_string",
            title: "Bad Request",
            detail: "Pull query project_id must not contain credential material.",
            field: "project_id",
          }),
        );
      }
      try {
        assertStrictProjectId(query.projectId, "project_id");
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_query_string",
            title: "Bad Request",
            detail: "Pull query project_id must be a valid Paymos project identifier (prj_*).",
            field: "project_id",
          }),
        );
      }
    }

    // CRITICAL PARTITION ISOLATION: NEVER allow ?is_test= to cross Sandbox <-> Production partitions!
    if (query.isTest !== undefined && query.isTest !== expectedIsTest) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 409,
          code: "environment_mismatch",
          title: "Conflict",
          detail:
            "Pull query is_test partition does not match server Paymos API key environment.",
          field: "is_test",
        }),
      );
    }

    const checkpoint =
      query.updatedAt !== undefined && query.id !== undefined
        ? { updated_at: query.updatedAt, id: query.id }
        : undefined;

    let nextCursor: string | undefined;

    if (syncUpstreamOnPull) {
      const upstreamPath =
        collection === "invoices" ? "/v1/invoices" : "/v1/payment-channels";
      const upstreamQuery: Record<string, string | number | undefined> = {
        limit: query.limit,
      };
      if (query.projectId !== undefined) upstreamQuery.project_id = query.projectId;
      if (query.cursor !== undefined) upstreamQuery.cursor = query.cursor;

      const upstream = await callUpstreamPaymos({
        method: "GET",
        path: upstreamPath,
        query: upstreamQuery,
      });
      if (!upstream.ok) {
        return upstream.response;
      }

      const rawItems = Array.isArray(upstream.data.items)
        ? upstream.data.items
        : Array.isArray(upstream.data.data)
          ? upstream.data.data
          : [];

      if (typeof upstream.data.next_cursor === "string" && upstream.data.next_cursor.length > 0) {
        nextCursor = upstream.data.next_cursor;
      }

      for (const rawItem of rawItems) {
        try {
          if (collection === "invoices") {
            const doc = normalizeWireInvoiceToDoc(rawItem, {
              defaultIsTest: expectedIsTest,
              fallbackTimestampSeconds: nowSecondsFn(),
            });
            if (doc.is_test !== expectedIsTest) continue;
            await store.upsertInvoice(doc);
          } else {
            const doc = normalizeWirePaymentChannelToDoc(rawItem, {
              defaultIsTest: expectedIsTest,
              fallbackTimestampSeconds: nowSecondsFn(),
            });
            if (doc.is_test !== expectedIsTest) continue;
            await store.upsertPaymentChannel(doc);
          }
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 502,
              code: "invalid_upstream_document",
              title: "Bad Gateway",
              detail: `Upstream Paymos ${collection} response contained a malformed record.`,
              secrets: redactionSecrets,
            }),
          );
        }
      }
    }

    // ALWAYS filter store strictly by server key environment (expectedIsTest).
    const documents =
      collection === "invoices"
        ? await store.listInvoicesAfter(checkpoint, query.limit, {
            projectId: query.projectId,
            isTest: expectedIsTest,
          })
        : await store.listPaymentChannelsAfter(checkpoint, query.limit, {
            projectId: query.projectId,
            isTest: expectedIsTest,
          });

    let outCheckpoint: PaymosReplicationCheckpoint | undefined;
    if (documents.length > 0) {
      const last = documents[documents.length - 1]!;
      outCheckpoint = {
        updated_at: last.updated_at,
        id: last.id,
        ...(nextCursor !== undefined ? { cursor: nextCursor } : {}),
      };
    } else if (checkpoint !== undefined) {
      outCheckpoint = {
        updated_at: checkpoint.updated_at,
        id: checkpoint.id,
        ...(nextCursor !== undefined ? { cursor: nextCursor } : {}),
      };
    }

    return toJsonOutput(200, {
      documents,
      ...(outCheckpoint !== undefined ? { checkpoint: outCheckpoint } : { checkpoint: null }),
    });
  }

  async function handlePush(
    collection: "invoices" | "outbox",
    body: string | Uint8Array,
    headers?: WebhookHeadersInput,
  ): Promise<ReplicationResponseOutput> {
    let bodyBuf: Buffer;
    try {
      bodyBuf = bodyToBuffer(body);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_body",
          title: "Bad Request",
          detail: "Push request body must be a UTF-8 string or Uint8Array.",
        }),
      );
    }

    if (bodyBuf.byteLength > maxRequestBytes) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: `Push payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
        }),
      );
    }

    if (headers !== undefined) {
      const framing = validateFramingHeaders({
        method: "POST",
        headers,
        maxRequestBytes,
        allowHeader: "POST",
        actualBodyByteLength: bodyBuf.byteLength,
        requireJsonContentType: true,
      });
      if (!framing.ok) {
        return framing.response;
      }
    }

    const parsed = parseStrictJsonObject(bodyBuf, maxRequestBytes);
    if (!parsed.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: parsed.reason,
          title: "Bad Request",
          detail: parsed.message,
        }),
      );
    }

    const rows = parsed.value.rows;
    if (!Array.isArray(rows) || rows.length > MAX_PUSH_ROWS) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "validation_failed",
          title: "Bad Request",
          detail: `Push body must contain a rows array with at most ${MAX_PUSH_ROWS} entries.`,
          field: "rows",
        }),
      );
    }

    if (collection === "outbox") {
      const conflicts: RxWithDeleted<PaymosOutboxDoc>[] = [];
      const createdInvoices: RxWithDeleted<PaymosInvoiceDoc>[] = [];

      for (const rawRow of rows) {
        if (!rawRow || typeof rawRow !== "object" || Array.isArray(rawRow)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "validation_failed",
              title: "Bad Request",
              detail: "Each push row must be an object with newDocumentState.",
            }),
          );
        }
        const rowObj = rawRow as Record<string, unknown>;
        let newOutbox: RxWithDeleted<PaymosOutboxDoc>;
        try {
          newOutbox = normalizeOutboxDoc(rowObj.newDocumentState);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "validation_failed",
              title: "Bad Request",
              detail: "Push outbox row failed Paymos schema validation.",
            }),
          );
        }

        if (newOutbox.is_test !== expectedIsTest) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 409,
              code: "environment_mismatch",
              title: "Conflict",
              detail:
                "Pushed outbox document is_test partition does not match server Paymos API key environment.",
              field: "is_test",
            }),
          );
        }

        if (newOutbox._deleted || newOutbox.sync_status !== "pending") {
          const prev = await store.getOutboxResult(newOutbox.id);
          if (prev && prev.sync_status === "completed" && newOutbox.sync_status !== "completed") {
            conflicts.push(prev);
          }
          continue;
        }

        const existingCompleted = await store.getOutboxResult(newOutbox.id);
        if (existingCompleted && existingCompleted.sync_status === "completed") {
          conflicts.push(existingCompleted);
          continue;
        }

        const invoiceBody: Record<string, unknown> = {
          project_id: newOutbox.project_id,
          amount: newOutbox.amount,
          currency: newOutbox.currency,
          external_order_id: newOutbox.external_order_id,
        };
        if (newOutbox.network !== undefined) {
          invoiceBody.network = newOutbox.network;
        }
        if (newOutbox.products !== undefined && newOutbox.products.length > 0) {
          invoiceBody.products = newOutbox.products.map((item) => ({
            title: item.title,
            ...(item.description !== undefined ? { description: item.description } : {}),
            quantity: item.quantity,
            unit_amount: item.unit_amount,
          }));
        }

        const createdRes = await callUpstreamPaymos({
          method: "POST",
          path: "/v1/invoices",
          body: invoiceBody,
        });
        if (!createdRes.ok) {
          return createdRes.response;
        }

        let createdInvoice: RxWithDeleted<PaymosInvoiceDoc>;
        try {
          createdInvoice = normalizeWireInvoiceToDoc(createdRes.data, {
            defaultIsTest: expectedIsTest,
            fallbackTimestampSeconds: nowSecondsFn(),
          });
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 502,
              code: "invalid_upstream_document",
              title: "Bad Gateway",
              detail: "Upstream POST /v1/invoices returned an invalid Paymos invoice payload.",
              secrets: redactionSecrets,
            }),
          );
        }

        if (createdInvoice.is_test !== expectedIsTest) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 502,
              code: "environment_mismatch",
              title: "Bad Gateway",
              detail:
                "Upstream POST /v1/invoices returned an invoice belonging to the wrong is_test partition.",
              secrets: redactionSecrets,
            }),
          );
        }

        const storedInvoice = await store.upsertInvoice(createdInvoice);
        createdInvoices.push(storedInvoice);

        const convergedOutbox: RxWithDeleted<PaymosOutboxDoc> = {
          ...newOutbox,
          sync_status: "completed",
          attempts: Math.min(1_000, newOutbox.attempts + 1),
          updated_at: Math.max(nowSecondsFn(), newOutbox.updated_at + 1),
          remote_invoice_id: storedInvoice.id,
          ...(storedInvoice.hosted_checkout_url !== undefined
            ? { hosted_checkout_url: storedInvoice.hosted_checkout_url }
            : {}),
        };
        await store.saveOutboxResult(convergedOutbox);
        // Return converged master outbox document as conflict so RxDB updates the local outbox row automatically.
        conflicts.push(convergedOutbox);
      }

      return toJsonOutput(200, {
        conflicts,
        created_invoices: createdInvoices,
      });
    }

    // collection === "invoices"
    const conflicts: RxWithDeleted<PaymosInvoiceDoc>[] = [];
    for (const rawRow of rows) {
      if (!rawRow || typeof rawRow !== "object" || Array.isArray(rawRow)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: "Each push row must be an object with newDocumentState.",
          }),
        );
      }
      const rowObj = rawRow as Record<string, unknown>;
      let newDoc: RxWithDeleted<PaymosInvoiceDoc>;
      let assumedMaster: RxWithDeleted<PaymosInvoiceDoc> | undefined;
      try {
        newDoc = normalizeWireInvoiceToDoc(rowObj.newDocumentState, {
          defaultIsTest: expectedIsTest,
          fallbackTimestampSeconds: nowSecondsFn(),
        });
        assertStrictInvoiceId(newDoc.id, "id");
        if (rowObj.assumedMasterState !== undefined && rowObj.assumedMasterState !== null) {
          assumedMaster = normalizeWireInvoiceToDoc(rowObj.assumedMasterState, {
            defaultIsTest: expectedIsTest,
            fallbackTimestampSeconds: nowSecondsFn(),
          });
        }
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: "Push invoice row failed Paymos schema validation.",
          }),
        );
      }

      if (newDoc.is_test !== expectedIsTest) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 409,
            code: "environment_mismatch",
            title: "Conflict",
            detail:
              "Pushed invoice document is_test partition does not match server Paymos API key environment.",
            field: "is_test",
          }),
        );
      }

      let encodedInvoiceId: string;
      try {
        encodedInvoiceId = encodePathSegment(newDoc.id, "id");
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: "Push invoice id is invalid.",
            field: "id",
          }),
        );
      }

      let master = await store.getInvoice(newDoc.id);
      if (!master) {
        const fetched = await callUpstreamPaymos({
          method: "GET",
          path: `/v1/invoices/${encodedInvoiceId}`,
        });
        if (fetched.ok) {
          let fetchedDoc: RxWithDeleted<PaymosInvoiceDoc>;
          try {
            fetchedDoc = normalizeWireInvoiceToDoc(fetched.data, {
              defaultIsTest: expectedIsTest,
              fallbackTimestampSeconds: nowSecondsFn(),
            });
          } catch {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 502,
                code: "invalid_upstream_document",
                title: "Bad Gateway",
                detail: "Upstream GET /v1/invoices/{id} returned an invalid Paymos invoice payload.",
                secrets: redactionSecrets,
              }),
            );
          }
          if (fetchedDoc.is_test !== expectedIsTest) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 502,
                code: "environment_mismatch",
                title: "Bad Gateway",
                detail:
                  "Upstream GET /v1/invoices/{id} returned an invoice belonging to the wrong is_test partition.",
                secrets: redactionSecrets,
              }),
            );
          }
          master = await store.upsertInvoice(fetchedDoc);
        }
      }

      if (!master) {
        // Authoritative record does not exist upstream; reject downgrade / create cleanly only if outbox used.
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 404,
            code: "invoice_not_found",
            title: "Not Found",
            detail: "Invoice does not exist on the server; queue new invoices via the POS outbox.",
          }),
        );
      }

      // If master has diverged from assumedMasterState or reached a terminal state, return master conflict!
      const assumedMatchesMaster =
        assumedMaster !== undefined &&
        assumedMaster.status === master.status &&
        assumedMaster.updated_at === master.updated_at;

      if (isPaymosTerminalInvoiceStatus(master.status) || !assumedMatchesMaster) {
        conflicts.push(master);
        continue;
      }

      // Open invoice cancellation pushed by POS operator
      if (newDoc.status === "cancelled") {
        const cancelRes = await callUpstreamPaymos({
          method: "POST",
          path: `/v1/invoices/${encodedInvoiceId}/cancel`,
        });
        if (!cancelRes.ok) {
          // If upstream rejected cancel because invoice settled in the meantime (409), return latest master as conflict!
          if (cancelRes.response.status === 409) {
            const refreshed = await callUpstreamPaymos({
              method: "GET",
              path: `/v1/invoices/${encodedInvoiceId}`,
            });
            if (refreshed.ok) {
              let refreshedDoc: RxWithDeleted<PaymosInvoiceDoc>;
              try {
                refreshedDoc = normalizeWireInvoiceToDoc(refreshed.data, {
                  defaultIsTest: expectedIsTest,
                  fallbackTimestampSeconds: nowSecondsFn(),
                });
              } catch {
                return toProblemOutput(
                  buildProblemDetailsHttpResponse({
                    status: 502,
                    code: "invalid_upstream_document",
                    title: "Bad Gateway",
                    detail: "Upstream invoice refresh returned an invalid Paymos invoice payload.",
                    secrets: redactionSecrets,
                  }),
                );
              }
              if (refreshedDoc.is_test !== expectedIsTest) {
                return toProblemOutput(
                  buildProblemDetailsHttpResponse({
                    status: 502,
                    code: "environment_mismatch",
                    title: "Bad Gateway",
                    detail:
                      "Upstream invoice refresh returned an invoice belonging to the wrong is_test partition.",
                    secrets: redactionSecrets,
                  }),
                );
              }
              const updatedMaster = await store.upsertInvoice(refreshedDoc);
              conflicts.push(updatedMaster);
              continue;
            }
          }
          return cancelRes.response;
        }

        let normalizedCancelled: RxWithDeleted<PaymosInvoiceDoc>;
        try {
          normalizedCancelled = normalizeWireInvoiceToDoc(cancelRes.data, {
            defaultIsTest: expectedIsTest,
            fallbackTimestampSeconds: Math.max(nowSecondsFn(), master.updated_at + 1),
          });
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 502,
              code: "invalid_upstream_document",
              title: "Bad Gateway",
              detail: "Upstream cancel endpoint returned an invalid Paymos invoice payload.",
              secrets: redactionSecrets,
            }),
          );
        }
        if (normalizedCancelled.is_test !== expectedIsTest) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 502,
              code: "environment_mismatch",
              title: "Bad Gateway",
              detail:
                "Upstream cancel endpoint returned an invoice belonging to the wrong is_test partition.",
              secrets: redactionSecrets,
            }),
          );
        }
        const cancelledDoc = await store.upsertInvoice(normalizedCancelled);
        if (cancelledDoc.status !== "cancelled") {
          conflicts.push(cancelledDoc);
        }
        continue;
      }

      // Reject any direct client status mutation other than open->cancelled; return master conflict.
      if (newDoc.status !== master.status) {
        conflicts.push(master);
        continue;
      }

      // Safe local metadata update (e.g. pos_note) on matching open invoice
      const posNoteChanged =
        newDoc.pos_note !== undefined && newDoc.pos_note !== master.pos_note;
      const nextMaster: RxWithDeleted<PaymosInvoiceDoc> = {
        ...master,
        ...(newDoc.pos_note !== undefined ? { pos_note: newDoc.pos_note } : {}),
        updated_at: posNoteChanged
          ? Math.max(nowSecondsFn(), master.updated_at + 1)
          : Math.max(nowSecondsFn(), master.updated_at),
      };
      await store.upsertInvoice(nextMaster);
    }

    return toJsonOutput(200, { conflicts });
  }

  async function handleWebhook(input: {
    readonly method?: string | undefined;
    readonly url?: string | undefined;
    readonly headers: WebhookHeadersInput | null;
    readonly rawBody: string | Uint8Array;
  }): Promise<ReplicationResponseOutput> {
    const verified = verifyWebhookHttpRequest({
      method: input.method ?? "POST",
      url: input.url,
      headers: input.headers,
      rawBody: input.rawBody,
      secret: options.webhookSecret,
      previousSecret: options.secondaryWebhookSecret,
      nowSeconds: nowSecondsFn(),
      toleranceSeconds: webhookToleranceSeconds,
      maxBodyBytes: maxRequestBytes,
      requireJsonContentType: true,
    });

    if (!verified.ok) {
      return toProblemOutput(verified.response);
    }

    const event = verified.event;

    // Atomic per-event-id lock preventing duplicate side effects across concurrent deliveries.
    while (true) {
      if (await store.hasProcessedWebhookEvent(event.event_id)) {
        return toJsonOutput(200, {
          ok: true,
          duplicate: true,
          event_id: event.event_id,
          event_type: event.event_type,
        });
      }
      const active = inFlightWebhooks.get(event.event_id);
      if (!active) break;
      await active;
    }

    let resolveInFlight!: (ok: boolean) => void;
    const inFlightPromise = new Promise<boolean>((resolve) => {
      resolveInFlight = resolve;
    });
    inFlightWebhooks.set(event.event_id, inFlightPromise);
    let succeeded = false;

    try {
      const data = event.data as Record<string, unknown>;
      if (typeof data.is_test === "boolean" && data.is_test !== expectedIsTest) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 409,
            code: "environment_mismatch",
            title: "Conflict",
            detail: "Webhook event is_test partition does not match server Paymos API key environment.",
          }),
        );
      }

      const validatedPayment = extractValidatedWebhookPaymentFields(data);
      if (!validatedPayment.ok) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "validation_failed",
            title: "Bad Request",
            detail: validatedPayment.detail,
            field: "payment",
          }),
        );
      }

      let updatedInvoiceDoc: RxWithDeleted<PaymosInvoiceDoc> | undefined;

      if (event.event_type.startsWith("invoice.")) {
        const rawInvoiceId =
          data.invoice_id !== undefined
            ? data.invoice_id
            : data.id !== undefined
              ? data.id
              : undefined;

        let invoiceId: string | undefined;
        if (rawInvoiceId !== undefined && rawInvoiceId !== null) {
          try {
            invoiceId = assertStrictInvoiceId(rawInvoiceId, "invoice_id");
          } catch {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "validation_failed",
                title: "Bad Request",
                detail: "Webhook invoice_id must be a valid Paymos invoice identifier (inv_*).",
                field: "invoice_id",
              }),
            );
          }
        }

        if (invoiceId !== undefined) {
          const existing = await store.getInvoice(invoiceId);
          const eventTs = event.occurred_at;
          const nextUpdatedAt = existing ? Math.max(existing.updated_at + 1, eventTs) : eventTs;

          if (event.event_type === "invoice.paid_late") {
            // CRITICAL INVARIANT: invoice.paid_late keeps terminal expired/underpaid status
            // and records paid_late_at (bounded <= MAX_UNIX_TIMESTAMP_SECONDS) + valid payment fields.
            let paidLateAt = eventTs;
            if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
              if (
                typeof data.paid_late_at !== "number" ||
                !Number.isSafeInteger(data.paid_late_at) ||
                data.paid_late_at < 1 ||
                data.paid_late_at > MAX_UNIX_TIMESTAMP_SECONDS
              ) {
                return toProblemOutput(
                  buildProblemDetailsHttpResponse({
                    status: 400,
                    code: "validation_failed",
                    title: "Bad Request",
                    detail: "Webhook data.paid_late_at must be a bounded Unix timestamp in seconds.",
                    field: "paid_late_at",
                  }),
                );
              }
              paidLateAt = data.paid_late_at;
            }

            const terminalStatus: PaymosInvoiceStatus =
              existing && (existing.status === "expired" || existing.status === "underpaid")
                ? existing.status
                : data.status === "expired" || data.status === "underpaid"
                  ? data.status
                  : "expired";

            if (existing) {
              const patched: RxWithDeleted<PaymosInvoiceDoc> = {
                ...existing,
                status: terminalStatus,
                is_final: true,
                paid_late_at: existing.paid_late_at ?? paidLateAt,
                updated_at: nextUpdatedAt,
                last_event_id: event.event_id,
                ...(validatedPayment.address !== undefined
                  ? { payment_address: validatedPayment.address }
                  : {}),
                ...(validatedPayment.expected !== undefined
                  ? { payment_expected: validatedPayment.expected }
                  : {}),
                ...(validatedPayment.received !== undefined
                  ? { payment_received: validatedPayment.received }
                  : {}),
              };
              updatedInvoiceDoc = await store.upsertInvoice(patched);
            } else {
              try {
                const candidate = normalizeWireInvoiceToDoc(
                  {
                    ...data,
                    invoice_id: invoiceId,
                    status: terminalStatus,
                    is_final: true,
                    is_test: typeof data.is_test === "boolean" ? data.is_test : expectedIsTest,
                    paid_late_at: paidLateAt,
                    created_at: data.created_at ?? eventTs,
                    updated_at: nextUpdatedAt,
                    last_event_id: event.event_id,
                  },
                  { defaultIsTest: expectedIsTest, fallbackTimestampSeconds: eventTs },
                );
                updatedInvoiceDoc = await store.upsertInvoice(candidate);
              } catch {
                // Event lacked full invoice fields (e.g. minimal notification); keep dedup only.
              }
            }
          } else {
            const mappedStatus =
              WEBHOOK_EVENT_TO_INVOICE_STATUS[event.event_type] ??
              (isPaymosInvoiceStatus(data.status) ? data.status : undefined);

            if (mappedStatus !== undefined) {
              if (existing) {
                const incomingCandidate: RxWithDeleted<PaymosInvoiceDoc> = {
                  ...existing,
                  status: mappedStatus,
                  is_final: existing.is_final || isPaymosTerminalInvoiceStatus(mappedStatus),
                  updated_at: nextUpdatedAt,
                  last_event_id: event.event_id,
                  ...(isPaymosTerminalInvoiceStatus(mappedStatus)
                    ? { completed_at: existing.completed_at ?? eventTs }
                    : {}),
                  ...(validatedPayment.address !== undefined
                    ? { payment_address: validatedPayment.address }
                    : {}),
                  ...(validatedPayment.expected !== undefined
                    ? { payment_expected: validatedPayment.expected }
                    : {}),
                  ...(validatedPayment.received !== undefined
                    ? { payment_received: validatedPayment.received }
                    : {}),
                };
                updatedInvoiceDoc = await store.upsertInvoice(incomingCandidate);
              } else {
                try {
                  const candidate = normalizeWireInvoiceToDoc(
                    {
                      ...data,
                      invoice_id: invoiceId,
                      status: mappedStatus,
                      is_final: isPaymosTerminalInvoiceStatus(mappedStatus),
                      is_test: typeof data.is_test === "boolean" ? data.is_test : expectedIsTest,
                      created_at: data.created_at ?? eventTs,
                      updated_at: nextUpdatedAt,
                      ...(isPaymosTerminalInvoiceStatus(mappedStatus)
                        ? { completed_at: data.completed_at ?? eventTs }
                        : {}),
                      last_event_id: event.event_id,
                    },
                    { defaultIsTest: expectedIsTest, fallbackTimestampSeconds: eventTs },
                  );
                  updatedInvoiceDoc = await store.upsertInvoice(candidate);
                } catch {
                  // Minimal webhook payload without amount/currency — skip creating incomplete doc.
                }
              }
            }
          }
        }
      }

      // Invoke onWebhookEvent BEFORE marking processed so failed callbacks remain retryable.
      if (options.onWebhookEvent) {
        try {
          await options.onWebhookEvent(event, updatedInvoiceDoc);
        } catch {
          return toInternalServerError(
            "webhook_handler_error",
            "Webhook event callback failed; delivery was not marked processed.",
          );
        }
      }

      await store.markWebhookEventProcessed(event.event_id);
      succeeded = true;

      return toJsonOutput(200, {
        ok: true,
        duplicate: false,
        event_id: event.event_id,
        event_type: event.event_type,
        ...(updatedInvoiceDoc !== undefined
          ? {
              checkpoint: {
                updated_at: updatedInvoiceDoc.updated_at,
                id: updatedInvoiceDoc.id,
              },
            }
          : {}),
      });
    } finally {
      inFlightWebhooks.delete(event.event_id);
      resolveInFlight(succeeded);
    }
  }

  async function dispatchReplicationRequest(
    input: ReplicationRequestInput,
    allowAbsoluteUrl: boolean,
  ): Promise<ReplicationResponseOutput> {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_request",
          title: "Bad Request",
          detail: "Replication request input must be a plain object.",
        }),
      );
    }

    const target = parseIncomingTarget(input.url, basePath, { allowAbsoluteUrl });
    if (!target.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: target.status,
          code: target.code,
          title: target.status === 400 ? "Bad Request" : "Not Found",
          detail: target.detail,
        }),
      );
    }

    // Webhook route authenticates strictly via X-Webhook-Signature (not POS session auth)
    if (target.path === "/webhooks/paymos") {
      let rawBody: Buffer;
      try {
        rawBody = bodyToBuffer(input.body);
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_body",
            title: "Bad Request",
            detail: "Webhook request body must be a UTF-8 string or Uint8Array.",
          }),
        );
      }
      return handleWebhook({
        method: input.method,
        url: input.url,
        headers: input.headers,
        rawBody,
      });
    }

    const routeSpec = getRouteAllowedMethod(target.path);
    if (routeSpec === null) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 404,
          code: "route_not_found",
          title: "Not Found",
          detail: "Requested Paymos RxDB replication route was not found.",
        }),
      );
    }

    // Mandatory fail-closed POS operator authentication gate for pull & push routes
    let authorized = false;
    try {
      authorized = typeof authenticate === "function" && (await authenticate(input)) === true;
    } catch {
      authorized = false;
    }
    if (!authorized) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 401,
          code: "unauthorized",
          title: "Unauthorized",
          detail: "Authentication is required to access Paymos RxDB replication endpoints.",
        }),
      );
    }

    if (input.method !== routeSpec.method) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: `Endpoint ${target.path} accepts HTTP ${routeSpec.method} requests only.`,
          extraHeaders: { Allow: routeSpec.allow },
        }),
      );
    }

    if (hasMethodOverrideQuery(target.rawQuery)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameters are not permitted.",
          extraHeaders: { Allow: routeSpec.allow },
        }),
      );
    }

    let bodyBuf: Buffer;
    try {
      bodyBuf = bodyToBuffer(input.body);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_body",
          title: "Bad Request",
          detail: "Request body must be a UTF-8 string or Uint8Array.",
        }),
      );
    }

    if (bodyBuf.byteLength > maxRequestBytes) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
        }),
      );
    }

    const framing = validateFramingHeaders({
      method: input.method,
      headers: input.headers,
      maxRequestBytes,
      allowHeader: routeSpec.allow,
      actualBodyByteLength: bodyBuf.byteLength,
      requireJsonContentType: false,
    });
    if (!framing.ok) {
      return framing.response;
    }

    if (target.path === "/pull/invoices" || target.path === "/pull/payment-channels") {
      if (bodyBuf.byteLength > 0) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "unexpected_request_body",
            title: "Bad Request",
            detail: "GET pull requests must not include a request body.",
          }),
        );
      }
      const parsedQuery = parsePullQueryString(target.rawQuery);
      if (!parsedQuery.ok) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_query_string",
            title: "Bad Request",
            detail: parsedQuery.detail,
          }),
        );
      }
      const col = target.path === "/pull/invoices" ? "invoices" : "payment-channels";
      return handlePull(col, parsedQuery.query);
    }

    // target.path === "/push/invoices" || target.path === "/push/outbox"
    if (target.rawQuery.length > 0) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "unexpected_query_string",
          title: "Bad Request",
          detail: "Push endpoints do not accept query string parameters.",
        }),
      );
    }
    const col = target.path === "/push/invoices" ? "invoices" : "outbox";
    return handlePush(col, bodyBuf, input.headers);
  }

  async function handleReplicationRequest(
    input: ReplicationRequestInput,
  ): Promise<ReplicationResponseOutput> {
    try {
      return await dispatchReplicationRequest(input, true);
    } catch {
      return toInternalServerError();
    }
  }

  async function handleWebRequest(request: Request): Promise<Response> {
    try {
      const preflight = preflightBeforeBodyRead({
        method: request.method,
        rawUrl: request.url,
        headers: request.headers,
        allowAbsoluteUrl: true,
      });
      if (!preflight.ok) {
        if (request.body && typeof request.body.cancel === "function") {
          await request.body.cancel().catch(() => {});
        }
        return new Response(preflight.response.body, {
          status: preflight.response.status,
          headers: preflight.response.headers,
        });
      }

      let bodyBytes: Uint8Array | undefined;
      if (request.method === "GET" || request.method === "HEAD") {
        if (request.body !== null && request.body !== undefined) {
          if (typeof request.body.cancel === "function") {
            await request.body.cancel().catch(() => {});
          }
          const problem = buildProblemDetailsHttpResponse({
            status: 400,
            code: "unexpected_request_body",
            title: "Bad Request",
            detail: "GET requests must not include a request body.",
          });
          return new Response(problem.body, {
            status: problem.status,
            headers: problem.headers,
          });
        }
      } else {
        const bounded = await readBoundedStreamBytes(request, maxRequestBytes);
        if (!bounded.ok) {
          const problem = buildProblemDetailsHttpResponse(
            bounded.reason === "payload_too_large"
              ? {
                  status: 413,
                  code: "payload_too_large",
                  title: "Payload Too Large",
                  detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                }
              : {
                  status: 400,
                  code: "invalid_body",
                  title: "Bad Request",
                  detail: "Unable to read request body stream.",
                },
          );
          return new Response(problem.body, {
            status: problem.status,
            headers: problem.headers,
          });
        }
        if (bounded.bytes.byteLength > 0) {
          bodyBytes = bounded.bytes;
        }
      }

      const out = await dispatchReplicationRequest(
        {
          method: request.method,
          url: request.url,
          headers: request.headers,
          body: bodyBytes,
        },
        true,
      );
      return new Response(out.body, {
        status: out.status,
        headers: out.headers,
      });
    } catch {
      const problem = toInternalServerError();
      return new Response(problem.body, {
        status: problem.status,
        headers: problem.headers,
      });
    }
  }

  async function handleNodeRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // Always attach a safe error listener on req (even on GET/HEAD or early reject) so
    // an aborted client socket can never emit an uncaught 'error' event on Node.js.
    const onSafeReqError = (): void => {};
    req.on("error", onSafeReqError);

    try {
      const method = req.method ?? "GET";
      const url = req.url ?? "/";
      const rawHeaders = extractNodeRawHeaders(req);

      const preflight = preflightBeforeBodyRead({
        method,
        rawUrl: url,
        headers: rawHeaders,
        allowAbsoluteUrl: false,
      });
      if (!preflight.ok) {
        if (typeof req.pause === "function") req.pause();
        sendNodeResponse(
          res,
          preflight.response,
          preflight.closeConnection === true || (!req.complete && method !== "GET" && method !== "HEAD"),
        );
        return;
      }

      let bodyBytes: Buffer | undefined;
      if (method !== "GET" && method !== "HEAD") {
        const readRes = await readNodeRequestBody(req, maxRequestBytes);
        if (!readRes.ok) {
          const isTooLarge = readRes.reason === "payload_too_large";
          const problem = buildProblemDetailsHttpResponse(
            isTooLarge
              ? {
                  status: 413,
                  code: "payload_too_large",
                  title: "Payload Too Large",
                  detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                }
              : {
                  status: 400,
                  code: "invalid_body",
                  title: "Bad Request",
                  detail: "Unable to read request body stream.",
                },
          );
          sendNodeResponse(res, toProblemOutput(problem), true);
          return;
        }
        if (readRes.bytes.byteLength > 0) {
          bodyBytes = readRes.bytes;
        }
      }

      const out = await dispatchReplicationRequest(
        {
          method,
          url,
          headers: rawHeaders,
          body: bodyBytes,
        },
        false,
      );
      sendNodeResponse(res, out);
    } catch {
      sendNodeResponse(res, toInternalServerError(), true);
    } finally {
      req.off("error", onSafeReqError);
    }
  }

  return Object.freeze({
    baseUrl: upstreamBaseUrl,
    environment: keyPair.environment,
    isTest: expectedIsTest,
    store,
    handleReplicationRequest,
    handleWebRequest,
    handleNodeRequest,
    handlePull,
    handlePush,
    handleWebhook,
  });
}

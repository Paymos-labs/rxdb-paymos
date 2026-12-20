/**
 * Idiomatic RxDB plugin (`RxDBPaymosPlugin`), monotonic invoice status
 * transition guard (`canTransitionPaymosInvoiceStatus`), and conflict handlers
 * (`mergePaymosInvoiceConflictHandler`, `mergePaymosOutboxConflictHandler`,
 * `mergePaymosPaymentChannelConflictHandler`) for Paymos local-first POS apps.
 *
 * Browser-safe and Node.js-safe (zero Node built-ins, zero `rxdb` runtime imports).
 */

import {
  canTransitionInvoiceStatus,
  isPaymosInvoiceStatus,
  isPaymosSettledInvoiceStatus,
  isPaymosTerminalInvoiceStatus,
  PAYMOS_OPEN_INVOICE_STATUSES,
  PAYMOS_SETTLED_INVOICE_STATUSES,
  validateCheckoutUrl,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import { PaymosPartitionMismatchError } from "./problem-details.js";
import { redactAndTruncate } from "./redactor.js";
import type {
  PaymosInvoiceDoc,
  PaymosInvoiceLineItem,
  PaymosOutboxDoc,
  PaymosOutboxSyncStatus,
  PaymosPaymentChannelDoc,
  PaymosRxConflictHandler,
  PaymosRxConflictHandlerInput,
  PaymosRxPlugin,
  RxWithDeleted,
} from "./rxdb-types.js";
import { createPaymosOutboxEntry, type CreatePaymosOutboxInput } from "./schemas.js";

/**
 * Monotonic precedence ranks for the 9 canonical Paymos wire `InvoiceStatus` states.
 * Higher rank strictly dominates during conflict resolution so stale offline updates
 * can never downgrade a settled (`paid`/`paid_over`) or terminal invoice.
 */
export const PAYMOS_INVOICE_STATUS_RANK: Readonly<Record<PaymosInvoiceStatus, number>> =
  Object.freeze({
    awaiting_client: 1,
    awaiting_payment: 2,
    confirming: 3,
    underpaid_waiting: 3,
    expired: 4,
    cancelled: 4,
    underpaid: 4,
    paid: 5,
    paid_over: 5,
  });

const OUTBOX_STATUS_RANK: Readonly<Record<PaymosOutboxSyncStatus, number>> = Object.freeze({
  pending: 1,
  syncing: 2,
  failed: 3,
  cancelled: 4,
  completed: 5,
});

/**
 * Checks whether a Paymos invoice can monotonically transition from `current` to `next`.
 *
 * - Rejects unknown statuses.
 * - Allows idempotent re-application (`current === next`).
 * - Blocks ALL regressions from terminal states (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`).
 * - Blocks backward regressions among open states (e.g. `confirming` -> `awaiting_payment`).
 */
export function canTransitionPaymosInvoiceStatus(
  current: PaymosInvoiceStatus,
  next: PaymosInvoiceStatus,
): boolean {
  return canTransitionInvoiceStatus(current, next);
}

function lineItemsEqual(
  a: readonly PaymosInvoiceLineItem[] | undefined,
  b: readonly PaymosInvoiceLineItem[] | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return (a?.length ?? 0) === 0 && (b?.length ?? 0) === 0;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const ai = a[i]!;
    const bi = b[i]!;
    if (
      ai.title !== bi.title ||
      (ai.description ?? undefined) !== (bi.description ?? undefined) ||
      ai.quantity !== bi.quantity ||
      ai.unit_amount !== bi.unit_amount
    ) {
      return false;
    }
  }
  return true;
}

/** Fast, synchronous structural equality check for two Paymos invoice documents. */
export function arePaymosInvoicesEqual(
  a: RxWithDeleted<PaymosInvoiceDoc>,
  b: RxWithDeleted<PaymosInvoiceDoc>,
): boolean {
  if (a === b) return true;
  return (
    a._deleted === b._deleted &&
    a.id === b.id &&
    a.project_id === b.project_id &&
    a.status === b.status &&
    a.is_final === b.is_final &&
    a.is_test === b.is_test &&
    a.external_order_id === b.external_order_id &&
    a.amount === b.amount &&
    a.currency === b.currency &&
    a.created_at === b.created_at &&
    a.updated_at === b.updated_at &&
    (a.client_id ?? undefined) === (b.client_id ?? undefined) &&
    (a.network ?? undefined) === (b.network ?? undefined) &&
    (a.payment_currency ?? undefined) === (b.payment_currency ?? undefined) &&
    (a.payment_address ?? undefined) === (b.payment_address ?? undefined) &&
    (a.payment_expected ?? undefined) === (b.payment_expected ?? undefined) &&
    (a.payment_received ?? undefined) === (b.payment_received ?? undefined) &&
    (a.hosted_checkout_url ?? undefined) === (b.hosted_checkout_url ?? undefined) &&
    (a.payment_url ?? undefined) === (b.payment_url ?? undefined) &&
    (a.expires_at ?? undefined) === (b.expires_at ?? undefined) &&
    (a.completed_at ?? undefined) === (b.completed_at ?? undefined) &&
    (a.paid_late_at ?? undefined) === (b.paid_late_at ?? undefined) &&
    (a.last_event_id ?? undefined) === (b.last_event_id ?? undefined) &&
    (a.pos_note ?? undefined) === (b.pos_note ?? undefined) &&
    lineItemsEqual(a.products, b.products)
  );
}

const FORBIDDEN_MERGE_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

function stripUndefinedFields<T extends Record<string, unknown>>(obj: T): T {
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_MERGE_KEYS.has(key)) continue;
    const val = obj[key];
    if (val !== undefined) {
      Object.defineProperty(clean, key, {
        value: val,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
  }
  return clean as T;
}

const DECIMAL_STR_RE = /^(?:0|[1-9]\d{0,19})(?:\.(\d{1,18}))?$/;

/** Exact fixed-decimal string comparison (zero floating-point conversion). */
function compareDecimalStrings(a: string, b: string): number {
  const ma = DECIMAL_STR_RE.exec(a);
  const mb = DECIMAL_STR_RE.exec(b);
  if (!ma || !mb) return 0;
  const [intA, fracA = ""] = a.split(".");
  const [intB, fracB = ""] = b.split(".");
  if (intA!.length !== intB!.length) return intA!.length - intB!.length;
  if (intA !== intB) return intA! < intB! ? -1 : 1;
  const maxFrac = Math.max(fracA.length, fracB.length);
  const padA = fracA.padEnd(maxFrac, "0");
  const padB = fracB.padEnd(maxFrac, "0");
  if (padA !== padB) return padA < padB ? -1 : 1;
  return 0;
}

function pickHigherDecimalString(a: string | undefined, b: string | undefined): string | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  if (!DECIMAL_STR_RE.test(a)) return DECIMAL_STR_RE.test(b) ? b : undefined;
  if (!DECIMAL_STR_RE.test(b)) return a;
  return compareDecimalStrings(b, a) > 0 ? b : a;
}

function getOutboxRank(status: unknown): number {
  if (typeof status !== "string" || !Object.prototype.hasOwnProperty.call(OUTBOX_STATUS_RANK, status)) {
    throw new RangeError(`Invalid Paymos outbox sync_status "${String(status)}".`);
  }
  return OUTBOX_STATUS_RANK[status as PaymosOutboxSyncStatus];
}

function canonicalizeChannelNetworksKey(
  networks: PaymosPaymentChannelDoc["networks"],
): string {
  const normalized = [...networks]
    .map((net) => ({
      network: net.network,
      status: net.status,
      ...(net.address !== undefined ? { address: net.address } : {}),
      tokens: [...net.tokens]
        .map((tok) => ({
          symbol: tok.symbol,
          ...(tok.minimum_deposit !== undefined ? { minimum_deposit: tok.minimum_deposit } : {}),
        }))
        .sort((x, y) => (x.symbol < y.symbol ? -1 : x.symbol > y.symbol ? 1 : 0)),
    }))
    .sort((x, y) => (x.network < y.network ? -1 : x.network > y.network ? 1 : 0));
  return JSON.stringify(normalized);
}

/**
 * Deterministic monotonic merge function for conflicting Paymos invoice states:
 *
 * 1. **Immutable `is_test` partition isolation:** Throws {@link PaymosPartitionMismatchError}
 *    if Sandbox (`is_test: true`) and Production (`is_test: false`) records ever collide.
 * 2. **Monotonic status precedence:** Terminal states (`paid`, `paid_over`, `underpaid`,
 *    `expired`, `cancelled`) strictly dominate open states (`awaiting_client`,
 *    `awaiting_payment`, `confirming`, `underpaid_waiting`). Stale offline writes can NEVER
 *    downgrade a settled `paid`/`paid_over` invoice back to `awaiting_payment`.
 * 3. **Late payment annotation:** Preserves `paid_late_at` on terminal `expired`/`underpaid`
 *    invoices without mutating their terminal status.
 * 4. **Settled delete protection:** Prevents local soft-deletes from erasing terminal master
 *    invoices.
 * 5. **Local POS note preservation:** Preserves cashier `pos_note` from the local document
 *    when the authoritative state carries no note.
 */
export function resolvePaymosInvoiceConflict(
  input: PaymosRxConflictHandlerInput<PaymosInvoiceDoc>,
): RxWithDeleted<PaymosInvoiceDoc> {
  const master = input.realMasterState;
  const local = input.newDocumentState;

  if (!master || !local) {
    throw new RangeError("Conflict resolution requires both realMasterState and newDocumentState.");
  }
  if (master.id !== local.id) {
    throw new RangeError(
      `Cannot resolve conflict across different invoice identifiers ("${master.id}" vs "${local.id}").`,
    );
  }
  if (typeof master.is_test !== "boolean" || typeof local.is_test !== "boolean") {
    throw new RangeError("Conflict input must include explicit boolean is_test partition fields.");
  }
  if (master.is_test !== local.is_test) {
    throw new PaymosPartitionMismatchError(
      `Refusing to merge Paymos invoice "${master.id}" across Production and Sandbox partitions (master is_test=${String(master.is_test)}, local is_test=${String(local.is_test)}).`,
    );
  }
  if (!isPaymosInvoiceStatus(master.status) || !isPaymosInvoiceStatus(local.status)) {
    throw new RangeError("Conflict input contains an invalid Paymos wire InvoiceStatus.");
  }

  const masterTerminal = isPaymosTerminalInvoiceStatus(master.status);
  const localTerminal = isPaymosTerminalInvoiceStatus(local.status);
  const masterRank = PAYMOS_INVOICE_STATUS_RANK[master.status];
  const localRank = PAYMOS_INVOICE_STATUS_RANK[local.status];

  let winner: RxWithDeleted<PaymosInvoiceDoc>;
  let loser: RxWithDeleted<PaymosInvoiceDoc>;

  if (masterTerminal && !localTerminal) {
    // Master reached terminal state (e.g. paid / paid_over / expired) — NEVER downgrade.
    winner = master;
    loser = local;
  } else if (!masterTerminal && localTerminal) {
    // Local already recorded a terminal state — monotonic precedence preserves it.
    winner = local;
    loser = master;
  } else if (masterTerminal && localTerminal) {
    // Both terminal: settled beats non-settled; otherwise server master wins authoritatively.
    const masterSettled = isPaymosSettledInvoiceStatus(master.status);
    const localSettled = isPaymosSettledInvoiceStatus(local.status);
    if (!masterSettled && localSettled) {
      winner = local;
      loser = master;
    } else {
      winner = master;
      loser = local;
    }
  } else {
    // Both open: higher monotonic rank wins; on equal open rank (e.g. confirming <-> underpaid_waiting
    // or same open status), strictly newer updated_at wins so live transitions & edits never deadlock.
    if (localRank > masterRank) {
      winner = local;
      loser = master;
    } else if (localRank === masterRank && local.updated_at > master.updated_at) {
      winner = local;
      loser = master;
    } else {
      winner = master;
      loser = local;
    }
  }

  const winnerTerminal = isPaymosTerminalInvoiceStatus(winner.status);
  const mergedUpdatedAt = Math.max(master.updated_at, local.updated_at);
  // Terminal/settled winners MUST NEVER be soft-deleted (nor inherit _deleted: true from an older master).
  const mergedDeleted = winnerTerminal ? false : winner._deleted === true;

  // Always preserve immutable financial identity fields from master even when local outranks status,
  // and omit winner checkout/payment URLs so only strictly validated URLs survive merge.
  const { hosted_checkout_url: _discardCheckout, payment_url: _discardPayment, ...winnerRest } =
    winner;
  const merged: RxWithDeleted<PaymosInvoiceDoc> = stripUndefinedFields({
    ...winnerRest,
    id: master.id,
    project_id: master.project_id,
    amount: master.amount,
    currency: master.currency,
    created_at: master.created_at,
    is_final: winner.is_final || winnerTerminal,
    is_test: master.is_test,
    updated_at: mergedUpdatedAt,
    _deleted: mergedDeleted,
  });

  // Monotonically retain the higher exact fixed-decimal payment_received when present.
  const bestReceived = pickHigherDecimalString(master.payment_received, local.payment_received);
  if (bestReceived !== undefined) {
    merged.payment_received = bestReceived;
  }
  if (merged.payment_address === undefined && typeof loser.payment_address === "string") {
    merged.payment_address = loser.payment_address;
  }
  if (merged.payment_expected === undefined && typeof loser.payment_expected === "string") {
    merged.payment_expected = loser.payment_expected;
  }

  // Preserve paid_late_at annotation on terminal expired/underpaid invoices without changing status.
  if (winner.status === "expired" || winner.status === "underpaid") {
    const paidLateAt = master.paid_late_at ?? local.paid_late_at;
    if (paidLateAt !== undefined) {
      merged.paid_late_at = paidLateAt;
    }
  }

  // Preserve latest webhook event_id when same-status monotonic enrichment (e.g. invoice.paid_late) lands.
  if (
    loser.last_event_id !== undefined &&
    (merged.last_event_id === undefined ||
      (loser.status === winner.status && loser.updated_at >= winner.updated_at))
  ) {
    merged.last_event_id = loser.last_event_id;
  }

  // Preserve completed_at when winner is terminal and lacks it.
  if (winnerTerminal && merged.completed_at === undefined && loser.completed_at !== undefined) {
    merged.completed_at = loser.completed_at;
  }

  // Preserve safe POS cashier note: adopt explicit local pos_note update when master didn't concurrently change it.
  const assumedNote = input.assumedMasterState?.pos_note;
  const localChangedNote =
    typeof local.pos_note === "string" &&
    local.pos_note.length > 0 &&
    local.pos_note !== assumedNote &&
    master.pos_note === assumedNote;
  if (localChangedNote) {
    merged.pos_note = redactAndTruncate(local.pos_note, 512);
  } else if (
    merged.pos_note === undefined &&
    typeof loser.pos_note === "string" &&
    loser.pos_note.length > 0
  ) {
    merged.pos_note = redactAndTruncate(loser.pos_note, 512);
  }

  // Strictly validate checkout & payment URLs from [winner, loser] against master.id.
  for (const candidate of [winner.hosted_checkout_url, loser.hosted_checkout_url]) {
    if (typeof candidate === "string") {
      const checked = validateCheckoutUrl(candidate);
      if (checked.valid && checked.invoiceId === master.id) {
        merged.hosted_checkout_url = checked.canonicalUrl;
        break;
      }
    }
  }
  for (const candidate of [winner.payment_url, loser.payment_url]) {
    if (typeof candidate === "string") {
      const checked = validateCheckoutUrl(candidate);
      if (checked.valid && checked.invoiceId === master.id) {
        merged.payment_url = checked.url;
        break;
      }
    }
  }

  return merged;
}

/**
 * Custom RxDB `RxConflictHandler<PaymosInvoiceDoc>` enforcing Paymos monotonic
 * invoice state precedence and immutable `is_test` partition isolation.
 *
 * Pass directly to `db.addCollections({ invoices: { schema: PAYMOS_INVOICE_RX_SCHEMA, conflictHandler: mergePaymosInvoiceConflictHandler } })`.
 */
export const mergePaymosInvoiceConflictHandler: PaymosRxConflictHandler<PaymosInvoiceDoc> =
  Object.freeze({
    isEqual(
      a: RxWithDeleted<PaymosInvoiceDoc>,
      b: RxWithDeleted<PaymosInvoiceDoc>,
      _context?: string,
    ): boolean {
      return arePaymosInvoicesEqual(a, b);
    },
    resolve(
      input: PaymosRxConflictHandlerInput<PaymosInvoiceDoc>,
      _context?: string,
    ): RxWithDeleted<PaymosInvoiceDoc> {
      return resolvePaymosInvoiceConflict(input);
    },
  });

function areOutboxDocsEqual(
  a: RxWithDeleted<PaymosOutboxDoc>,
  b: RxWithDeleted<PaymosOutboxDoc>,
): boolean {
  if (a === b) return true;
  return (
    a._deleted === b._deleted &&
    a.id === b.id &&
    a.project_id === b.project_id &&
    a.external_order_id === b.external_order_id &&
    a.amount === b.amount &&
    a.currency === b.currency &&
    a.sync_status === b.sync_status &&
    a.is_test === b.is_test &&
    a.attempts === b.attempts &&
    a.created_at === b.created_at &&
    a.updated_at === b.updated_at &&
    (a.network ?? undefined) === (b.network ?? undefined) &&
    (a.payment_currency ?? undefined) === (b.payment_currency ?? undefined) &&
    (a.pos_note ?? undefined) === (b.pos_note ?? undefined) &&
    (a.remote_invoice_id ?? undefined) === (b.remote_invoice_id ?? undefined) &&
    (a.hosted_checkout_url ?? undefined) === (b.hosted_checkout_url ?? undefined) &&
    (a.last_error_code ?? undefined) === (b.last_error_code ?? undefined) &&
    (a.last_error_detail ?? undefined) === (b.last_error_detail ?? undefined) &&
    lineItemsEqual(a.products, b.products)
  );
}

/**
 * Custom RxDB `RxConflictHandler<PaymosOutboxDoc>` for offline POS outbox sync.
 *
 * Automatically adopts server-assigned `remote_invoice_id`, `hosted_checkout_url`, and
 * `sync_status: "completed"` returned after pushing a pending offline POS order.
 */
export const mergePaymosOutboxConflictHandler: PaymosRxConflictHandler<PaymosOutboxDoc> =
  Object.freeze({
    isEqual(
      a: RxWithDeleted<PaymosOutboxDoc>,
      b: RxWithDeleted<PaymosOutboxDoc>,
      _context?: string,
    ): boolean {
      return areOutboxDocsEqual(a, b);
    },
    resolve(
      input: PaymosRxConflictHandlerInput<PaymosOutboxDoc>,
      _context?: string,
    ): RxWithDeleted<PaymosOutboxDoc> {
      const master = input.realMasterState;
      const local = input.newDocumentState;
      if (!master || !local) {
        throw new RangeError("Outbox conflict resolution requires realMasterState and newDocumentState.");
      }
      if (master.id !== local.id) {
        throw new RangeError(
          `Cannot resolve outbox conflict across different identifiers ("${master.id}" vs "${local.id}").`,
        );
      }
      if (typeof master.is_test !== "boolean" || typeof local.is_test !== "boolean") {
        throw new RangeError("Outbox conflict input must include explicit boolean is_test partition fields.");
      }
      if (master.is_test !== local.is_test) {
        throw new PaymosPartitionMismatchError(
          `Refusing to merge Paymos outbox entry "${master.id}" across Production and Sandbox partitions.`,
        );
      }
      const masterRank = getOutboxRank(master.sync_status);
      const localRank = getOutboxRank(local.sync_status);
      const winner = masterRank >= localRank ? master : local;
      const resolvedRemoteId = master.remote_invoice_id ?? local.remote_invoice_id;
      let resolvedCheckoutUrl: string | undefined;
      for (const candidate of [master.hosted_checkout_url, local.hosted_checkout_url]) {
        if (typeof candidate === "string") {
          const checked = validateCheckoutUrl(candidate);
          if (checked.valid && (resolvedRemoteId === undefined || checked.invoiceId === resolvedRemoteId)) {
            resolvedCheckoutUrl = checked.canonicalUrl;
            break;
          }
        }
      }
      const winnerCompleted = winner.sync_status === "completed";
      const {
        hosted_checkout_url: _discardOutboxCheckout,
        remote_invoice_id: _discardRemoteId,
        ...winnerRest
      } = winner;
      const merged: RxWithDeleted<PaymosOutboxDoc> = stripUndefinedFields({
        ...winnerRest,
        id: master.id,
        project_id: master.project_id,
        is_test: master.is_test,
        attempts: Math.max(master.attempts, local.attempts),
        updated_at: Math.max(master.updated_at, local.updated_at),
        ...(resolvedRemoteId !== undefined ? { remote_invoice_id: resolvedRemoteId } : {}),
        ...(resolvedCheckoutUrl !== undefined ? { hosted_checkout_url: resolvedCheckoutUrl } : {}),
        _deleted: winnerCompleted
          ? master.sync_status === "completed" && master._deleted === true
          : winner._deleted === true,
      });
      return merged;
    },
  });

/**
 * Custom RxDB `RxConflictHandler<PaymosPaymentChannelDoc>` enforcing server authority
 * and immutable `is_test` partition isolation on Payment Channels.
 */
export const mergePaymosPaymentChannelConflictHandler: PaymosRxConflictHandler<PaymosPaymentChannelDoc> =
  Object.freeze({
    isEqual(
      a: RxWithDeleted<PaymosPaymentChannelDoc>,
      b: RxWithDeleted<PaymosPaymentChannelDoc>,
      _context?: string,
    ): boolean {
      if (a === b) return true;
      return (
        a._deleted === b._deleted &&
        a.id === b.id &&
        a.project_id === b.project_id &&
        a.external_id === b.external_id &&
        a.status === b.status &&
        a.is_accepting_payments === b.is_accepting_payments &&
        a.is_fully_provisioned === b.is_fully_provisioned &&
        a.is_test === b.is_test &&
        a.created_at === b.created_at &&
        a.updated_at === b.updated_at &&
        (a.applied_fee_percent ?? undefined) === (b.applied_fee_percent ?? undefined) &&
        (a.customer_fee_percent ?? undefined) === (b.customer_fee_percent ?? undefined) &&
        (a.primary_network ?? undefined) === (b.primary_network ?? undefined) &&
        canonicalizeChannelNetworksKey(a.networks) === canonicalizeChannelNetworksKey(b.networks)
      );
    },
    resolve(
      input: PaymosRxConflictHandlerInput<PaymosPaymentChannelDoc>,
      _context?: string,
    ): RxWithDeleted<PaymosPaymentChannelDoc> {
      const master = input.realMasterState;
      const local = input.newDocumentState;
      if (!master || !local) {
        throw new RangeError(
          "Payment channel conflict resolution requires realMasterState and newDocumentState.",
        );
      }
      if (master.id !== local.id) {
        throw new RangeError(
          `Cannot resolve payment channel conflict across different identifiers ("${master.id}" vs "${local.id}").`,
        );
      }
      if (typeof master.is_test !== "boolean" || typeof local.is_test !== "boolean") {
        throw new RangeError(
          "Payment channel conflict input must include explicit boolean is_test partition fields.",
        );
      }
      if (master.is_test !== local.is_test) {
        throw new PaymosPartitionMismatchError(
          `Refusing to merge Paymos payment channel "${master.id}" across Production and Sandbox partitions.`,
        );
      }
      return stripUndefinedFields({
        ...master,
        updated_at: Math.max(master.updated_at, local.updated_at),
      });
    },
  });

/** Helper options for `collection.findOpenPaymosInvoices` / `findSettledPaymosInvoices`. */
export interface PaymosCollectionQueryOptions {
  readonly isTest?: boolean | undefined;
  readonly limit?: number | undefined;
}

/**
 * Prototype methods added onto `RxCollection` by {@link RxDBPaymosPlugin}.
 */
export interface PaymosRxCollectionMethods {
  canTransitionPaymosInvoiceStatus: (
    current: PaymosInvoiceStatus,
    next: PaymosInvoiceStatus,
  ) => boolean;
  findOpenPaymosInvoices: (options?: PaymosCollectionQueryOptions) => Promise<unknown[]>;
  findSettledPaymosInvoices: (options?: PaymosCollectionQueryOptions) => Promise<unknown[]>;
  findPendingPaymosOutbox: (options?: PaymosCollectionQueryOptions) => Promise<unknown[]>;
  enqueuePaymosInvoice: (input: CreatePaymosOutboxInput) => Promise<unknown>;
  verifyPaymosInvoiceTransition: (
    invoiceId: string,
    nextStatus: PaymosInvoiceStatus,
  ) => Promise<boolean>;
}

/**
 * Prototype methods added onto `RxDocument` by {@link RxDBPaymosPlugin}.
 */
export interface PaymosRxDocumentMethods {
  canTransitionPaymosStatus: (nextStatus: PaymosInvoiceStatus) => boolean;
  isPaymosTerminal: () => boolean;
  isPaymosSettled: () => boolean;
}

function buildPartitionedSelector(
  baseSelector: Record<string, unknown>,
  options?: PaymosCollectionQueryOptions,
): Record<string, unknown> {
  if (typeof options?.isTest === "boolean") {
    return { ...baseSelector, is_test: options.isTest };
  }
  return baseSelector;
}

/**
 * Idiomatic RxDB plugin (`addRxPlugin(RxDBPaymosPlugin)`) adding Paymos monotonic
 * invoice transition guards and local-first POS query/outbox helpers onto
 * `RxCollection` and `RxDocument` prototypes.
 */
export const RxDBPaymosPlugin: PaymosRxPlugin = Object.freeze({
  name: "paymos",
  rxdb: true as const,
  prototypes: Object.freeze({
    RxCollection(proto: Record<string, unknown>): void {
      proto.canTransitionPaymosInvoiceStatus = function canTransitionPaymosInvoiceStatusMethod(
        current: PaymosInvoiceStatus,
        next: PaymosInvoiceStatus,
      ): boolean {
        return canTransitionPaymosInvoiceStatus(current, next);
      };

      proto.findOpenPaymosInvoices = async function findOpenPaymosInvoicesMethod(
        this: { find: (query: Record<string, unknown>) => { exec: () => Promise<unknown[]> } },
        options?: PaymosCollectionQueryOptions,
      ): Promise<unknown[]> {
        const query: Record<string, unknown> = {
          selector: buildPartitionedSelector(
            { status: { $in: [...PAYMOS_OPEN_INVOICE_STATUSES] } },
            options,
          ),
        };
        if (typeof options?.limit === "number" && Number.isInteger(options.limit) && options.limit > 0) {
          query.limit = options.limit;
        }
        return this.find(query).exec();
      };

      proto.findSettledPaymosInvoices = async function findSettledPaymosInvoicesMethod(
        this: { find: (query: Record<string, unknown>) => { exec: () => Promise<unknown[]> } },
        options?: PaymosCollectionQueryOptions,
      ): Promise<unknown[]> {
        const query: Record<string, unknown> = {
          selector: buildPartitionedSelector(
            { status: { $in: [...PAYMOS_SETTLED_INVOICE_STATUSES] } },
            options,
          ),
        };
        if (typeof options?.limit === "number" && Number.isInteger(options.limit) && options.limit > 0) {
          query.limit = options.limit;
        }
        return this.find(query).exec();
      };

      proto.findPendingPaymosOutbox = async function findPendingPaymosOutboxMethod(
        this: { find: (query: Record<string, unknown>) => { exec: () => Promise<unknown[]> } },
        options?: PaymosCollectionQueryOptions,
      ): Promise<unknown[]> {
        const query: Record<string, unknown> = {
          selector: buildPartitionedSelector({ sync_status: "pending" }, options),
          sort: [{ created_at: "asc" }],
        };
        if (typeof options?.limit === "number" && Number.isInteger(options.limit) && options.limit > 0) {
          query.limit = options.limit;
        }
        return this.find(query).exec();
      };

      proto.enqueuePaymosInvoice = async function enqueuePaymosInvoiceMethod(
        this: { insert: (doc: PaymosOutboxDoc) => Promise<unknown> },
        input: CreatePaymosOutboxInput,
      ): Promise<unknown> {
        const outboxDoc = createPaymosOutboxEntry(input);
        return this.insert(outboxDoc);
      };

      proto.verifyPaymosInvoiceTransition = async function verifyPaymosInvoiceTransitionMethod(
        this: {
          findOne: (id: string) => { exec: () => Promise<{ status?: unknown } | null> };
        },
        invoiceId: string,
        nextStatus: PaymosInvoiceStatus,
      ): Promise<boolean> {
        const existing = await this.findOne(invoiceId).exec();
        if (!existing || !isPaymosInvoiceStatus(existing.status)) return false;
        return canTransitionPaymosInvoiceStatus(existing.status, nextStatus);
      };
    },

    RxDocument(proto: Record<string, unknown>): void {
      proto.canTransitionPaymosStatus = function canTransitionPaymosStatusMethod(
        this: { status?: unknown },
        nextStatus: PaymosInvoiceStatus,
      ): boolean {
        if (!isPaymosInvoiceStatus(this.status)) return false;
        return canTransitionPaymosInvoiceStatus(this.status, nextStatus);
      };

      proto.isPaymosTerminal = function isPaymosTerminalMethod(this: { status?: unknown }): boolean {
        return isPaymosTerminalInvoiceStatus(this.status);
      };

      proto.isPaymosSettled = function isPaymosSettledMethod(this: { status?: unknown }): boolean {
        return isPaymosSettledInvoiceStatus(this.status);
      };
    },
  }),
});

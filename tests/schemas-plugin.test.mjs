import assert from "node:assert/strict";
import test from "node:test";

import {
  canTransitionPaymosInvoiceStatus,
  createPaymosOutboxEntry,
  mergePaymosInvoiceConflictHandler,
  mergePaymosOutboxConflictHandler,
  mergePaymosPaymentChannelConflictHandler,
  normalizeWireInvoiceToDoc,
  normalizeWirePaymentChannelToDoc,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_INVOICE_RX_SCHEMA,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_OUTBOX_RX_SCHEMA,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA,
  PaymosPartitionMismatchError,
  RxDBPaymosPlugin,
} from "../dist/esm/index.js";

test("schemas: PAYMOS_INVOICE_RX_SCHEMA locks enums, indexes, string amounts, and immutable is_test", () => {
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.version, 0);
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.primaryKey, "id");
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.additionalProperties, false);

  // Exact 9 wire invoice statuses
  assert.deepEqual(PAYMOS_INVOICE_RX_SCHEMA.properties.status.enum, [...PAYMOS_INVOICE_STATUSES]);
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.status.enum.length, 9);

  // Exact 50 currencies (45 fiats + 4 stablecoins + XAUT)
  assert.deepEqual(PAYMOS_INVOICE_RX_SCHEMA.properties.currency.enum, [...PAYMOS_CURRENCIES]);
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.currency.enum.length, 50);

  // Exact 13 mainnet deposit networks
  assert.deepEqual(PAYMOS_INVOICE_RX_SCHEMA.properties.network.enum, [...PAYMOS_DEPOSIT_NETWORKS]);
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.network.enum.length, 13);

  // Fixed-decimal string amounts (never float/number)
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.amount.type, "string");
  assert.ok(PAYMOS_INVOICE_RX_SCHEMA.properties.amount.pattern);

  // Immutable environment partition
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.is_test.type, "boolean");
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.is_test.final, true);

  // Required indexes
  assert.deepEqual(PAYMOS_INVOICE_RX_SCHEMA.indexes, [
    ["status", "updated_at"],
    ["external_order_id"],
    ["is_test", "updated_at"],
  ]);

  // All indexed fields have RxDB-required bounds (maxLength / minimum / maximum / multipleOf)
  assert.ok(PAYMOS_INVOICE_RX_SCHEMA.properties.id.maxLength > 0);
  assert.ok(PAYMOS_INVOICE_RX_SCHEMA.properties.status.maxLength > 0);
  assert.ok(PAYMOS_INVOICE_RX_SCHEMA.properties.external_order_id.maxLength > 0);
  assert.equal(PAYMOS_INVOICE_RX_SCHEMA.properties.updated_at.multipleOf, 1);
  assert.equal(typeof PAYMOS_INVOICE_RX_SCHEMA.properties.updated_at.minimum, "number");
  assert.equal(typeof PAYMOS_INVOICE_RX_SCHEMA.properties.updated_at.maximum, "number");

  // Never uses reserved RxDB document field names
  assert.equal("deleted" in PAYMOS_INVOICE_RX_SCHEMA.properties, false);
  assert.equal("synced" in PAYMOS_INVOICE_RX_SCHEMA.properties, false);
});

test("schemas: PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA locks to 11 networks (excludes deposit-only NEAR and SUI)", () => {
  assert.equal(PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA.version, 0);
  assert.equal(PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA.primaryKey, "id");
  assert.equal(PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA.properties.is_test.final, true);

  const networkEnum =
    PAYMOS_PAYMENT_CHANNEL_RX_SCHEMA.properties.networks.items.properties.network.enum;
  assert.deepEqual(networkEnum, [...PAYMOS_PAYMENT_CHANNEL_NETWORKS]);
  assert.equal(networkEnum.length, 11);
  assert.equal(networkEnum.includes("NEAR"), false);
  assert.equal(networkEnum.includes("SUI"), false);

  assert.throws(
    () =>
      normalizeWirePaymentChannelToDoc({
        id: "pch_1",
        project_id: "prj_1",
        external_id: "cust_1",
        status: "active",
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: true,
        networks: [{ network: "NEAR", status: "active", tokens: [] }],
        created_at: 1700000000,
        updated_at: 1700000000,
      }),
    /not supported for Paymos Payment Channels/i,
  );

  assert.throws(
    () =>
      normalizeWirePaymentChannelToDoc({
        id: "pch_2",
        project_id: "prj_1",
        external_id: "cust_2",
        status: "active",
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: true,
        networks: [{ network: "SUI", status: "active", tokens: [] }],
        created_at: 1700000000,
        updated_at: 1700000000,
      }),
    /not supported for Paymos Payment Channels/i,
  );
});

test("schemas: PAYMOS_OUTBOX_RX_SCHEMA & createPaymosOutboxEntry validate offline POS queue entries", () => {
  assert.equal(PAYMOS_OUTBOX_RX_SCHEMA.version, 0);
  assert.equal(PAYMOS_OUTBOX_RX_SCHEMA.primaryKey, "id");
  assert.equal("synced" in PAYMOS_OUTBOX_RX_SCHEMA.properties, false);
  assert.equal("deleted" in PAYMOS_OUTBOX_RX_SCHEMA.properties, false);

  const entry = createPaymosOutboxEntry({
    project_id: "prj_pos_1",
    external_order_id: "pos-001",
    amount: "19.99",
    currency: "USD",
    network: "TRC20",
    is_test: true,
    pos_note: "Counter #2",
    nowSeconds: 1700000100,
  });
  assert.equal(entry.sync_status, "pending");
  assert.equal(entry.amount, "19.99");
  assert.equal(entry.currency, "USD");
  assert.equal(entry.is_test, true);
  assert.equal(entry.attempts, 0);

  // Rejects float amounts & invalid minor-unit precision
  assert.throws(() =>
    createPaymosOutboxEntry({
      project_id: "prj_pos_1",
      external_order_id: "pos-float",
      amount: 19.99,
      currency: "USD",
      is_test: true,
    }),
  );
  assert.throws(() =>
    createPaymosOutboxEntry({
      project_id: "prj_pos_1",
      external_order_id: "pos-jpy",
      amount: "100.50",
      currency: "JPY",
      is_test: true,
    }),
  );
  // Gold-backed XAUT supports 6 decimal places
  const xaut = createPaymosOutboxEntry({
    project_id: "prj_pos_1",
    external_order_id: "pos-xaut",
    amount: "0.025000",
    currency: "XAUT",
    is_test: false,
    nowSeconds: 1700000100,
  });
  assert.equal(xaut.amount, "0.025000");
  assert.equal(xaut.currency, "XAUT");
});

test("conflictHandler: stale offline updates NEVER downgrade settled paid/paid_over invoices", () => {
  const masterPaid = {
    id: "inv_100",
    project_id: "prj_1",
    status: "paid",
    is_final: true,
    is_test: false,
    external_order_id: "order-100",
    amount: "42.00",
    currency: "USD",
    hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_100",
    created_at: 1700000000,
    updated_at: 1700000200,
    completed_at: 1700000200,
    _deleted: false,
  };

  const staleOffline = {
    id: "inv_100",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: false,
    external_order_id: "order-100",
    amount: "42.00",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000250, // even with a newer client clock!
    pos_note: "Table 4 cash register",
    _deleted: true, // even attempting local soft-delete!
  };

  assert.equal(mergePaymosInvoiceConflictHandler.isEqual(masterPaid, staleOffline, "test"), false);
  const resolved = mergePaymosInvoiceConflictHandler.resolve(
    {
      assumedMasterState: { ...staleOffline, _deleted: false },
      realMasterState: masterPaid,
      newDocumentState: staleOffline,
    },
    "test",
  );

  assert.equal(resolved.status, "paid");
  assert.equal(resolved.is_final, true);
  assert.equal(resolved._deleted, false);
  assert.equal(resolved.completed_at, 1700000200);
  assert.equal(resolved.pos_note, "Table 4 cash register");
  assert.equal(resolved.updated_at, 1700000250);

  // paid_over also cannot be downgraded
  const masterPaidOver = { ...masterPaid, status: "paid_over" };
  const resolvedOver = mergePaymosInvoiceConflictHandler.resolve(
    {
      realMasterState: masterPaidOver,
      newDocumentState: { ...staleOffline, status: "confirming", _deleted: false },
    },
    "test",
  );
  assert.equal(resolvedOver.status, "paid_over");
  assert.equal(resolvedOver.is_final, true);
});

test("conflictHandler: enforces immutable is_test partition isolation and preserves paid_late_at", () => {
  const prodDoc = {
    id: "inv_part",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: false,
    external_order_id: "ord-part",
    amount: "10.00",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000010,
    _deleted: false,
  };
  const sandboxDoc = { ...prodDoc, is_test: true };

  assert.throws(
    () =>
      mergePaymosInvoiceConflictHandler.resolve(
        { realMasterState: prodDoc, newDocumentState: sandboxDoc },
        "test",
      ),
    (err) => err instanceof PaymosPartitionMismatchError,
  );

  // invoice.paid_late preserves terminal expired status AND paid_late_at
  const expiredWithLate = {
    ...prodDoc,
    status: "expired",
    is_final: true,
    paid_late_at: 1700000999,
    updated_at: 1700000999,
  };
  const staleOpen = { ...prodDoc, status: "awaiting_payment", updated_at: 1700001000 };
  const resolvedLate = mergePaymosInvoiceConflictHandler.resolve(
    { realMasterState: expiredWithLate, newDocumentState: staleOpen },
    "test",
  );
  assert.equal(resolvedLate.status, "expired");
  assert.equal(resolvedLate.is_final, true);
  assert.equal(resolvedLate.paid_late_at, 1700000999);

  // Outbox & Payment Channel conflict handlers also enforce is_test partition
  assert.throws(
    () =>
      mergePaymosOutboxConflictHandler.resolve(
        {
          realMasterState: { ...createPaymosOutboxEntry({ id: "ob_part_1", project_id: "prj_1", external_order_id: "o1", amount: "5.00", currency: "USD", is_test: false, nowSeconds: 1700000000 }), _deleted: false },
          newDocumentState: { ...createPaymosOutboxEntry({ id: "ob_part_1", project_id: "prj_1", external_order_id: "o1", amount: "5.00", currency: "USD", is_test: true, nowSeconds: 1700000000 }), _deleted: false },
        },
        "test",
      ),
    (err) => err instanceof PaymosPartitionMismatchError,
  );

  assert.throws(
    () =>
      mergePaymosPaymentChannelConflictHandler.resolve(
        {
          realMasterState: normalizeWirePaymentChannelToDoc({
            id: "pch_x",
            project_id: "prj_1",
            external_id: "cust_x",
            status: "active",
            is_accepting_payments: true,
            is_fully_provisioned: true,
            is_test: false,
            networks: [],
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          newDocumentState: normalizeWirePaymentChannelToDoc({
            id: "pch_x",
            project_id: "prj_1",
            external_id: "cust_x",
            status: "active",
            is_accepting_payments: true,
            is_fully_provisioned: true,
            is_test: true,
            networks: [],
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        },
        "test",
      ),
    (err) => err instanceof PaymosPartitionMismatchError,
  );
});

test("plugin: RxDBPaymosPlugin exposes canonical RxPlugin contract and extends prototypes", () => {
  assert.equal(RxDBPaymosPlugin.name, "paymos");
  assert.equal(RxDBPaymosPlugin.rxdb, true);
  assert.equal(typeof RxDBPaymosPlugin.prototypes?.RxCollection, "function");
  assert.equal(typeof RxDBPaymosPlugin.prototypes?.RxDocument, "function");

  const colProto = {};
  const docProto = {};
  RxDBPaymosPlugin.prototypes.RxCollection(colProto);
  RxDBPaymosPlugin.prototypes.RxDocument(docProto);

  assert.equal(colProto.canTransitionPaymosInvoiceStatus("awaiting_payment", "paid"), true);
  assert.equal(colProto.canTransitionPaymosInvoiceStatus("paid", "awaiting_payment"), false);
  assert.equal(canTransitionPaymosInvoiceStatus("paid_over", "expired"), false);

  const mockDoc = Object.assign(Object.create(docProto), { status: "paid" });
  assert.equal(mockDoc.isPaymosTerminal(), true);
  assert.equal(mockDoc.isPaymosSettled(), true);
  assert.equal(mockDoc.canTransitionPaymosStatus("awaiting_payment"), false);
  assert.equal(mockDoc.canTransitionPaymosStatus("paid"), true);
});

test("schemas: normalizeWireInvoiceToDoc validates hosted_checkout_url strictly", () => {
  const valid = normalizeWireInvoiceToDoc({
    invoice_id: "inv_abc",
    project_id: "prj_1",
    status: "awaiting_client",
    is_final: false,
    is_test: true,
    payment_url: "https://pay.paymos.io/i/inv_abc",
    order: { external_id: "ord_1", amount: "25.00", currency: "USD" },
    created_at: 1700000000,
    updated_at: 1700000000,
  });
  assert.equal(valid.id, "inv_abc");
  assert.equal(valid.hosted_checkout_url, "https://checkout.paymos.io/invoice/inv_abc");
  assert.equal(valid.payment_url, "https://pay.paymos.io/i/inv_abc");
  assert.equal(valid._deleted, false);

  assert.throws(
    () =>
      normalizeWireInvoiceToDoc({
        invoice_id: "inv_abc",
        project_id: "prj_1",
        status: "awaiting_client",
        is_final: false,
        is_test: true,
        payment_url: "https://evil.example/invoice/inv_abc",
        amount: "25.00",
        currency: "USD",
        created_at: 1700000000,
        updated_at: 1700000000,
      }),
    /hosted_checkout_url/i,
  );
});

test("conflictHandler [HIGH-5, HIGH-6, MEDIUM-3, LOW-2]: settled _deleted=false, proto guards, confirming<->underpaid_waiting, immutable financial fields, order-independent channel equality", () => {
  const baseOpen = {
    id: "inv_conf_1",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    external_order_id: "ord_conf_1",
    amount: "99.99",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000010,
    _deleted: true, // older open master soft-deleted
  };

  // [HIGH-5] + [MEDIUM-3]: local settled winner NEVER inherits _deleted:true,
  // NEVER inherits spoofed checkout URL, and preserves immutable financial fields from master!
  const localPaidTampered = Object.defineProperty(
    {
      ...baseOpen,
      status: "paid",
      is_final: true,
      amount: "0.01", // tampered amount
      currency: "EUR", // tampered currency
      project_id: "prj_evil", // tampered project_id
      created_at: 1700099999, // tampered created_at
      updated_at: 1700000020,
      _deleted: false,
    },
    "__proto__",
    { value: { polluted: true }, enumerable: true },
  );
  const masterWithSpoofedUrl = {
    ...baseOpen,
    hosted_checkout_url: "https://evil.example/invoice/inv_conf_1",
    payment_url: "https://evil.example/i/inv_conf_1",
  };
  const resolvedSettled = mergePaymosInvoiceConflictHandler.resolve(
    { realMasterState: masterWithSpoofedUrl, newDocumentState: localPaidTampered },
    "test",
  );
  assert.equal(resolvedSettled.status, "paid");
  assert.equal(resolvedSettled._deleted, false);
  assert.equal(resolvedSettled.amount, "99.99");
  assert.equal(resolvedSettled.currency, "USD");
  assert.equal(resolvedSettled.project_id, "prj_1");
  assert.equal(resolvedSettled.created_at, 1700000000);
  assert.equal(resolvedSettled.hosted_checkout_url, undefined);
  assert.equal(resolvedSettled.payment_url, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(resolvedSettled, "__proto__"), false);
  assert.equal(({}).polluted, undefined);

  // [HIGH-5]: Outbox status rank uses own property check (rejects "toString" / "constructor")
  const obBase = {
    ...createPaymosOutboxEntry({
      id: "ob_rank_1",
      project_id: "prj_1",
      external_order_id: "o_rank",
      amount: "10.00",
      currency: "USD",
      is_test: true,
      nowSeconds: 1700000000,
    }),
    _deleted: false,
  };
  assert.throws(
    () =>
      mergePaymosOutboxConflictHandler.resolve(
        { realMasterState: obBase, newDocumentState: { ...obBase, sync_status: "toString" } },
        "test",
      ),
    RangeError,
  );
  // Outbox & PaymentChannel enforce matching id & boolean is_test
  assert.throws(
    () =>
      mergePaymosOutboxConflictHandler.resolve(
        { realMasterState: obBase, newDocumentState: { ...obBase, id: "ob_other" } },
        "test",
      ),
    RangeError,
  );
  assert.throws(
    () =>
      mergePaymosOutboxConflictHandler.resolve(
        { realMasterState: obBase, newDocumentState: { ...obBase, is_test: "true" } },
        "test",
      ),
    RangeError,
  );

  // [HIGH-6]: confirming <-> underpaid_waiting equal rank breaks tie by newer updated_at,
  // retains monotonically higher exact fixed-decimal payment_received ("100.00" > "9.50"),
  // and preserves explicit pos_note updates!
  const masterConfirming = {
    ...baseOpen,
    status: "confirming",
    _deleted: false,
    payment_received: "9.50",
    pos_note: "Register 1",
    updated_at: 1700000100,
  };
  const incomingUnderpaidWaiting = {
    ...baseOpen,
    status: "underpaid_waiting",
    _deleted: false,
    payment_received: "100.00",
    pos_note: "Register 1 - partial arrived",
    updated_at: 1700000105,
  };
  const tieResolved = mergePaymosInvoiceConflictHandler.resolve(
    {
      assumedMasterState: masterConfirming,
      realMasterState: masterConfirming,
      newDocumentState: incomingUnderpaidWaiting,
    },
    "test",
  );
  assert.equal(tieResolved.status, "underpaid_waiting");
  assert.equal(tieResolved.payment_received, "100.00");
  assert.equal(tieResolved.pos_note, "Register 1 - partial arrived");
  assert.equal(tieResolved.updated_at, 1700000105);

  // Higher payment_received on master is never downgraded even when newer status has smaller received
  const reversedReceived = mergePaymosInvoiceConflictHandler.resolve(
    {
      realMasterState: { ...masterConfirming, payment_received: "100.00" },
      newDocumentState: { ...incomingUnderpaidWaiting, payment_received: "9.50" },
    },
    "test",
  );
  assert.equal(reversedReceived.payment_received, "100.00");

  // [LOW-2]: Order-independent networks/tokens equality in mergePaymosPaymentChannelConflictHandler
  const chA = normalizeWirePaymentChannelToDoc({
    id: "pch_eq_1",
    project_id: "prj_1",
    external_id: "cust_eq_1",
    status: "active",
    is_accepting_payments: true,
    is_fully_provisioned: true,
    is_test: true,
    networks: [
      { network: "TRC20", status: "active", address: "T1", tokens: [{ symbol: "USDT" }, { symbol: "USDC" }] },
      { network: "TON", status: "active", address: "EQ1", tokens: [{ symbol: "USDT" }] },
    ],
    created_at: 1700000000,
    updated_at: 1700000000,
  });
  const chB = normalizeWirePaymentChannelToDoc({
    id: "pch_eq_1",
    project_id: "prj_1",
    external_id: "cust_eq_1",
    status: "active",
    is_accepting_payments: true,
    is_fully_provisioned: true,
    is_test: true,
    networks: [
      { network: "TON", status: "active", address: "EQ1", tokens: [{ symbol: "USDT" }] },
      { network: "TRC20", status: "active", address: "T1", tokens: [{ symbol: "USDC" }, { symbol: "USDT" }] },
    ],
    created_at: 1700000000,
    updated_at: 1700000000,
  });
  assert.equal(mergePaymosPaymentChannelConflictHandler.isEqual(chA, chB, "test"), true);
  assert.throws(
    () =>
      mergePaymosPaymentChannelConflictHandler.resolve(
        { realMasterState: chA, newDocumentState: { ...chB, id: "pch_other" } },
        "test",
      ),
    RangeError,
  );
});

test("schemas [HIGH-11, MEDIUM-2]: strict prj_*/inv_* prefixes, no prj_default fabrication, and string-only applied_fee_percent", () => {
  // [HIGH-11]: Missing project_id MUST throw (never fabricate "prj_default")
  assert.throws(() =>
    normalizeWireInvoiceToDoc({
      invoice_id: "inv_noprj",
      status: "awaiting_client",
      is_final: false,
      is_test: true,
      amount: "10.00",
      currency: "USD",
      created_at: 1700000000,
      updated_at: 1700000000,
    }),
  );

  // Non-prj_* project_id rejected
  assert.throws(() =>
    normalizeWireInvoiceToDoc({
      invoice_id: "inv_badprj",
      project_id: "default_project",
      status: "awaiting_client",
      is_final: false,
      is_test: true,
      amount: "10.00",
      currency: "USD",
      created_at: 1700000000,
      updated_at: 1700000000,
    }),
  );

  // Non-inv_* invoice_id and traversal/colon IDs rejected
  for (const badInvId of ["order_123", "inv_../evil", "inv_1:2", ".."]) {
    assert.throws(() =>
      normalizeWireInvoiceToDoc({
        invoice_id: badInvId,
        project_id: "prj_1",
        status: "awaiting_client",
        is_final: false,
        is_test: true,
        amount: "10.00",
        currency: "USD",
        created_at: 1700000000,
        updated_at: 1700000000,
      }),
    );
  }

  // Payment channel also rejects missing project_id (no prj_default) & numeric applied_fee_percent ([MEDIUM-2])
  assert.throws(() =>
    normalizeWirePaymentChannelToDoc({
      id: "pch_noprj",
      external_id: "cust_1",
      status: "active",
      is_accepting_payments: true,
      is_fully_provisioned: true,
      is_test: true,
      networks: [],
      created_at: 1700000000,
      updated_at: 1700000000,
    }),
  );

  assert.throws(
    () =>
      normalizeWirePaymentChannelToDoc({
        id: "pch_numfee",
        project_id: "prj_1",
        external_id: "cust_1",
        status: "active",
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: true,
        applied_fee_percent: 1.5,
        networks: [],
        created_at: 1700000000,
        updated_at: 1700000000,
      }),
    /applied_fee_percent/i,
  );

  const validFeeCh = normalizeWirePaymentChannelToDoc({
    id: "pch_strfee",
    project_id: "prj_1",
    external_id: "cust_1",
    status: "active",
    is_accepting_payments: true,
    is_fully_provisioned: true,
    is_test: true,
    applied_fee_percent: "1.5",
    networks: [],
    created_at: 1700000000,
    updated_at: 1700000000,
  });
  assert.equal(validFeeCh.applied_fee_percent, "1.5");
});

test("conflictHandler [MEDIUM-R2-1]: strips poisoned or mismatched winner checkout/payment URLs on invoices and outbox", () => {
  // Invoice conflict: poisoned winner URLs (evil host + wrong invoice ID) MUST NOT survive!
  const masterPoisoned = {
    id: "inv_url_1",
    project_id: "prj_1",
    status: "paid",
    is_final: true,
    is_test: true,
    external_order_id: "ord_url_1",
    amount: "20.00",
    currency: "USD",
    hosted_checkout_url: "https://evil.example/invoice/inv_url_1",
    payment_url: "https://pay.paymos.io/i/inv_OTHER",
    created_at: 1700000000,
    updated_at: 1700000050,
    _deleted: false,
  };
  const localNoUrl = {
    ...masterPoisoned,
    status: "awaiting_payment",
    is_final: false,
    hosted_checkout_url: undefined,
    payment_url: undefined,
    updated_at: 1700000010,
  };
  const strippedRes = mergePaymosInvoiceConflictHandler.resolve(
    { realMasterState: masterPoisoned, newDocumentState: localNoUrl },
    "test",
  );
  assert.equal("hosted_checkout_url" in strippedRes, false);
  assert.equal("payment_url" in strippedRes, false);

  // When winner is poisoned but loser has valid matching URL, valid URL is recovered cleanly
  const localValidUrl = {
    ...localNoUrl,
    hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_url_1",
    payment_url: "https://pay.paymos.io/i/inv_url_1",
  };
  const recoveredRes = mergePaymosInvoiceConflictHandler.resolve(
    { realMasterState: masterPoisoned, newDocumentState: localValidUrl },
    "test",
  );
  assert.equal(recoveredRes.hosted_checkout_url, "https://checkout.paymos.io/invoice/inv_url_1");
  assert.equal(recoveredRes.payment_url, "https://pay.paymos.io/i/inv_url_1");

  // Outbox conflict: poisoned winner.hosted_checkout_url MUST be stripped (not leaked via ...winner)
  const obBase = {
    ...createPaymosOutboxEntry({
      id: "ob_url_1",
      project_id: "prj_1",
      external_order_id: "ord_ob_1",
      amount: "15.00",
      currency: "USD",
      is_test: true,
      nowSeconds: 1700000000,
    }),
    _deleted: false,
  };
  const obWinnerPoisoned = {
    ...obBase,
    sync_status: "completed",
    remote_invoice_id: "inv_ob_1",
    hosted_checkout_url: "https://evil.example/invoice/inv_ob_1",
    updated_at: 1700000020,
  };
  const obStripped = mergePaymosOutboxConflictHandler.resolve(
    { realMasterState: obWinnerPoisoned, newDocumentState: obBase },
    "test",
  );
  assert.equal("hosted_checkout_url" in obStripped, false);

  // Outbox conflict: wrong invoiceId in hosted_checkout_url also stripped; valid fallback preserved
  const obWrongId = {
    ...obWinnerPoisoned,
    hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_WRONG",
  };
  const obLocalValid = {
    ...obBase,
    hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_ob_1",
  };
  const obRecovered = mergePaymosOutboxConflictHandler.resolve(
    { realMasterState: obWrongId, newDocumentState: obLocalValid },
    "test",
  );
  assert.equal(obRecovered.hosted_checkout_url, "https://checkout.paymos.io/invoice/inv_ob_1");
});

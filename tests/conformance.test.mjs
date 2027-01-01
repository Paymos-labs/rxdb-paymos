import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  canTransitionInvoiceStatus,
  canTransitionPaymosInvoiceStatus,
  getInvoiceStatusCategory,
  getPaymosCurrencyDecimals,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosPaymentChannelStatus,
  isPaymosSettledInvoiceStatus,
  isPaymosStablecoin,
  isPaymosTerminalInvoiceStatus,
  isPaymosWithdrawalNetwork,
  parseDecimalAmount,
  parseProblemDetails,
  parseStrictJsonObject,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_CATALOG,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  validateCheckoutUrl,
} from "../dist/esm/index.js";
import {
  signPaymosRequest,
  verifyPaymosWebhook,
} from "../dist/esm/server.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_PATH = resolve(__dirname, "fixtures", "contract.json");
const EXPECTED_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const contractRaw = readFileSync(CONTRACT_PATH, "utf8");
const contractBytes = Buffer.from(contractRaw.replace(/\r\n/g, "\n"), "utf8");
const contract = JSON.parse(contractRaw);

function readPath(obj, pathSegments) {
  let cur = obj;
  for (const seg of pathSegments) {
    assert.ok(cur !== null && typeof cur === "object", `Missing parent for ${seg}`);
    cur = cur[seg];
  }
  return cur;
}

test("contract.json fixture matches canonical SHA-256 byte-for-byte", () => {
  const actualSha256 = createHash("sha256").update(contractBytes).digest("hex");
  assert.equal(actualSha256, EXPECTED_CONTRACT_SHA256);
});

test("conformance 1/20: post_signing matches canonical HMAC-SHA256 vector", () => {
  const v = contract.vectors.post_signing;
  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });
  assert.equal(signed.bodyHash, v.body_sha256);
  assert.equal(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
  assert.equal(signed.headers.Authorization, v.authorization);
  assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
});

test("conformance 2/20: post_empty_body_signing uses empty bodyHash (never sha256(''))", () => {
  const v = contract.vectors.post_empty_body_signing;
  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });
  assert.equal(signed.bodyHash, "");
  assert.equal(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
  assert.equal(signed.signature, v.signature);
  assert.equal(signed.authorization, v.authorization);
});

test("conformance 3/20: get_query_signing matches RFC 3986 encode-before-sort vector", () => {
  const v = contract.vectors.get_query_signing;
  const signedFromRaw = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: v.query,
    body: v.body,
  });
  assert.equal(signedFromRaw.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  assert.equal(signedFromRaw.signature, v.signature);

  const signedFromObj = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    timestamp: v.timestamp,
    method: v.method,
    path: v.path,
    query: {
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    },
  });
  assert.equal(signedFromObj.query, v.query);
  assert.equal(signedFromObj.signature, v.signature);
});

test("conformance 4/20: webhook dual-v1 rotation header matches canonical vector", () => {
  const v = contract.vectors.webhook;
  assert.equal(v.signature, "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b");
  const verified = verifyPaymosWebhook({
    secret: v.secret,
    signatureHeader: v.header,
    rawBody: v.raw_body,
    nowSeconds: v.now,
    toleranceSeconds: v.tolerance_seconds,
  });
  assert.equal(verified.ok, true);
  if (!verified.ok) return;
  assert.equal(verified.verification.matchedIndex, 1);
  assert.equal(verified.verification.signatureCount, 2);
  assert.equal(verified.event.event_id, "evt_123");
  assert.equal(verified.event.event_type, "invoice.paid");
  assert.equal(verified.event.data.invoice_id, "inv_123");
});

test("conformance 5..20/20: all 16 TON webhook vectors pass verification and field checks", () => {
  const ton = contract.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    const res = verifyPaymosWebhook({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
      strictEventType: true,
    });
    assert.equal(res.ok, true, `TON vector ${vec.name} failed verification`);
    if (!res.ok) continue;
    assert.equal(res.event.event_id, vec.event_id);
    assert.equal(res.event.event_type, vec.event_type);
    assert.equal(res.event.version, vec.version);
    for (const exp of vec.expect) {
      assert.deepEqual(
        readPath(res.event.data, exp.path),
        exp.value,
        `TON vector ${vec.name} mismatch at ${exp.path.join(".")}`,
      );
    }
  }
});

test("conformance: problem_details flat & multi vectors parse cleanly", () => {
  const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
  assert.ok(flat);
  assert.equal(flat.status, 409);
  assert.equal(flat.code, "conflict");
  assert.equal(flat.field, "client_request_id");
  assert.equal(flat.category, "conflict");

  const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
  assert.ok(multi);
  assert.equal(multi.status, 400);
  assert.equal(multi.code, "validation_failed");
  const firstError = multi.errors?.at(0);
  assert.ok(firstError);
  assert.equal(firstError.code, "field_required");
  assert.equal(firstError.field, "address");
  assert.equal(firstError.message, "Required.");
});

test("conformance: invoice vectors preserve explicit nulls and valid checkout URLs", () => {
  const inv = contract.vectors.invoices;
  for (const key of [
    "create_single_product",
    "create_multi_product",
    "legacy_without_products",
    "null_products",
  ]) {
    const bodyText = JSON.stringify(inv[key].body);
    const parsed = parseStrictJsonObject(bodyText);
    assert.equal(parsed.ok, true, `Invoice vector ${key} failed strict JSON parse`);
    if (parsed.ok && key === "null_products") {
      assert.equal(parsed.value.products, null);
    }
    const checkout = validateCheckoutUrl(inv[key].response.payment_url);
    assert.equal(checkout.valid, true, `Invalid payment_url in ${key}`);
    if (checkout.valid) {
      assert.equal(checkout.invoiceId, inv[key].response.invoice_id);
    }
  }
});

test("catalog: canonical assets, networks, fiat currencies, statuses, fees, and monotonic transitions", () => {
  assert.equal(PAYMOS_CATALOG.model, "custodial");
  assert.equal(PAYMOS_CATALOG.apiBaseUrl, "https://api.paymos.io");
  assert.equal(PAYMOS_CATALOG.fees.incomingStandardPercent, "1.0%");
  assert.equal(PAYMOS_CATALOG.fees.incomingHighVolumeFloorPercent, "0.3%");
  assert.ok(PAYMOS_CATALOG.fees.withdrawalPaymosCommission.includes("0%"));

  assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
  assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
  assert.equal(PAYMOS_CRYPTO_ASSETS.length, 5);
  assert.equal(PAYMOS_ASSET_DECIMALS.USDT, 2);
  assert.equal(PAYMOS_ASSET_DECIMALS.XAUT, 6);
  const goldBackedAsset = "XAUT";
  assert.equal(isPaymosStablecoin("USDT"), true);
  assert.equal(isPaymosStablecoin(goldBackedAsset), false);
  assert.equal(isPaymosGoldBackedAsset(goldBackedAsset), true);
  assert.equal(isPaymosCryptoAsset(goldBackedAsset), true);

  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.equal(PAYMOS_PAYMENT_CHANNEL_NETWORKS.length, 11);
  assert.deepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);
  assert.equal(isPaymosDepositNetwork("NEAR"), true);
  assert.equal(isPaymosDepositNetwork("SUI"), true);
  assert.equal(isPaymosWithdrawalNetwork("NEAR"), false);
  assert.equal(isPaymosWithdrawalNetwork("SUI"), false);
  assert.equal(isPaymosPaymentChannelNetwork("TON"), true);
  assert.equal(isPaymosPaymentChannelNetwork("NEAR"), false);
  assert.equal(isPaymosDepositOnlyNetwork("NEAR"), true);

  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  assert.equal(PAYMOS_CURRENCIES.length, 50);
  assert.equal(PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES.length, 4);
  assert.equal(PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES.length, 2);
  assert.equal(getPaymosCurrencyDecimals("JPY"), 0);
  assert.equal(getPaymosCurrencyDecimals("BHD"), 3);
  assert.equal(getPaymosCurrencyDecimals("USD"), 2);
  assert.equal(getPaymosCurrencyDecimals("XAUT"), 6);
  assert.equal(isPaymosFiatCurrency("USD"), true);

  assert.equal(parseDecimalAmount("100", "JPY").valid, true);
  assert.equal(parseDecimalAmount("100.5", "JPY").valid, false);
  assert.equal(parseDecimalAmount("1.234", "KWD").valid, true);
  assert.equal(parseDecimalAmount("1.2345", "KWD").valid, false);
  assert.equal(parseDecimalAmount("0.123456", "XAUT").valid, true);
  assert.equal(parseDecimalAmount("0.1234567", "XAUT").valid, false);
  assert.equal(parseDecimalAmount(10.5, "USD").valid, false);

  assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
  assert.deepEqual([...PAYMOS_PAYMENT_CHANNEL_STATUSES], ["active", "blocked", "provisioning"]);
  assert.equal(isPaymosPaymentChannelStatus("active"), true);
  assert.equal(PAYMOS_WITHDRAWAL_STATUSES.length, 7);
  assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);
  assert.equal(isPaymosInvoiceStatus("paid"), true);
  assert.equal(isPaymosSettledInvoiceStatus("paid"), true);
  assert.equal(isPaymosSettledInvoiceStatus("paid_over"), true);
  assert.equal(isPaymosSettledInvoiceStatus("confirming"), false);
  assert.equal(isPaymosTerminalInvoiceStatus("expired"), true);
  assert.equal(getInvoiceStatusCategory("paid_over"), "settled");
  assert.equal(getInvoiceStatusCategory("cancelled"), "failed");
  assert.equal(getInvoiceStatusCategory("confirming"), "open");

  assert.equal(canTransitionInvoiceStatus("awaiting_client", "awaiting_payment"), true);
  assert.equal(canTransitionPaymosInvoiceStatus("awaiting_payment", "confirming"), true);
  assert.equal(canTransitionPaymosInvoiceStatus("confirming", "paid"), true);
  assert.equal(canTransitionPaymosInvoiceStatus("confirming", "awaiting_payment"), false);
  assert.equal(canTransitionPaymosInvoiceStatus("paid", "awaiting_payment"), false);
  assert.equal(canTransitionPaymosInvoiceStatus("paid_over", "confirming"), false);
  assert.equal(canTransitionPaymosInvoiceStatus("expired", "paid"), false);
  assert.equal(canTransitionPaymosInvoiceStatus("paid", "paid"), true);

  assert.equal(validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123").valid, true);
  assert.equal(validateCheckoutUrl("https://pay.paymos.io/i/inv_123").valid, true);
  assert.equal(validateCheckoutUrl("https://evil.example/invoice/inv_123").valid, false);
  assert.equal(validateCheckoutUrl("https://checkout.paymos.io:443/invoice/inv_123").valid, false);
  assert.equal(validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123?x=1").valid, false);
});

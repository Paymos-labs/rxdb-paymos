import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import test from "node:test";

import {
  buildPaymosWebhookSignatureHeader,
  createInMemoryPaymosReplicationStore,
  createPaymosOutboxEntry,
  createPaymosReplicationServer,
  normalizeWirePaymentChannelToDoc,
  PaymosPartitionMismatchError,
  signPaymosRequest,
} from "../dist/esm/server.js";

const TEST_API_KEY = "pk_test_demo";
const TEST_API_SECRET = "sk_test_demo";
const PRIMARY_WHSEC = "whsec_primary_1";
const SECONDARY_WHSEC = "whsec_prev_1";

async function startMockPaymosUpstream(handler) {
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString("utf8");
    await handler(req, res, body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return {
    server,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("replication-server: enforces key prefixes (sk_* only, never rs_*/rk_*/wgt_*), mandatory authenticate, and strict allowLoopbackHttp", () => {
  assert.throws(() =>
    createPaymosReplicationServer({
      apiKey: "pk_test_1",
      apiSecret: "rs_test_1",
      authenticate: () => true,
    }),
  );
  assert.throws(() =>
    createPaymosReplicationServer({
      apiKey: "rk_test_1",
      apiSecret: "sk_test_1",
      authenticate: () => true,
    }),
  );
  assert.throws(() =>
    createPaymosReplicationServer({
      apiKey: "wgt_test_1",
      apiSecret: "sk_test_1",
      authenticate: () => true,
    }),
  );
  assert.throws(() =>
    createPaymosReplicationServer({
      apiKey: "pk_live_1",
      apiSecret: "sk_test_1",
      authenticate: () => true,
    }),
  );
  assert.throws(() =>
    createPaymosReplicationServer({
      apiKey: TEST_API_KEY,
      apiSecret: TEST_API_SECRET,
      authenticate: () => true,
      baseUrl: "http://127.0.0.1:9999",
    }),
  );
  assert.throws(() =>
    createPaymosReplicationServer({
      apiKey: TEST_API_KEY,
      apiSecret: TEST_API_SECRET,
      authenticate: () => true,
      baseUrl: "http://127.0.0.1:9999",
      allowLoopbackHttp: "true",
    }),
  );
  // Fail-closed: omitting authenticate or passing non-function throws RangeError immediately
  assert.throws(
    () =>
      createPaymosReplicationServer({
        apiKey: TEST_API_KEY,
        apiSecret: TEST_API_SECRET,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosReplicationServer({
        apiKey: TEST_API_KEY,
        apiSecret: TEST_API_SECRET,
        authenticate: null,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosReplicationServer({
        apiKey: TEST_API_KEY,
        apiSecret: TEST_API_SECRET,
        authenticate: "yes",
      }),
    RangeError,
  );
});

test("replication-server: signs upstream calls, strips client Authorization/Cookie/Host, and enforces 1 MiB & redirect:manual", async () => {
  const seenUpstream = [];
  const upstream = await startMockPaymosUpstream((req, res, body) => {
    seenUpstream.push({
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      body,
    });

    if (req.url === "/v1/invoices?limit=10" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          items: [
            {
              invoice_id: "inv_1",
              project_id: "prj_1",
              status: "awaiting_payment",
              is_final: false,
              is_test: true,
              payment_url: "https://pay.paymos.io/i/inv_1",
              order: { external_id: "ord_1", amount: "20.00", currency: "USD" },
              created_at: 1700000000,
              updated_at: 1700000010,
            },
          ],
          next_cursor: null,
        }),
      );
      return;
    }

    if (req.url === "/v1/invoices" && req.method === "POST") {
      const parsed = JSON.parse(body);
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          invoice_id: "inv_created_1",
          project_id: parsed.project_id,
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_created_1",
          order: {
            external_id: parsed.external_order_id,
            amount: parsed.amount,
            currency: parsed.currency,
          },
          created_at: 1700000020,
          updated_at: 1700000020,
        }),
      );
      return;
    }

    if (req.url === "/v1/invoices/inv_1/cancel" && req.method === "POST") {
      // Must have empty body and canonical empty-body signature!
      assert.equal(body, "");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          invoice_id: "inv_1",
          project_id: "prj_1",
          status: "cancelled",
          is_final: true,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_1",
          order: { external_id: "ord_1", amount: "20.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000030,
        }),
      );
      return;
    }

    if (req.url?.startsWith("/v1/payment-channels")) {
      res.writeHead(302, { Location: "https://evil.example/redirect" });
      res.end();
      return;
    }

    res.writeHead(404).end();
  });

  try {
    const server = createPaymosReplicationServer({
      apiKey: TEST_API_KEY,
      apiSecret: TEST_API_SECRET,
      webhookSecret: PRIMARY_WHSEC,
      secondaryWebhookSecret: SECONDARY_WHSEC,
      baseUrl: upstream.baseUrl,
      allowLoopbackHttp: true,
      basePath: "/api/rxdb",
      authenticate: () => true,
      nowSeconds: () => 1700000050,
    });

    // 1. Pull invoices — client Authorization, Cookie, and spoofed Host MUST be stripped
    const pullRes = await server.handleReplicationRequest({
      method: "GET",
      url: "/api/rxdb/pull/invoices?limit=10",
      headers: {
        Authorization: "Session secret_client_cookie_token",
        Cookie: "sid=very_secret_session",
        Host: "evil-spoof.example",
      },
    });
    assert.equal(pullRes.status, 200);
    assert.equal(pullRes.headers["X-Content-Type-Options"], "nosniff");
    assert.equal(pullRes.headers["Cache-Control"], "no-store");

    const pullJson = JSON.parse(pullRes.body);
    assert.equal(pullJson.documents.length, 1);
    assert.equal(pullJson.documents.at(0)?.id, "inv_1");
    assert.deepEqual(pullJson.checkpoint, { updated_at: 1700000010, id: "inv_1" });

    // Verify upstream received valid HMAC-SHA256 signature and ZERO client Cookie / client Auth
    const firstUpstream = seenUpstream.at(0);
    assert.ok(firstUpstream);
    assert.equal(firstUpstream.headers.cookie, undefined);
    const expectedSig = signPaymosRequest({
      apiKey: TEST_API_KEY,
      apiSecret: TEST_API_SECRET,
      timestamp: 1700000050,
      method: "GET",
      path: "/v1/invoices",
      query: "?limit=10",
    });
    assert.equal(firstUpstream.headers.authorization, expectedSig.authorization);
    assert.equal(firstUpstream.headers["x-request-timestamp"], "1700000050");

    // 2. Push offline POS outbox -> creates invoice upstream & returns converged master doc
    const ob = {
      ...createPaymosOutboxEntry({
        id: "ob_1",
        project_id: "prj_1",
        external_order_id: "pos-order-1",
        amount: "35.00",
        currency: "USD",
        is_test: true,
        nowSeconds: 1700000015,
      }),
      _deleted: false,
    };
    const outboxPushRes = await server.handleReplicationRequest({
      method: "POST",
      url: "/api/rxdb/push/outbox",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rows: [{ newDocumentState: ob }] }),
    });
    assert.equal(outboxPushRes.status, 200);
    const outboxJson = JSON.parse(outboxPushRes.body);
    assert.equal(outboxJson.conflicts.length, 1);
    assert.equal(outboxJson.conflicts.at(0)?.sync_status, "completed");
    assert.equal(outboxJson.conflicts.at(0)?.remote_invoice_id, "inv_created_1");
    assert.equal(
      outboxJson.conflicts.at(0)?.hosted_checkout_url,
      "https://checkout.paymos.io/invoice/inv_created_1",
    );

    // 3. Push cancellation on open invoice -> calls POST /v1/invoices/inv_1/cancel (empty bodyHash)
    const cancelRes = await server.handleReplicationRequest({
      method: "POST",
      url: "/api/rxdb/push/invoices",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rows: [
          {
            assumedMasterState: pullJson.documents.at(0),
            newDocumentState: { ...pullJson.documents.at(0), status: "cancelled", is_final: true },
          },
        ],
      }),
    });
    assert.equal(cancelRes.status, 200);
    assert.deepEqual(JSON.parse(cancelRes.body).conflicts, []);

    // 4. Stale client trying to downgrade cancelled invoice back to awaiting_payment gets master conflict
    const stalePushRes = await server.handleReplicationRequest({
      method: "POST",
      url: "/api/rxdb/push/invoices",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        rows: [
          {
            assumedMasterState: pullJson.documents.at(0),
            newDocumentState: { ...pullJson.documents.at(0), status: "awaiting_payment", is_final: false },
          },
        ],
      }),
    });
    assert.equal(stalePushRes.status, 200);
    const staleJson = JSON.parse(stalePushRes.body);
    assert.equal(staleJson.conflicts.length, 1);
    assert.equal(staleJson.conflicts.at(0)?.status, "cancelled");

    // 5. Upstream 302 redirect rejected fail-closed with RFC 9457 502 + nosniff/no-store
    const redirRes = await server.handleReplicationRequest({
      method: "GET",
      url: "/api/rxdb/pull/payment-channels?limit=10",
      headers: {},
    });
    assert.equal(redirRes.status, 502);
    assert.equal(redirRes.headers["Content-Type"], "application/problem+json; charset=utf-8");
    assert.equal(redirRes.headers["X-Content-Type-Options"], "nosniff");
    assert.equal(redirRes.headers["Cache-Control"], "no-store");
    assert.equal(JSON.parse(redirRes.body).code, "upstream_redirect_forbidden");

    // 6. Oversized > 1 MiB body rejected with RFC 9457 413
    const hugeBody = "x".repeat(1_048_577);
    const tooLargeRes = await server.handleReplicationRequest({
      method: "POST",
      url: "/api/rxdb/push/outbox",
      headers: { "Content-Type": "application/json" },
      body: hugeBody,
    });
    assert.equal(tooLargeRes.status, 413);
    assert.equal(tooLargeRes.headers["Content-Type"], "application/problem+json; charset=utf-8");

    // 7. Cross-partition is_test mismatch rejected with RFC 9457 409
    const prodOb = {
      ...createPaymosOutboxEntry({
        id: "ob_prod",
        project_id: "prj_1",
        external_order_id: "pos-prod-1",
        amount: "10.00",
        currency: "USD",
        is_test: false,
        nowSeconds: 1700000015,
      }),
      _deleted: false,
    };
    const mismatchRes = await server.handleReplicationRequest({
      method: "POST",
      url: "/api/rxdb/push/outbox",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rows: [{ newDocumentState: prodOb }] }),
    });
    assert.equal(mismatchRes.status, 409);
    assert.equal(JSON.parse(mismatchRes.body).code, "environment_mismatch");
  } finally {
    await upstream.close();
  }
});

test("replication-server: dual-secret webhook updates checkpoints and keeps terminal expired/underpaid on invoice.paid_late", async () => {
  const server = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    webhookSecret: PRIMARY_WHSEC,
    secondaryWebhookSecret: SECONDARY_WHSEC,
    syncUpstreamOnPull: false,
    authenticate: () => true,
    nowSeconds: () => 1700000100,
  });

  // Seed an expired invoice in the checkpoint store
  await server.store.upsertInvoice({
    id: "inv_late_1",
    project_id: "prj_1",
    status: "expired",
    is_final: true,
    is_test: true,
    external_order_id: "ord_late_1",
    amount: "50.00",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000050,
    _deleted: false,
  });

  // Deliver invoice.paid_late signed with SECONDARY rotation secret!
  const latePayload = JSON.stringify({
    event_id: "evt_late_1",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: 1700000090,
    data: {
      invoice_id: "inv_late_1",
      status: "expired",
      is_test: true,
      paid_late_at: 1700000088,
    },
  });
  const sigHeaderSecondary = buildPaymosWebhookSignatureHeader({
    secret: SECONDARY_WHSEC,
    timestamp: 1700000090,
    rawBody: latePayload,
  });

  const whRes = await server.handleReplicationRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": sigHeaderSecondary,
    },
    body: latePayload,
  });
  assert.equal(whRes.status, 200);
  const whBody = JSON.parse(whRes.body);
  assert.equal(whBody.ok, true);
  assert.equal(whBody.duplicate, false);

  // Pull after previous checkpoint (updated_at: 1700000050, id: "inv_late_1") -> must receive updated doc!
  const pullAfter = await server.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?limit=10&updated_at=1700000050&id=inv_late_1",
    headers: {},
  });
  assert.equal(pullAfter.status, 200);
  const pulled = JSON.parse(pullAfter.body);
  assert.equal(pulled.documents.length, 1);
  // CRITICAL: status MUST stay "expired" (NEVER mutated to "paid"), with paid_late_at recorded!
  assert.equal(pulled.documents.at(0)?.status, "expired");
  assert.equal(pulled.documents.at(0)?.is_final, true);
  assert.equal(pulled.documents.at(0)?.paid_late_at, 1700000088);
  assert.equal(pulled.documents.at(0)?.last_event_id, "evt_late_1");

  // Duplicate webhook delivery is idempotently deduplicated
  const dupRes = await server.handleReplicationRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": sigHeaderSecondary,
    },
    body: latePayload,
  });
  assert.equal(dupRes.status, 200);
  assert.equal(JSON.parse(dupRes.body).duplicate, true);

  // Invalid webhook signature fails closed with RFC 9457 401
  const badWh = await server.handleReplicationRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": "t=1700000090,v1=" + "0".repeat(64),
    },
    body: latePayload,
  });
  assert.equal(badWh.status, 401);
  assert.equal(badWh.headers["Content-Type"], "application/problem+json; charset=utf-8");
  assert.equal(badWh.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(badWh.headers["Cache-Control"], "no-store");
});

test("replication-server [CRITICAL-1]: blocks cross-partition ?is_test= exfiltration on pull endpoints", async () => {
  const sharedStore = createInMemoryPaymosReplicationStore();
  // Seed both a Production (is_test: false) and Sandbox (is_test: true) invoice into the shared store
  await sharedStore.upsertInvoice({
    id: "inv_prod_secret",
    project_id: "prj_1",
    status: "paid",
    is_final: true,
    is_test: false,
    external_order_id: "ord_prod",
    amount: "500.00",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000010,
    _deleted: false,
  });
  await sharedStore.upsertInvoice({
    id: "inv_test_ok",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: true,
    external_order_id: "ord_test",
    amount: "10.00",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000011,
    _deleted: false,
  });

  const testServer = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    syncUpstreamOnPull: false,
    authenticate: () => true,
    store: sharedStore,
  });

  // Attempting ?is_test=false on a sandbox server MUST fail with 409 environment_mismatch
  const exfilInv = await testServer.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?limit=10&is_test=false",
    headers: {},
  });
  assert.equal(exfilInv.status, 409);
  assert.equal(JSON.parse(exfilInv.body).code, "environment_mismatch");

  const exfilCh = await testServer.handleReplicationRequest({
    method: "GET",
    url: "/pull/payment-channels?limit=10&is_test=false",
    headers: {},
  });
  assert.equal(exfilCh.status, 409);
  assert.equal(JSON.parse(exfilCh.body).code, "environment_mismatch");

  // Direct handlePull also enforces expectedIsTest
  const directExfil = await testServer.handlePull("invoices", { limit: 10, isTest: false });
  assert.equal(directExfil.status, 409);
  assert.equal(JSON.parse(directExfil.body).code, "environment_mismatch");

  // Normal pull returns ONLY sandbox records
  const okPull = await testServer.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?limit=10",
    headers: {},
  });
  assert.equal(okPull.status, 200);
  const docs = JSON.parse(okPull.body).documents;
  assert.equal(docs.length, 1);
  assert.equal(docs.at(0)?.id, "inv_test_ok");
});

test("replication-server [HIGH-1, MEDIUM-1, LOW-1, LOW-3]: crash resilience, upstream errors, partition mismatch, wire status, and pull query strictness", async () => {
  const badSecret = ["sk", "test", "leak99"].join("_");
  let upstreamMode = "stream_error";

  const server = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    webhookSecret: PRIMARY_WHSEC,
    authenticate: () => true,
    nowSeconds: () => 1700000100,
    fetch: async (url) => {
      if (upstreamMode === "stream_error") {
        return new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new Error(`boom ${badSecret}`));
            },
          }),
          { status: 200 },
        );
      }
      if (upstreamMode === "spoofed_status") {
        return new Response(
          JSON.stringify({
            title: "Upstream Unavailable",
            status: 400,
            detail: `Broken ${badSecret}`,
            code: "upstream_down",
          }),
          { status: 503, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      if (upstreamMode === "wrong_partition") {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_wrong_part",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: false, // Production record returned to Sandbox server!
            amount: "10.00",
            currency: "USD",
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201 },
        );
      }
      if (upstreamMode === "malformed_doc") {
        return new Response(JSON.stringify({ invoice_id: "bad_no_prefix", broken: true }), {
          status: 200,
        });
      }
      return new Response("{}", { status: 200 });
    },
  });

  // [HIGH-1]: Credential prefixes in pull query rejected with 400
  for (const q of [
    `/pull/invoices?project_id=${badSecret}`,
    `/pull/invoices?cursor=${badSecret}`,
    `/pull/invoices?id=${badSecret}`,
    `/pull/invoices?cursor=${encodeURIComponent(badSecret)}`,
  ]) {
    const r = await server.handleReplicationRequest({ method: "GET", url: q, headers: {} });
    assert.equal(r.status, 400, `Expected 400 for ${q}, got ${r.status}`);
  }

  // [LOW-3]: Duplicate pull query params & lone updated_at / lone id rejected with 400
  for (const q of [
    "/pull/invoices?limit=5&limit=10",
    "/pull/invoices?updated_at=1700000000",
    "/pull/invoices?id=inv_1",
  ]) {
    const r = await server.handleReplicationRequest({ method: "GET", url: q, headers: {} });
    assert.equal(r.status, 400, `Expected 400 for ${q}, got ${r.status}`);
  }

  // [HIGH-1]: Upstream mid-stream error -> sanitized RFC 9457 502 (never throws!)
  upstreamMode = "stream_error";
  const streamErrRes = await server.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?limit=10",
    headers: {},
  });
  assert.equal(streamErrRes.status, 502);
  assert.equal(JSON.parse(streamErrRes.body).code, "upstream_stream_error");
  assert.equal(streamErrRes.body.includes(badSecret), false);

  // [LOW-1]: Wire HTTP 503 preserved over spoofed body status: 200
  upstreamMode = "spoofed_status";
  const spoofStatusRes = await server.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?limit=10",
    headers: {},
  });
  assert.equal(spoofStatusRes.status, 503);
  assert.equal(spoofStatusRes.body.includes(badSecret), false);

  // [MEDIUM-1]: Upstream is_test mismatch on push/outbox -> 502 environment_mismatch
  upstreamMode = "wrong_partition";
  const ob = {
    ...createPaymosOutboxEntry({
      id: "ob_wrong_part",
      project_id: "prj_1",
      external_order_id: "ord_wp",
      amount: "10.00",
      currency: "USD",
      is_test: true,
      nowSeconds: 1700000000,
    }),
    _deleted: false,
  };
  const wpRes = await server.handlePush(
    "outbox",
    JSON.stringify({ rows: [{ newDocumentState: ob }] }),
    { "Content-Type": "application/json" },
  );
  assert.equal(wpRes.status, 502);
  assert.equal(JSON.parse(wpRes.body).code, "environment_mismatch");

  // [HIGH-1]: Malformed upstream invoice on push/invoices refresh -> 502 invalid_upstream_document (never throws!)
  upstreamMode = "malformed_doc";
  const malformedUpRes = await server.handlePush(
    "invoices",
    JSON.stringify({
      rows: [
        {
          newDocumentState: {
            id: "inv_missing_local",
            project_id: "prj_1",
            status: "awaiting_payment",
            is_final: false,
            is_test: true,
            external_order_id: "ord_m",
            amount: "10.00",
            currency: "USD",
            created_at: 1700000000,
            updated_at: 1700000000,
            _deleted: false,
          },
        },
      ],
    }),
    { "Content-Type": "application/json" },
  );
  assert.equal(malformedUpRes.status, 502);
  assert.equal(JSON.parse(malformedUpRes.body).code, "invalid_upstream_document");

  // [HIGH-1]: Top-level crash protection in handleWebRequest when store throws unexpectedly
  const crashingStore = {
    ...createInMemoryPaymosReplicationStore(),
    async listInvoicesAfter() {
      throw new Error(`db crashed with ${badSecret}`);
    },
  };
  const crashServer = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    syncUpstreamOnPull: false,
    authenticate: () => true,
    store: crashingStore,
  });
  const webCrashRes = await crashServer.handleWebRequest(
    new Request("http://127.0.0.1/pull/invoices?limit=5"),
  );
  assert.equal(webCrashRes.status, 500);
  assert.equal(webCrashRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(webCrashRes.headers.get("Cache-Control"), "no-store");
  const webCrashText = await webCrashRes.text();
  assert.equal(webCrashText.includes(badSecret), false);
});

test("replication-server [HIGH-3, HIGH-4, MEDIUM-5]: URL traversal/absolute-form, TE/framing smuggling, 6-pass _method, preflight 405 before 413, rawHeaders duplicate Content-Type", async () => {
  const server = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    webhookSecret: PRIMARY_WHSEC,
    syncUpstreamOnPull: false,
    authenticate: () => true,
    maxRequestBytes: 256,
  });

  // [HIGH-3]: Traversal, backslash, fragment, semicolon, userinfo, percent-encoded traversal -> 400
  for (const badUrl of [
    "/pull/invoices#frag",
    "/pull\\invoices",
    "/pull/../pull/invoices",
    "/pull/%2e%2e/pull/invoices",
    "/pull/%252e%252e/pull/invoices",
    "/pull/invoices;jsessionid=1",
    "http://user@localhost/pull/invoices",
    "http://localhost/pull/../pull/invoices",
  ]) {
    const r = await server.handleReplicationRequest({ method: "GET", url: badUrl, headers: {} });
    assert.equal(r.status, 400, `Expected 400 for ${badUrl}, got ${r.status}`);
    assert.equal(JSON.parse(r.body).code, "invalid_url");
  }

  // [HIGH-4]: TE without CL (bogus TE on POST, any TE on GET) -> 400
  const teOnGet = await server.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?limit=5",
    headers: { "Transfer-Encoding": "chunked" },
  });
  assert.equal(teOnGet.status, 400);
  assert.equal(JSON.parse(teOnGet.body).code, "invalid_transfer_encoding");

  const bogusTePost = await server.handleReplicationRequest({
    method: "POST",
    url: "/push/outbox",
    headers: { "Transfer-Encoding": "gzip", "Content-Type": "application/json" },
    body: JSON.stringify({ rows: [] }),
  });
  assert.equal(bogusTePost.status, 400);
  assert.equal(JSON.parse(bogusTePost.body).code, "invalid_transfer_encoding");

  // [HIGH-4]: 6-pass UTF-8 _method query override -> 405
  const doubleEncodedMethod = await server.handleReplicationRequest({
    method: "GET",
    url: "/pull/invoices?_m%2565thod=DELETE",
    headers: {},
  });
  assert.equal(doubleEncodedMethod.status, 405);
  assert.equal(doubleEncodedMethod.headers.Allow, "GET");

  // [HIGH-4]: Preflight method check runs BEFORE reading huge body (DELETE /webhooks/paymos -> 405 Allow: POST, not 413!)
  const hugeDeleteWeb = await server.handleWebRequest(
    new Request("http://127.0.0.1/webhooks/paymos", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: "a".repeat(2048),
    }),
  );
  assert.equal(hugeDeleteWeb.status, 405);
  assert.equal(hugeDeleteWeb.headers.get("Allow"), "POST");

  // [MEDIUM-5]: Unexpected query params on POST /push/* -> 400; direct handlePush validates framing headers
  const pushWithQuery = await server.handleReplicationRequest({
    method: "POST",
    url: "/push/outbox?extra=1",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ rows: [] }),
  });
  assert.equal(pushWithQuery.status, 400);
  assert.equal(JSON.parse(pushWithQuery.body).code, "unexpected_query_string");

  const directPushBadTe = await server.handlePush(
    "outbox",
    JSON.stringify({ rows: [] }),
    { "Transfer-Encoding": "bogus", "Content-Type": "application/json" },
  );
  assert.equal(directPushBadTe.status, 400);
  assert.equal(JSON.parse(directPushBadTe.body).code, "invalid_transfer_encoding");

  // [HIGH-3 & HIGH-4]: Real Node http.Server socket tests:
  // 1) Duplicate Content-Type preserved via req.rawHeaders -> 415
  // 2) Absolute-form req.url on Node -> 400
  // 3) Oversized body -> 413 with Connection: close
  const nodeSrv = http.createServer((req, res) => {
    void server.handleNodeRequest(req, res);
  });
  await new Promise((resolve) => nodeSrv.listen(0, "127.0.0.1", resolve));
  const port = nodeSrv.address().port;

  async function sendRawHttp(rawText) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
        sock.write(rawText);
      });
      sock.on("data", (c) => chunks.push(c));
      sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("error", reject);
    });
  }

  try {
    const dupCtBody = JSON.stringify({ rows: [] });
    const dupCtRaw = await sendRawHttp(
      `POST /push/outbox HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Type: application/json\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(dupCtBody)}\r\nConnection: close\r\n\r\n${dupCtBody}`,
    );
    assert.ok(dupCtRaw.startsWith("HTTP/1.1 415 "), `Expected 415 on duplicate Content-Type, got: ${dupCtRaw.split("\r\n").at(0)}`);

    const absFormRaw = await sendRawHttp(
      `GET http://evil.example/pull/invoices HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
    );
    assert.ok(absFormRaw.startsWith("HTTP/1.1 400 "), `Expected 400 on absolute-form req.url, got: ${absFormRaw.split("\r\n").at(0)}`);

    const bigBody = "z".repeat(512);
    const bigRaw = await sendRawHttp(
      `POST /push/outbox HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Type: application/json\r\nContent-Length: ${bigBody.length}\r\n\r\n${bigBody}`,
    );
    assert.ok(bigRaw.startsWith("HTTP/1.1 413 "), `Expected 413 on oversized body, got: ${bigRaw.split("\r\n").at(0)}`);
    assert.ok(/connection:\s*close/i.test(bigRaw), "Expected Connection: close header on 413");
  } finally {
    await new Promise((resolve) => nodeSrv.close(resolve));
  }
});

test("replication-server [HIGH-6, HIGH-9, HIGH-10, LOW-4]: webhook validation, atomic concurrent dedup, retry after callback failure, pos_note persistence, and payment channel store safety", async () => {
  let callbackCalls = 0;
  let failCallback = true;

  const server = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    webhookSecret: PRIMARY_WHSEC,
    syncUpstreamOnPull: false,
    authenticate: () => true,
    nowSeconds: () => 1700000100,
    async onWebhookEvent() {
      callbackCalls += 1;
      await new Promise((r) => setTimeout(r, 15));
      if (failCallback) {
        throw new Error("downstream handler down");
      }
    },
  });

  // Seed confirming invoice
  await server.store.upsertInvoice({
    id: "inv_wh_hard",
    project_id: "prj_1",
    status: "confirming",
    is_final: false,
    is_test: true,
    external_order_id: "ord_wh_hard",
    amount: "50.00",
    currency: "USD",
    payment_received: "10.00",
    created_at: 1700000000,
    updated_at: 1700000050,
    _deleted: false,
  });

  const signWh = (payloadObj) => {
    const raw = JSON.stringify(payloadObj);
    const sig = buildPaymosWebhookSignatureHeader({
      secret: PRIMARY_WHSEC,
      timestamp: 1700000100,
      rawBody: raw,
    });
    return {
      method: "POST",
      url: "/webhooks/paymos",
      headers: { "Content-Type": "application/json", "X-Webhook-Signature": sig },
      rawBody: raw,
    };
  };

  // [HIGH-9]: Reject malformed payment.received and out-of-range paid_late_at
  const badPayment = await server.handleWebhook(
    signWh({
      event_id: "evt_bad_pay",
      event_type: "invoice.underpaid_waiting",
      version: 1,
      occurred_at: 1700000100,
      data: {
        invoice_id: "inv_wh_hard",
        is_test: true,
        payment: { received: "not_a_decimal" },
      },
    }),
  );
  assert.equal(badPayment.status, 400);

  const badPaidLateTs = await server.handleWebhook(
    signWh({
      event_id: "evt_bad_late_ts",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000100,
      data: {
        invoice_id: "inv_wh_hard",
        is_test: true,
        paid_late_at: 999999999999999,
      },
    }),
  );
  assert.equal(badPaidLateTs.status, 400);

  // [HIGH-1 & HIGH-9]: Throwing onWebhookEvent returns 500 and does NOT mark event processed -> retry succeeds!
  const underpaidWaitingReq = signWh({
    event_id: "evt_uw_1",
    event_type: "invoice.underpaid_waiting",
    version: 1,
    occurred_at: 1700000100,
    data: {
      invoice_id: "inv_wh_hard",
      is_test: true,
      payment: { address: "TAddr123", expected: "50.00", received: "25.00" },
    },
  });
  const firstTry = await server.handleWebhook(underpaidWaitingReq);
  assert.equal(firstTry.status, 500);
  assert.equal(JSON.parse(firstTry.body).code, "webhook_handler_error");
  assert.equal(await server.store.hasProcessedWebhookEvent("evt_uw_1"), false);

  // Now recover callback and fire TWO concurrent identical webhook deliveries -> atomic dedup runs callback ONCE!
  failCallback = false;
  callbackCalls = 0;
  const [raceA, raceB] = await Promise.all([
    server.handleWebhook(underpaidWaitingReq),
    server.handleWebhook(underpaidWaitingReq),
  ]);
  assert.equal(raceA.status, 200);
  assert.equal(raceB.status, 200);
  assert.equal(callbackCalls, 1);
  const dupFlags = [JSON.parse(raceA.body).duplicate, JSON.parse(raceB.body).duplicate].sort();
  assert.deepEqual(dupFlags, [false, true]);

  // [HIGH-6]: confirming -> underpaid_waiting transition & payment_received applied cleanly!
  const afterUw = await server.store.getInvoice("inv_wh_hard");
  assert.equal(afterUw?.status, "underpaid_waiting");
  assert.equal(afterUw?.payment_received, "25.00");

  // [HIGH-6]: Push pos_note update on open invoice advances updated_at & persists
  const notePush = await server.handlePush(
    "invoices",
    JSON.stringify({
      rows: [
        {
          assumedMasterState: afterUw,
          newDocumentState: { ...afterUw, pos_note: "Customer sending remainder" },
        },
      ],
    }),
    { "Content-Type": "application/json" },
  );
  assert.equal(notePush.status, 200);
  assert.deepEqual(JSON.parse(notePush.body).conflicts, []);
  const afterNote = await server.store.getInvoice("inv_wh_hard");
  assert.equal(afterNote?.pos_note, "Customer sending remainder");
  assert.ok((afterNote?.updated_at ?? 0) > afterUw.updated_at);

  // [HIGH-9]: Valid payment.received applied on invoice.paid_late while keeping expired status
  await server.store.upsertInvoice({
    id: "inv_late_pay",
    project_id: "prj_1",
    status: "expired",
    is_final: true,
    is_test: true,
    external_order_id: "ord_late_pay",
    amount: "30.00",
    currency: "USD",
    created_at: 1700000000,
    updated_at: 1700000050,
    _deleted: false,
  });
  const latePayRes = await server.handleWebhook(
    signWh({
      event_id: "evt_late_pay_1",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000100,
      data: {
        invoice_id: "inv_late_pay",
        status: "expired",
        is_test: true,
        paid_late_at: 1700000095,
        payment: { address: "TAddrLate", expected: "30.00", received: "30.00" },
      },
    }),
  );
  assert.equal(latePayRes.status, 200);
  const lateDoc = await server.store.getInvoice("inv_late_pay");
  assert.equal(lateDoc?.status, "expired");
  assert.equal(lateDoc?.paid_late_at, 1700000095);
  assert.equal(lateDoc?.payment_received, "30.00");

  // [HIGH-10]: upsertPaymentChannel enforces is_test partition & prevents stale rollback
  const chNewer = normalizeWirePaymentChannelToDoc({
    id: "pch_store_1",
    project_id: "prj_1",
    external_id: "cust_1",
    status: "blocked",
    is_accepting_payments: false,
    is_fully_provisioned: true,
    is_test: true,
    networks: [{ network: "TRC20", status: "inactive", tokens: [{ symbol: "USDT" }] }],
    created_at: 1700000000,
    updated_at: 1700000200,
  });
  await server.store.upsertPaymentChannel(chNewer);

  // Stale older update MUST NOT roll back status/networks
  const chStale = normalizeWirePaymentChannelToDoc({
    id: "pch_store_1",
    project_id: "prj_1",
    external_id: "cust_1",
    status: "active",
    is_accepting_payments: true,
    is_fully_provisioned: true,
    is_test: true,
    networks: [{ network: "TRC20", status: "active", tokens: [{ symbol: "USDT" }] }],
    created_at: 1700000000,
    updated_at: 1700000100,
  });
  const kept = await server.store.upsertPaymentChannel(chStale);
  assert.equal(kept.status, "blocked");
  assert.equal(kept.updated_at, 1700000200);

  // Cross-partition payment channel throws PaymosPartitionMismatchError
  await assert.rejects(
    () => server.store.upsertPaymentChannel({ ...chNewer, is_test: false, updated_at: 1700000300 }),
    (err) => err instanceof PaymosPartitionMismatchError,
  );
});

test("security [Class 1]: replication-server fails closed on authenticate denial/throw without upstream calls while keeping signed webhooks working", async () => {
  let upstreamCalls = 0;
  const mockFetch = async () => {
    upstreamCalls += 1;
    return new Response(JSON.stringify({ items: [], next_cursor: null }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  for (const authFn of [
    () => false,
    async () => "truthy-string",
    async () => {
      throw new Error("session db down sk_test_NeverLeak999");
    },
  ]) {
    const server = createPaymosReplicationServer({
      apiKey: TEST_API_KEY,
      apiSecret: TEST_API_SECRET,
      webhookSecret: PRIMARY_WHSEC,
      baseUrl: "http://127.0.0.1:1",
      allowLoopbackHttp: true,
      nowSeconds: () => 1700000100,
      authenticate: authFn,
      fetch: mockFetch,
    });

    const pullDenied = await server.handleReplicationRequest({
      method: "GET",
      url: "/pull/invoices?limit=10",
      headers: {},
    });
    assert.equal(pullDenied.status, 401);
    assert.equal(pullDenied.headers["Content-Type"], "application/problem+json; charset=utf-8");
    assert.equal(pullDenied.headers["X-Content-Type-Options"], "nosniff");
    assert.equal(pullDenied.headers["Cache-Control"], "no-store");
    assert.equal(JSON.parse(pullDenied.body).code, "unauthorized");
    assert.equal(pullDenied.body.includes("NeverLeak999"), false);
    assert.equal(pullDenied.body.includes("session db down"), false);

    const pushDenied = await server.handleWebRequest(
      new Request("http://127.0.0.1/push/outbox", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rows: [] }),
      }),
    );
    assert.equal(pushDenied.status, 401);
    assert.equal((await pushDenied.json()).code, "unauthorized");
    assert.equal(upstreamCalls, 0);
  }

  // Signed webhook delivery still authenticates strictly via X-Webhook-Signature even when authenticate returns false
  const webhookServer = createPaymosReplicationServer({
    apiKey: TEST_API_KEY,
    apiSecret: TEST_API_SECRET,
    webhookSecret: PRIMARY_WHSEC,
    syncUpstreamOnPull: false,
    nowSeconds: () => 1700000100,
    authenticate: () => false,
    fetch: mockFetch,
  });
  const whBody = JSON.stringify({
    event_id: "evt_rxdb_auth_false_wh",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000100,
    data: { invoice_id: "inv_wh_1", is_test: true },
  });
  const whSig = buildPaymosWebhookSignatureHeader({
    secret: PRIMARY_WHSEC,
    timestamp: 1700000100,
    rawBody: whBody,
  });
  const whRes = await webhookServer.handleReplicationRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": whSig },
    body: whBody,
  });
  assert.equal(whRes.status, 200);
  assert.equal(upstreamCalls, 0);
});

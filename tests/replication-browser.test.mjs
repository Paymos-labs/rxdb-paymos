import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";

import {
  createPaymosOutboxEntry,
  createPaymosOutboxPushHandler,
  createPaymosPullHandler,
  createPaymosPushHandler,
  normalizeProxyBaseUrl,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosPartitionMismatchError,
  REDACTED,
} from "../dist/esm/index.js";

test("browser guard: rejects apiKey/apiSecret/webhookSecret and direct Paymos hosts", () => {
  for (const badOpt of [
    { proxyBaseUrl: "/api/paymos/rxdb", apiKey: "pk_test_1" },
    { proxyBaseUrl: "/api/paymos/rxdb", apiSecret: "sk_test_1" },
    { proxyBaseUrl: "/api/paymos/rxdb", webhookSecret: "whsec_1" },
    { proxyBaseUrl: "/api/paymos/rxdb", secondaryWebhookSecret: "whsec_2" },
    { proxyBaseUrl: "/api/paymos/rxdb", secret: "sk_live_1" },
  ]) {
    assert.throws(
      () => createPaymosPullHandler(badOpt),
      (err) => err instanceof PaymosBrowserCredentialError,
    );
    assert.throws(
      () => createPaymosPushHandler(badOpt),
      (err) => err instanceof PaymosBrowserCredentialError,
    );
  }

  // Refuses direct browser URLs to Paymos hosts
  for (const host of [
    "https://api.paymos.io",
    "https://api.paymos.io/v1",
    "https://checkout.paymos.io",
    "https://pay.paymos.io",
    "https://app.paymos.io",
  ]) {
    assert.throws(
      () => normalizeProxyBaseUrl(host),
      (err) => err instanceof PaymosBrowserCredentialError,
    );
  }

  // Strict boolean allowLoopbackHttp ONLY for canonical 127.0.0.1 / localhost / [::1]
  assert.throws(() => normalizeProxyBaseUrl("http://127.0.0.1:3001/rxdb"));
  assert.throws(() => normalizeProxyBaseUrl("http://127.0.0.1:3001/rxdb", { allowLoopbackHttp: "true" }));
  assert.throws(() => normalizeProxyBaseUrl("http://127.0.0.2:3001/rxdb", { allowLoopbackHttp: true }));
  assert.throws(() => normalizeProxyBaseUrl("http://0177.0.0.1:3001/rxdb", { allowLoopbackHttp: true }));
  assert.throws(() => normalizeProxyBaseUrl("http://[::ffff:127.0.0.1]:3001", { allowLoopbackHttp: true }));
  assert.throws(() => normalizeProxyBaseUrl("http://merchant.example/rxdb", { allowLoopbackHttp: true }));

  assert.equal(
    normalizeProxyBaseUrl("http://127.0.0.1:3001/api/rxdb/", { allowLoopbackHttp: true }),
    "http://127.0.0.1:3001/api/rxdb",
  );
  assert.equal(
    normalizeProxyBaseUrl("http://localhost:8080/rxdb", { allowLoopbackHttp: true }),
    "http://localhost:8080/rxdb",
  );
  assert.equal(
    normalizeProxyBaseUrl("http://[::1]:3001/rxdb", { allowLoopbackHttp: true }),
    "http://[::1]:3001/rxdb",
  );
  assert.equal(normalizeProxyBaseUrl("/api/paymos/rxdb/"), "/api/paymos/rxdb");
  assert.equal(normalizeProxyBaseUrl("https://pos.merchant.example/sync/"), "https://pos.merchant.example/sync");
});

test("browser guard: rejects Paymos HMAC headers and secret prefixes in custom headers", async () => {
  assert.throws(
    () =>
      createPaymosPullHandler({
        proxyBaseUrl: "/api/paymos/rxdb",
        headers: { "X-Request-Timestamp": "1700000000" },
      }),
    (err) => err instanceof PaymosBrowserCredentialError,
  );

  assert.throws(
    () =>
      createPaymosPullHandler({
        proxyBaseUrl: "/api/paymos/rxdb",
        headers: { Authorization: "HMAC-SHA256 pk_test_1:abc" },
      }),
    (err) => err instanceof PaymosBrowserCredentialError,
  );

  const dynamicLeak = createPaymosPullHandler({
    proxyBaseUrl: "/api/paymos/rxdb",
    getHeaders: async () => ({ "X-Custom": ["sk", "test", "leak99"].join("_") }),
    fetch: async () => new Response("{}", { status: 200 }),
  });

  await assert.rejects(
    () => dynamicLeak(undefined, 10),
    (err) => err instanceof PaymosBrowserCredentialError,
  );
});

test("pullHandler: validates hosted_checkout_url, rejects redirects/oversized bodies, and redacts ProblemDetails", async () => {
  const validPull = createPaymosPullHandler({
    proxyBaseUrl: "http://127.0.0.1:4000/rxdb",
    allowLoopbackHttp: true,
    collection: "invoices",
    fetch: async (url) => {
      assert.ok(url.startsWith("http://127.0.0.1:4000/rxdb/pull/invoices?"));
      assert.ok(url.includes("limit=25"));
      return new Response(
        JSON.stringify({
          documents: [
            {
              id: "inv_77",
              project_id: "prj_1",
              status: "paid",
              is_final: true,
              is_test: true,
              external_order_id: "ord_77",
              amount: "15.00",
              currency: "USD",
              hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_77",
              created_at: 1700000000,
              updated_at: 1700000050,
              _deleted: false,
            },
          ],
          checkpoint: { updated_at: 1700000050, id: "inv_77" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    },
  });

  const pulled = await validPull(undefined, 25);
  assert.equal(pulled.documents.length, 1);
  assert.equal(pulled.documents.at(0)?.id, "inv_77");
  assert.equal(pulled.documents.at(0)?.hosted_checkout_url, "https://checkout.paymos.io/invoice/inv_77");
  assert.deepEqual(pulled.checkpoint, { updated_at: 1700000050, id: "inv_77" });

  // Spoofed checkout URL rejected fail-closed
  const badUrlPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () =>
      new Response(
        JSON.stringify({
          documents: [
            {
              id: "inv_77",
              project_id: "prj_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              external_order_id: "ord_77",
              amount: "15.00",
              currency: "USD",
              hosted_checkout_url: "https://evil.example/invoice/inv_77",
              created_at: 1700000000,
              updated_at: 1700000050,
              _deleted: false,
            },
          ],
          checkpoint: null,
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => badUrlPull(undefined, 10),
    (err) => err instanceof PaymosHttpError && err.code === "invalid_upstream_document",
  );

  // Redirect rejected fail-closed
  const redirectPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () => new Response(null, { status: 302, headers: { Location: "https://evil.example" } }),
  });
  await assert.rejects(
    () => redirectPull(undefined, 10),
    (err) => err instanceof PaymosHttpError && err.code === "unexpected_redirect",
  );

  // RFC 9457 ProblemDetails redacted via O(N) redactor
  const leakSecret = ["sk", "test", "secret99"].join("_");
  const problemPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () =>
      new Response(
        JSON.stringify({
          type: "https://paymos.io/docs/errors/codes#unauthorized",
          title: "Unauthorized",
          status: 401,
          detail: `Bad token ${leakSecret}`,
          code: "unauthorized",
        }),
        { status: 401, headers: { "Content-Type": "application/problem+json" } },
      ),
  });
  await assert.rejects(
    () => problemPull(undefined, 10),
    (err) =>
      err instanceof PaymosHttpError &&
      err.status === 401 &&
      err.code === "unauthorized" &&
      !err.message.includes(leakSecret) &&
      err.message.includes(REDACTED),
  );
});

test("pushHandler: validates outbox rows and receives converged master conflicts + created_invoices callback", async () => {
  const notified = [];
  const outboxEntry = {
    ...createPaymosOutboxEntry({
      id: "ob_1",
      project_id: "prj_1",
      external_order_id: "pos-42",
      amount: "12.50",
      currency: "USD",
      is_test: true,
      nowSeconds: 1700000000,
    }),
    _deleted: false,
  };

  const pushOutbox = createPaymosOutboxPushHandler({
    proxyBaseUrl: "/rxdb",
    onCreatedInvoices(invoices) {
      notified.push(...invoices);
    },
    fetch: async (url, init) => {
      assert.equal(url, "/rxdb/push/outbox");
      assert.equal(init?.method, "POST");
      return new Response(
        JSON.stringify({
          conflicts: [
            {
              ...outboxEntry,
              sync_status: "completed",
              attempts: 1,
              updated_at: 1700000010,
              remote_invoice_id: "inv_pos_42",
              hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_pos_42",
            },
          ],
          created_invoices: [
            {
              id: "inv_pos_42",
              project_id: "prj_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              external_order_id: "pos-42",
              amount: "12.50",
              currency: "USD",
              hosted_checkout_url: "https://checkout.paymos.io/invoice/inv_pos_42",
              created_at: 1700000010,
              updated_at: 1700000010,
              _deleted: false,
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    },
  });

  const conflicts = await pushOutbox([{ newDocumentState: outboxEntry }]);
  assert.equal(conflicts.length, 1);
  assert.equal(conflicts.at(0)?.sync_status, "completed");
  assert.equal(conflicts.at(0)?.remote_invoice_id, "inv_pos_42");
  assert.equal(conflicts.at(0)?.hosted_checkout_url, "https://checkout.paymos.io/invoice/inv_pos_42");
  assert.equal(notified.length, 1);
  assert.equal(notified.at(0)?.id, "inv_pos_42");
});

test("browser guard [HIGH-2, LOW-4]: prototype/non-enumerable/recursive/percent-encoded smuggling, Headers/tuple rejection, and *.paymos.io host lock", async () => {
  const secretDyn = ["sk", "test", "smuggle99"].join("_");
  const encodedSecret = encodeURIComponent(secretDyn);

  // Prototype-inherited apiSecret
  const protoWithSecret = { apiSecret: secretDyn };
  const inheritedOpts = Object.assign(Object.create(protoWithSecret), {
    proxyBaseUrl: "/api/rxdb",
  });
  assert.throws(
    () => createPaymosPullHandler(inheritedOpts),
    (err) => err instanceof PaymosBrowserCredentialError,
  );

  // Non-enumerable credential property
  const nonEnumOpts = { proxyBaseUrl: "/api/rxdb" };
  Object.defineProperty(nonEnumOpts, "hiddenSecret", {
    value: secretDyn,
    enumerable: false,
  });
  assert.throws(
    () => createPaymosPushHandler(nonEnumOpts),
    (err) => err instanceof PaymosBrowserCredentialError,
  );

  // Deeply nested & percent-encoded credential smuggling
  assert.throws(
    () =>
      createPaymosPullHandler({
        proxyBaseUrl: "/api/rxdb",
        headers: { "X-Meta": `token=${encodedSecret}` },
      }),
    (err) => err instanceof PaymosBrowserCredentialError,
  );

  // Secrets inside proxyBaseUrl or projectId throw PaymosBrowserCredentialError ([LOW-4])
  assert.throws(
    () => createPaymosPullHandler({ proxyBaseUrl: `/api/rxdb/${secretDyn}` }),
    (err) => err instanceof PaymosBrowserCredentialError,
  );
  assert.throws(
    () => createPaymosPullHandler({ proxyBaseUrl: "/api/rxdb", projectId: secretDyn }),
    (err) => err instanceof PaymosBrowserCredentialError,
  );

  // Reject Web Headers instance, tuple array, and forbidden header names in sanitizeBrowserHeaders
  assert.throws(() =>
    createPaymosPullHandler({
      proxyBaseUrl: "/api/rxdb",
      headers: new Headers({ "X-Session": "abc" }),
    }),
  );
  assert.throws(() =>
    createPaymosPullHandler({
      proxyBaseUrl: "/api/rxdb",
      headers: [["X-Session", "abc"]],
    }),
  );

  const apiKeyHeader = ["X", "Api", "Key"].join("-");
  const paymosCustomHeader = ["X", "Paymos", "Token"].join("-");
  for (const badHeaders of [
    { [apiKeyHeader]: "anything" },
    { [paymosCustomHeader]: "anything" },
    { "X-Webhook-Signature": "t=1,v1=abc" },
  ]) {
    assert.throws(
      () => createPaymosPullHandler({ proxyBaseUrl: "/api/rxdb", headers: badHeaders }),
      (err) => err instanceof PaymosBrowserCredentialError,
    );
  }

  // Case-variant reserved/duplicate header rejection ([LOW-4])
  assert.throws(() =>
    createPaymosPushHandler({
      proxyBaseUrl: "/api/rxdb",
      headers: { "content-type": "text/plain" },
    }),
  );
  assert.throws(() =>
    createPaymosPullHandler({
      proxyBaseUrl: "/api/rxdb",
      headers: { "X-Tenant": "a", "x-tenant": "b" },
    }),
  );

  // Block ALL paymos.io and *.paymos.io hosts (constructed dynamically so negative test URLs are never crawled as docs)
  const apexHost = ["paymos", "io"].join(".");
  for (const host of [
    `https://${apexHost}`,
    `https://${apexHost}/rxdb`,
    `https://custom.${apexHost}/rxdb`,
    `https://edge.api.${apexHost}/rxdb`,
  ]) {
    assert.throws(
      () => normalizeProxyBaseUrl(host),
      (err) => err instanceof PaymosBrowserCredentialError,
    );
  }
});

test("browser handlers [MEDIUM-6, LOW-1]: mid-stream errors, throwing onCreatedInvoices, cross-realm Uint8Array, and wire HTTP status precedence", async () => {
  const secretDyn = ["sk", "test", "cb_leak99"].join("_");

  // [LOW-1]: Wire HTTP status (503) beats spoofed JSON body status (400 AND 200)
  const spoofedErrorStatusPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () =>
      new Response(
        JSON.stringify({
          title: "Spoofed Bad Request",
          status: 400,
          detail: `Upstream down ${secretDyn}`,
          code: "service_unavailable",
        }),
        { status: 503, headers: { "Content-Type": "application/problem+json" } },
      ),
  });
  await assert.rejects(
    () => spoofedErrorStatusPull(undefined, 10),
    (err) =>
      err instanceof PaymosHttpError &&
      err.status === 503 &&
      err.problemDetails.status === 503 &&
      err.problemDetails.category === "unavailable" &&
      !err.message.includes(secretDyn) &&
      err.message.includes(REDACTED),
  );

  const spoofed200StatusPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () =>
      new Response(
        JSON.stringify({
          title: "Spoofed OK",
          status: 200,
          detail: `Upstream down ${secretDyn}`,
          code: "service_unavailable",
        }),
        { status: 503, headers: { "Content-Type": "application/problem+json" } },
      ),
  });
  await assert.rejects(
    () => spoofed200StatusPull(undefined, 10),
    (err) =>
      err instanceof PaymosHttpError &&
      err.status === 503 &&
      !err.message.includes(secretDyn),
  );

  // [MEDIUM-6]: Mid-stream read error becomes sanitized PaymosHttpError
  const brokenStreamPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.error(new Error(`socket reset ${secretDyn}`));
          },
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => brokenStreamPull(undefined, 10),
    (err) =>
      err instanceof PaymosHttpError &&
      err.code === "replication_stream_error" &&
      !err.message.includes(secretDyn),
  );

  // [MEDIUM-6]: Cross-realm Uint8Array chunk handled cleanly via ArrayBuffer.isView
  const payloadBytes = Buffer.from(JSON.stringify({ documents: [], checkpoint: null }), "utf8");
  const crossRealmChunk = vm.runInNewContext(
    `Uint8Array.from(${JSON.stringify([...payloadBytes])})`,
  );
  assert.equal(crossRealmChunk instanceof Uint8Array, false);
  assert.equal(ArrayBuffer.isView(crossRealmChunk), true);
  const crossRealmPull = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ "Content-Type": "application/json" }),
      body: {
        getReader() {
          let done = false;
          return {
            async read() {
              if (done) return { done: true, value: undefined };
              done = true;
              return { done: false, value: crossRealmChunk };
            },
            async cancel() {},
            releaseLock() {},
          };
        },
        async cancel() {},
      },
      async arrayBuffer() {
        return payloadBytes.buffer;
      },
    }),
  });
  const xrRes = await crossRealmPull(undefined, 10);
  assert.deepEqual(xrRes.documents, []);

  // [MEDIUM-6]: Throwing onCreatedInvoices callback becomes sanitized PaymosHttpError
  const ob = {
    ...createPaymosOutboxEntry({
      id: "ob_cb_1",
      project_id: "prj_1",
      external_order_id: "ord_cb_1",
      amount: "10.00",
      currency: "USD",
      is_test: true,
      nowSeconds: 1700000000,
    }),
    _deleted: false,
  };
  const throwingCbPush = createPaymosOutboxPushHandler({
    proxyBaseUrl: "/rxdb",
    onCreatedInvoices() {
      throw new Error(`local db crash ${secretDyn}`);
    },
    fetch: async () =>
      new Response(
        JSON.stringify({
          conflicts: [],
          created_invoices: [
            {
              id: "inv_cb_1",
              project_id: "prj_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              external_order_id: "ord_cb_1",
              amount: "10.00",
              currency: "USD",
              created_at: 1700000001,
              updated_at: 1700000001,
              _deleted: false,
            },
          ],
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => throwingCbPush([{ newDocumentState: ob }]),
    (err) =>
      err instanceof PaymosHttpError &&
      err.code === "callback_error" &&
      !err.message.includes(secretDyn),
  );
});

test("pullHandler [MEDIUM-R2-2]: enforces options.isTest and options.projectId on pulled invoices and payment channels", async () => {
  // Reject non-boolean isTest upfront
  assert.throws(() =>
    createPaymosPullHandler({ proxyBaseUrl: "/rxdb", isTest: "true" }),
  );

  // Invoice pull: mismatched is_test throws PaymosPartitionMismatchError
  const pullWrongPartitionInv = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    collection: "invoices",
    isTest: true,
    projectId: "prj_1",
    fetch: async () =>
      new Response(
        JSON.stringify({
          documents: [
            {
              id: "inv_m_1",
              project_id: "prj_1",
              status: "paid",
              is_final: true,
              is_test: false, // Production doc returned to Sandbox pull!
              external_order_id: "ord_m_1",
              amount: "10.00",
              currency: "USD",
              created_at: 1700000000,
              updated_at: 1700000010,
              _deleted: false,
            },
          ],
          checkpoint: null,
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => pullWrongPartitionInv(undefined, 10),
    (err) => err instanceof PaymosPartitionMismatchError,
  );

  // Invoice pull: mismatched project_id throws 502 project_mismatch
  const pullWrongProjectInv = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    collection: "invoices",
    isTest: true,
    projectId: "prj_1",
    fetch: async () =>
      new Response(
        JSON.stringify({
          documents: [
            {
              id: "inv_m_2",
              project_id: "prj_other",
              status: "paid",
              is_final: true,
              is_test: true,
              external_order_id: "ord_m_2",
              amount: "10.00",
              currency: "USD",
              created_at: 1700000000,
              updated_at: 1700000010,
              _deleted: false,
            },
          ],
          checkpoint: null,
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => pullWrongProjectInv(undefined, 10),
    (err) => err instanceof PaymosHttpError && err.status === 502 && err.code === "project_mismatch",
  );

  // Payment-channel pull: also enforces both isTest and projectId
  const pullWrongPartitionCh = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    collection: "payment-channels",
    isTest: false,
    projectId: "prj_1",
    fetch: async () =>
      new Response(
        JSON.stringify({
          documents: [
            {
              id: "pch_m_1",
              project_id: "prj_1",
              external_id: "cust_1",
              status: "active",
              is_accepting_payments: true,
              is_fully_provisioned: true,
              is_test: true,
              networks: [],
              created_at: 1700000000,
              updated_at: 1700000010,
              _deleted: false,
            },
          ],
          checkpoint: null,
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => pullWrongPartitionCh(undefined, 10),
    (err) => err instanceof PaymosPartitionMismatchError,
  );

  const pullWrongProjectCh = createPaymosPullHandler({
    proxyBaseUrl: "/rxdb",
    collection: "payment-channels",
    isTest: true,
    projectId: "prj_1",
    fetch: async () =>
      new Response(
        JSON.stringify({
          documents: [
            {
              id: "pch_m_2",
              project_id: "prj_other",
              external_id: "cust_2",
              status: "active",
              is_accepting_payments: true,
              is_fully_provisioned: true,
              is_test: true,
              networks: [],
              created_at: 1700000000,
              updated_at: 1700000010,
              _deleted: false,
            },
          ],
          checkpoint: null,
        }),
        { status: 200 },
      ),
  });
  await assert.rejects(
    () => pullWrongProjectCh(undefined, 10),
    (err) => err instanceof PaymosHttpError && err.status === 502 && err.code === "project_mismatch",
  );
});

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";

import {
  containsAnchoredSecretPrefix,
  maskKey,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("redactor: Esc2Mode.All catches 2-byte alpha/underscore ESC inside control strings", () => {
  const dcsWithEscM = "\x1bPsk\x1bM_test_SECRET99\x1b\\";
  const r1 = redactSecrets(dcsWithEscM);
  assert.equal(r1.includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(dcsWithEscM).includes("SECRET99"), false);

  const apcWithEscD = "\x1b_sk\x1bD_test_SECRET88\x1b\\";
  assert.equal(redactSecrets(apcWithEscD).includes("SECRET88"), false);
});

test("redactor: Esc2Mode VT100/NonIdent/NonAlpha catches v1= and HMAC-SHA256 splits", () => {
  const sig = "a".repeat(64);
  const v1Split = `v\x1b7\x1b1=${sig}`;
  assert.equal(redactSecrets(v1Split).includes(sig), false);

  const hmacSplit = "HMAC-SHA\x1b7\x1b256 pk_test_key:AbCdEfGhIjKlMnOpQrStUvWxYz012345";
  assert.equal(redactSecrets(hmacSplit).includes("AbCdEfGhIjKlMnOpQrStUvWxYz012345"), false);
});

test("redactor: 5-bit selective control-string unwrap handles all 5 kinds + ident introducers", () => {
  const oscAndDcs = "\x1b]0;noise\x07\x1bP" + ["sk", "test", "SEL111"].join("_") + "\x1b\\";
  assert.equal(redactSecrets(oscAndDcs).includes("SEL111"), false);

  const oscAndApcBareUnderscore = "\x1b]0;noise\x07sk\x1b_test_SEL222\x1b\\";
  assert.equal(redactSecrets(oscAndApcBareUnderscore).includes("SEL222"), false);

  const pmAndSos = "\x1b^noise\x1b\\\x1bX" + ["pk", "test", "SEL333"].join("_") + "\x1b\\";
  assert.equal(redactSecrets(pmAndSos).includes("SEL333"), false);

  const dcsAndOsc = "\x1bPnoise\x1b\\\x1b]0;" + ["whsec", "SEL444"].join("_") + "\x07";
  assert.equal(redactSecrets(dcsAndOsc).includes("SEL444"), false);
});

test("redactor: no intermediate-pass skipping catches multi-layer percent + OSC evasions", () => {
  const vecA = "%2573k%1b]0;hi%07_test_%25252520SECRET99";
  assert.equal(redactSecrets(vecA).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecA).includes("SECRET99"), false);

  const vecB = "sk%1b]%250afoo%07_test_SECRET99";
  assert.equal(redactSecrets(vecB).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecB).includes("SECRET99"), false);

  const vecC = "%2573k\x1b]%0afoo\x07_test_SECRET99";
  assert.equal(redactSecrets(vecC).includes("SECRET99"), false);
});

test("redactor: bounded follow-up control-strip queue catches post-strip decoded ANSI", () => {
  const payload = ["s\x1b[31m%1\x1b[31mb[31mk", "live", "REALSECRET999"].join("_");
  assert.equal(redactSecrets(payload).includes("REALSECRET999"), false);
  assert.equal(sanitizeForDisplay(payload).includes("REALSECRET999"), false);
});

test("redactor: cumulative decodePass + seenRemPasses fails closed on 7..12-pass ANSI-split", () => {
  assert.equal(redactSecrets("%252525252525\x1b[31m61"), REDACTED);
  assert.equal(redactSecrets("%2525252525\x1b[31m2561"), REDACTED);
  assert.equal(redactSecrets("%\x1b[31m25252525252561"), REDACTED);
  assert.equal(redactSecrets("%252525252525\x1b[31m252525252561"), REDACTED);
});

test("redactor: zero \\x1b[R CSI fusion preserves [REDACTED] marker intact", () => {
  assert.equal(scrubControlChars("\x1b[REDACTED]"), REDACTED);
  const dynSecret = ["sk", "test", "fusion123456"].join("_");
  const out = sanitizeForDisplay(`\x1b${dynSecret}`);
  assert.equal(out, REDACTED);
  assert.equal(out.startsWith("[REDACTED]"), true);
});

test("redactor: UTF-8/Unicode strings preserved safely and maskKey edge cases", () => {
  const sample = "Über Straße 😀 Привет 支付 order-123";
  assert.equal(redactSecrets(sample), sample);
  assert.equal(sanitizeForDisplay(sample), sample);

  const truncated = redactAndTruncate("😀😀😀😀😀", 6);
  assert.equal(truncated.isWellFormed(), true);
  assert.ok(truncated.length <= 6);

  const withSecret = "Привет " + ["pk", "test", "abc12345"].join("_") + " 支付";
  assert.equal(sanitizeForDisplay(withSecret), `Привет ${REDACTED} 支付`);

  assert.equal(containsAnchoredSecretPrefix("inv_orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("pk_"), true);
  assert.equal(containsAnchoredSecretPrefix("sk_"), true);
  assert.equal(containsAnchoredSecretPrefix("rk_"), true);
  assert.equal(containsAnchoredSecretPrefix("whsec_"), true);
  assert.equal(containsAnchoredSecretPrefix("wgt_"), true);

  assert.equal(maskKey("pk_test_1234567890"), "pk_test_****");
  assert.equal(maskKey("abcd"), "****");
  assert.equal(maskKey("bad\nkey"), "(invalid)");
  assert.equal(maskKey(""), "(not configured)");
});

test("redactor: RFC 9110 challenge params vs real auth headers + quote nesting", () => {
  const challenge = 'WWW-Authenticate: Bearer realm="paymos", error="invalid_token"';
  assert.equal(redactSecrets(challenge), challenge);

  const authPrefix = ["Authorization", "Bearer"].join(": ");
  const realTokenHeader = `${authPrefix} eyJhbGciOiJIUzI1NiJ9.payload.sig`;
  assert.equal(redactSecrets(realTokenHeader), `${authPrefix} ${REDACTED}`);

  const contraction = "don't expose users' Bearer eyJhbGciOiJIUzI1NiJ9.abc.def at 5 o'clock";
  const redactedContraction = redactSecrets(contraction);
  assert.equal(redactedContraction.includes("eyJhbGciOiJIUzI1NiJ9"), false);
  assert.equal(redactedContraction.includes("don't"), true);
});

test("redactor: nF ESC, 0-param CSI, braced Unicode escapes, and Basic auth edge cases", () => {
  const secretDyn = ["sk", "test", "SECRET99"].join("_");
  const whsecDyn = ["whsec", "MYWEBHOOK99"].join("_");

  for (const poc of [
    `\x1b sk\x1b[31m_test_SECRET99`,
    `\x1b[sk\x1b[31m_test_SECRET99`,
    `\x1b whsec\x1b[31m_MYWEBHOOK99`,
    `\u009bsk\x1b[31m_test_SECRET99`,
    `\x1b[sk\x1b[m_test_SECRET99`,
    `\x1b[=sk\x1b[m_test_SECRET99`,
  ]) {
    assert.equal(redactSecrets(poc).includes("SECRET99"), false);
    assert.equal(redactSecrets(poc).includes("MYWEBHOOK99"), false);
    assert.equal(sanitizeForDisplay(poc), REDACTED);
  }

  assert.equal(sanitizeForDisplay(`\x1b ${secretDyn}`), REDACTED);
  assert.equal(sanitizeForDisplay(`\x1b ${whsecDyn}`), REDACTED);

  const depthPoc = "%252525252525\\u{000000000000\x1b[31m61}";
  assert.equal(redactSecrets(depthPoc), REDACTED);
  assert.equal(sanitizeForDisplay(depthPoc), REDACTED);

  for (const poc of [
    "%2542asic%1b[31m dXNlcjpwYXNz%25252540",
    "Basic dXNlcjpwYXNz@",
    "Basic dXNlcjpwYXNz%40",
  ]) {
    const r = redactSecrets(poc);
    assert.equal(r.includes("dXNlcjpwYXNz"), false);
    assert.equal(r.includes(REDACTED), true);
  }
});

test("redactor: 26 KB / 100 KB stress, 1 MiB fail-closed budget, and linear O(N) scaling", () => {
  const p6 = "%252525252561";
  const block =
    '\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1\x1b[aWWW-Authenticate: Bearer realm="paymos", Basic realm="paymos" ';
  const stress26k = p6 + block.repeat(Math.ceil(26_000 / block.length));
  const stress100k = p6 + block.repeat(Math.ceil(100_000 / block.length));

  // Warm up V8 JIT so shared CI runners stay deterministic
  for (let w = 0; w < 3; w += 1) {
    redactSecrets(p6 + block.repeat(25));
  }

  const t26 = performance.now();
  assert.equal(redactSecrets(stress26k), stress26k);
  const dt26 = performance.now() - t26;
  assert.ok(dt26 < 800, `Expected 26 KB stress < 800 ms, got ${dt26.toFixed(1)} ms`);

  const t100 = performance.now();
  assert.equal(redactSecrets(stress100k), stress100k);
  const dt100 = performance.now() - t100;
  assert.ok(dt100 < 2500, `Expected 100 KB stress < 2500 ms, got ${dt100.toFixed(1)} ms`);

  // 1 MiB adversarial multi-mode input trips MAX_DERIVED_VIEW_CHARS -> fail closed
  const stress1mb = p6 + block.repeat(Math.ceil(1_048_576 / block.length));
  assert.equal(redactSecrets(stress1mb), REDACTED);

  // Plain 1 MiB benign text passes through untouched
  const plain1mb = "normal_invoice_log_entry_123456 ".repeat(32_768);
  assert.equal(redactSecrets(plain1mb), plain1mb);

  // Linear O(N) scaling check (81 KB / 27 KB < 5.5x using min-of-3)
  const scaleBlock =
    "\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1hello_world_0123456789";
  const stress27k = p6 + scaleBlock.repeat(Math.ceil(27_000 / scaleBlock.length));
  const stress81k = p6 + scaleBlock.repeat(Math.ceil(81_000 / scaleBlock.length));

  const measureMin = (input) => {
    let best = Infinity;
    for (let s = 0; s < 3; s += 1) {
      const start = performance.now();
      assert.equal(redactSecrets(input), input);
      const elapsed = performance.now() - start;
      if (elapsed < best) best = elapsed;
    }
    return best;
  };
  const dur27 = Math.max(1, measureMin(stress27k));
  const dur81 = measureMin(stress81k);
  const ratio = dur81 / dur27;
  assert.ok(
    ratio < 5.5,
    `Expected linear O(N) scaling (< 5.5x), got ${ratio.toFixed(2)}x (${dur27.toFixed(1)} ms vs ${dur81.toFixed(1)} ms)`,
  );
});

test("redactor [CRITICAL-2]: CSI digit-lead, non-SGR hex CSI body, aborted CSI mid-token, and erase/cursor combos", () => {
  // 13 CRITICAL-2 PoCs — all MUST redact cleanly in BOTH redactSecrets() and sanitizeForDisplay()
  const critical2Cases = [
    { input: "v1=012345678\x1b[0123456789a\x1b[Kbcdef", leak: "bcdef" },
    { input: "v1=01234567\u009b89abcdef", leak: "89abcdef" },
    { input: "v1=01234567\x1b[89abcdef", leak: "89abcdef" },
    { input: "\x1b[0" + ["sk", "test", "REAL99"].join("_"), leak: "REAL99" },
    { input: "\x1b[0" + ["pk", "live", "REAL99"].join("_"), leak: "REAL99" },
    { input: "\x1b[0" + ["whsec", "REAL99"].join("_"), leak: "REAL99" },
    { input: "\x1b[0Bearer REALTOKEN99", leak: "REALTOKEN99" },
    { input: "\x1b[0Basic dXNlcjpwYXNz", leak: "dXNlcjpwYXNz" },
    { input: "\x1b[0Token REALTOKEN99", leak: "REALTOKEN99" },
    { input: "\x1b[0v1=0123456789abcdef", leak: "0123456789abcdef" },
    { input: "Bearer \x1b[0Bearer REALTOKEN99", leak: "REALTOKEN99" },
    { input: "s\x1b[0" + ["k", "test", "REAL99"].join("_"), leak: "REAL99" },
    { input: "%1b[0" + ["sk", "test", "REAL99"].join("_"), leak: "REAL99" },
    { input: "\u009b0" + ["sk", "test", "REAL99"].join("_"), leak: "REAL99" },
    { input: ["sk", "test", "head"].join("_") + "\x1b[12345678", leak: "12345678" },
    { input: ["whsec", "ABCD"].join("_") + "\x1b[12345678", leak: "12345678" },
    { input: "Bearer head1234\x1b[12345678", leak: "12345678" },
  ];

  for (const { input, leak } of critical2Cases) {
    const r = redactSecrets(input);
    const s = sanitizeForDisplay(input);
    assert.equal(r.includes(leak), false, `redactSecrets leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(r)}`);
    assert.equal(s.includes(leak), false, `sanitizeForDisplay leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(s)}`);
  }

  // Explicit secret with aborted CSI mid-token
  const explicitAborted = "mysec\x1b[12345678";
  assert.equal(redactSecrets(explicitAborted, ["mysec12345678"]).includes("12345678"), false);
  assert.equal(sanitizeForDisplay(explicitAborted, ["mysec12345678"]).includes("12345678"), false);

  // Proactive Round-2 erase/cursor trap combos
  const eraseCursorCombos = [
    { input: "\x1b[s\x1b[k\x1b[K_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[s\x1b[k\x1b[H_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[B\x1b[e\x1b[Karer REALTOKEN99", leak: "REALTOKEN99" },
    { input: "\x1b[H\x1b[M\x1b[KAC-SHA256 mykey:SIG123456", leak: "SIG123456" },
    { input: "sk_\x1b[1t\x1b[Kest_SECRET99", leak: "SECRET99" },
  ];
  for (const { input, leak } of eraseCursorCombos) {
    const r = redactSecrets(input);
    const s = sanitizeForDisplay(input);
    assert.equal(r.includes(leak), false, `redactSecrets leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(r)}`);
    assert.equal(s.includes(leak), false, `sanitizeForDisplay leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(s)}`);
  }

  // Zero false positives on benign ANSI sequences & trailing SGR/DEC private mode
  assert.equal(redactSecrets("\x1b[31mHello World\x1b[0m"), "\x1b[31mHello World\x1b[0m");
  assert.equal(sanitizeForDisplay("\x1b[31mHello World\x1b[0m"), "Hello World");

  const styledSecret = "\x1b[31m" + ["sk", "test", "SECRET99"].join("_") + "\x1b[0m done";
  const styledOut = sanitizeForDisplay(styledSecret);
  assert.equal(styledOut.includes("SECRET99"), false);
  assert.equal(styledOut.includes("done"), true);

  assert.equal(redactSecrets("v1=0123456789abcde\x1b[0m"), "v1=0123456789abcde\x1b[0m");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[?25h"), "v1=0123456789abcde\x1b[?25h");
});

test("redactor [HIGH-7, HIGH-8, MEDIUM-4]: = separators, v1:=/v1==, quoted schemes, maskKey, unterminated OSC & CSI-space splits", () => {
  // [HIGH-7] = separators, multi-separator v1, wrapped schemes, odd escaped quote, colon challenge
  const high7Cases = [
    { input: "Bearer=REALTOKEN99", leak: "REALTOKEN99" },
    { input: "Bearer==REALTOKEN99", leak: "REALTOKEN99" },
    { input: "Bearer = REALTOKEN99", leak: "REALTOKEN99" },
    { input: "Basic=dXNlcjpwYXNz", leak: "dXNlcjpwYXNz" },
    { input: "Token=REALTOKEN99", leak: "REALTOKEN99" },
    { input: "HMAC-SHA256===mykey:SIG123456", leak: "SIG123456" },
    { input: "Bearer%3dREALTOKEN99", leak: "REALTOKEN99" },
    { input: "Bearer%253dREALTOKEN99", leak: "REALTOKEN99" },
    { input: "v1==0123456789abcdef", leak: "0123456789abcdef" },
    { input: "v1:=0123456789abcdef", leak: "0123456789abcdef" },
    { input: "v1= =0123456789abcdef", leak: "0123456789abcdef" },
    { input: 'Bearer "Bearer" REALTOKEN99', leak: "REALTOKEN99" },
    { input: "Bearer 'Bearer' REALTOKEN99", leak: "REALTOKEN99" },
    { input: 'Bearer \\"Bearer\\" REALTOKEN99', leak: "REALTOKEN99" },
    { input: "Bearer (Bearer) REALTOKEN99", leak: "REALTOKEN99" },
    { input: 'prefix \\" Bearer "REALTOKEN99"', leak: "REALTOKEN99" },
    { input: 'Bearer " REALTOKEN99"', leak: "REALTOKEN99" },
    { input: "Bearer:realm=REALTOKEN99", leak: "REALTOKEN99" },
  ];

  for (const { input, leak } of high7Cases) {
    const r = redactSecrets(input);
    const s = sanitizeForDisplay(input);
    assert.equal(r.includes(leak), false, `redactSecrets leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(r)}`);
    assert.equal(s.includes(leak), false, `sanitizeForDisplay leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(s)}`);
  }

  // [HIGH-8] maskKey() NEVER leaks any prefix of unrecognized non-prefixed secrets
  assert.equal(maskKey("supersecret1234"), "****");
  assert.equal(maskKey("my_unprefixed_secret_token_xyz"), "****");
  assert.equal(maskKey(["sk", "live", "12345678"].join("_")), "sk_live_****");
  assert.equal(maskKey(["whsec", "12345678"].join("_")), "whsec_****");

  // [MEDIUM-4] Unterminated OSC mid-token and clean-head + CSI + space + tail
  const medium4Cases = [
    { input: ["sk", "test", "head"].join("_") + "\x1b]0;tail99", leak: "tail99" },
    { input: "v1=0123456789abcdef\x1b]0;fedcba9876543210", leak: "fedcba9876543210" },
    { input: "Bearer ABCD1234\x1b[31m EFGH5678", leak: "EFGH5678" },
  ];
  for (const { input, leak } of medium4Cases) {
    const r = redactSecrets(input);
    const s = sanitizeForDisplay(input);
    assert.equal(r.includes(leak), false, `redactSecrets leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(r)}`);
    assert.equal(s.includes(leak), false, `sanitizeForDisplay leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(s)}`);
  }
});

test("redactor [HIGH-R2-1, HIGH-R2-2, LOW-R2-1]: O(N) 64K backslash run, CSI B/G/E/F/L/M & SGR-only/DCS/quoted-escape PoCs, CSI flood perf, and prose word 'expiration'", () => {
  // [HIGH-R2-1]: 64,000-backslash run collapses in O(N) linear time (vs ~1,543 ms O(N^2)) and fails closed (>6 passes)
  const bs64k = "\\".repeat(64_000) + "n";
  // Warm up V8 JIT and take min-of-3 to avoid single-GC noise on shared CI runners
  redactSecrets("\\".repeat(1_024) + "n");
  let dtBs = Number.POSITIVE_INFINITY;
  for (let i = 0; i < 3; i += 1) {
    const tBs = performance.now();
    assert.equal(redactSecrets(bs64k), REDACTED);
    dtBs = Math.min(dtBs, performance.now() - tBs);
  }
  assert.ok(dtBs < 250, `Expected 64K backslash run < 250 ms, got ${dtBs.toFixed(1)} ms`);
  // Bounded <=6-pass backslash run passes through intact
  const bs32 = "\\".repeat(32) + "n";
  assert.equal(redactSecrets(bs32), bs32);

  // [HIGH-R2-2]: Parameterless CSI B/G/E/F/L/M + C1 + proactive Round-3 combos
  const r2Cases = [
    { input: "HMAC-SH\x1b[A\x1b[B256 mykey:SIG123456", leak: "SIG123456" },
    { input: "HMAC-SH\u009bA\u009bB256 mykey:SIG123456", leak: "SIG123456" },
    { input: "HMA\x1b[C\x1b[B-SHA256 mykey:SIG123456", leak: "SIG123456" },
    { input: "HMA\u009bC\u009bB-SHA256 mykey:SIG123456", leak: "SIG123456" },
    { input: "\x1b[s\x1b[k\x1b[B_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[s\x1b[k\x1b[G_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[s\x1b[k\x1b[E_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[s\x1b[k\x1b[F_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[s\x1b[k\x1b[L_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[s\x1b[k\x1b[M_test_SECRET99", leak: "SECRET99" },
    { input: "\u009bs\u009bk\u009bB_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[S\x1b[K\x1b[m_test_SECRET99", leak: "SECRET99" },
    { input: "\x1b[B\x1b[E\x1b[A\x1b[R\x1b[E\x1b[R\x1b[m REALTOKEN99", leak: "REALTOKEN99" },
    { input: "\x1bP\x1b[B\x1b[e\x1b[Karer REALTOKEN99\x1b\\", leak: "REALTOKEN99" },
    { input: 'Bearer "REAL\\u0022TOKEN99"', leak: "TOKEN99" },
    { input: 'Bearer "REAL\\x22TOKEN99"', leak: "TOKEN99" },
  ];

  for (const { input, leak } of r2Cases) {
    const r = redactSecrets(input);
    const s = sanitizeForDisplay(input);
    assert.equal(r.includes(leak), false, `redactSecrets leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(r)}`);
    assert.equal(s.includes(leak), false, `sanitizeForDisplay leaked ${leak} for ${JSON.stringify(input)} -> ${JSON.stringify(s)}`);
  }

  // Explicit secret with \x1b[H\x1b[A\x1b[B and C1 \u009bH\u009bA\u009bB
  for (const input of ["\x1b[H\x1b[A\x1b[Bsecret1234", "\u009bH\u009bA\u009bBsecret1234"]) {
    const r = redactSecrets(input, ["HAsecret1234"]);
    const s = sanitizeForDisplay(input, ["HAsecret1234"]);
    assert.equal(r.includes("secret1234"), false, `redactSecrets leaked explicit for ${JSON.stringify(input)}`);
    assert.equal(s.includes("secret1234"), false, `sanitizeForDisplay leaked explicit for ${JSON.stringify(input)}`);
  }

  // O(N) perf on 26 KB / 100 KB CSI floods (< 60 ms on local runner, safe headroom for CI)
  const csiFloodUnit = "\x1b[B\x1b[A\x1b[m hello ";
  const csi26k = csiFloodUnit.repeat(Math.ceil(26_000 / csiFloodUnit.length));
  const csi100k = csiFloodUnit.repeat(Math.ceil(100_000 / csiFloodUnit.length));
  const csi1mb = csiFloodUnit.repeat(Math.ceil(1_048_576 / csiFloodUnit.length));
  redactSecrets(csiFloodUnit.repeat(200)); // warm JIT

  const tCsi26 = performance.now();
  assert.equal(redactSecrets(csi26k), csi26k);
  const dtCsi26 = performance.now() - tCsi26;
  assert.ok(dtCsi26 < 250, `Expected 26 KB CSI flood < 250 ms, got ${dtCsi26.toFixed(1)} ms`);

  const tCsi100 = performance.now();
  assert.equal(redactSecrets(csi100k), csi100k);
  const dtCsi100 = performance.now() - tCsi100;
  assert.ok(dtCsi100 < 800, `Expected 100 KB CSI flood < 800 ms, got ${dtCsi100.toFixed(1)} ms`);

  const tCsi1m = performance.now();
  const res1m = redactSecrets(csi1mb);
  const dtCsi1m = performance.now() - tCsi1m;
  assert.ok(res1m === csi1mb || res1m === REDACTED);
  assert.ok(dtCsi1m < 3000, `Expected 1 MiB CSI flood < 3000 ms, got ${dtCsi1m.toFixed(1)} ms`);

  // [LOW-R2-1]: Prose word "expiration" is NOT redacted after "Token"
  const prose = "Token expiration is handled automatically";
  assert.equal(redactSecrets(prose), prose);
  assert.equal(sanitizeForDisplay(prose), prose);
});

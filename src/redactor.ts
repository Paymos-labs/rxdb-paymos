/**
 * Strictly O(N), fail-closed secret redactor, key masker, and ECMA-48
 * ANSI/C1/control scrubber for `rxdb-paymos`.
 *
 * Security invariants:
 * - Strictly linear-time O(N) scanners with zero catastrophic regex backtracking.
 * - Streaming `forEachMappedView` with a single reusable 4-`Int32Array` `StripScratch`
 *   buffer so peak memory stays strictly bounded (< 5 MB heap delta on 26 KB multi-control
 *   + VT100 stress inputs).
 * - Monotonic `oscWm` / `stWm` watermarks guarantee O(N) performance on 25k+
 *   7-bit and 8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods.
 * - Multi-view ANSI/C1/control stripping across both `redactSecrets` and
 *   `sanitizeForDisplay`, including `Esc2Mode.All`, `Esc2Mode.NonIdent`,
 *   `Esc2Mode.VT100` (stripping `\x1b7`/`\x1b8` while preserving `[A-Za-z_]`
 *   and `'0'..'6','9'` for `v\x1b7\x1b1=` and `HMAC-SHA\x1b7\x1b256`), and
 *   `Esc2Mode.NonAlpha` — including `Esc2Mode.All` whenever 2-byte alpha/underscore
 *   ESC appears inside control strings (e.g. `\x1bPsk\x1bM_test_SECRET99\x1b\\`).
 * - 5-bit `CtrlStringMode.StripSelective` honoring `stripIntro2Byte = true` for all
 *   5 kinds `[OSC, DCS, SOS, PM, APC]` and `stripIntro2Byte = false` for `[APC, DCS, SOS]`.
 * - No intermediate-pass skipping: runs control-stripping across every base pass
 *   from `baseCount - 1` down to `0`, tracks cumulative `decodePass` + `seenRemPasses`
 *   (catching 7..12-pass ANSI-split evasion fail-closed to `"[REDACTED]"`), uses a
 *   bounded follow-up control-strip queue, and fails closed if view caps are exceeded.
 * - Full `(cps, origStarts, origEnds, bsLevel, rawNewline)` view deduplication key.
 * - UTF-8/Unicode-safe (`Ü`, `ß`, `😀`, `Привет`, `支付`) with zero `\x1b[R` CSI fusion.
 */

export const REDACTED = "[REDACTED]" as const;
export const MIN_EXPLICIT_SECRET_LENGTH = 6;
export const MAX_DECODE_PASSES = 6;

export const CREDENTIAL_PREFIXES: readonly string[] = Object.freeze([
  "pk_live_",
  "pk_test_",
  "rk_live_",
  "rk_test_",
  "sk_live_",
  "sk_test_",
  "rs_live_",
  "rs_test_",
  "whsec_",
  "wgt_",
]);

const SHORT_ANCHORED_PREFIXES: readonly string[] = Object.freeze([
  "pk_",
  "rk_",
  "sk_",
  "rs_",
  "whsec_",
  "wgt_",
]);

export const CHALLENGE_PARAM_NAMES: ReadonlySet<string> = new Set([
  "realm",
  "charset",
  "error",
  "error_description",
  "error_uri",
  "scope",
]);

const MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length
const MAX_CHALLENGE_VALUE_LEN = 128;
const MAX_UNQUOTED_CHALLENGE_VALUE_LEN = 64;
const MAX_ESC_NF_INTERMEDIATES = 16;
const MAX_STREAMED_VIEWS = 4_096;
const MAX_DERIVED_VIEW_CHARS = 24_000_000;
const MAX_FOLLOW_UP_STRIPS = 64;
const MAX_FOLLOW_UP_RETAINED_CHARS = 4_000_000;
const TOKEN_LEAD_LOOKAHEAD = 12;
const REDACTED_UPPER = REDACTED.toUpperCase();
const REDACTED_CPS: readonly number[] = Array.from(REDACTED, (c) => c.charCodeAt(0));

const AUTH_PROSE_STOPWORDS: ReadonlySet<string> = new Set([
  "authentication",
  "authorization",
  "basic",
  "bearer",
  "credentials",
  "credential",
  "token",
  "tokens",
  "header",
  "headers",
  "scheme",
  "signature",
  "signing",
  "secret",
  "verification",
  "digest",
  "validation",
  "setup",
  "mode",
  "access",
  "auth",
  "request",
  "payload",
  "mismatch",
  "missing",
  "invalid",
  "required",
  "failed",
  "error",
  "paymos",
  "expired",
  "expiration",
  "revoked",
  "refreshed",
  "format",
  "type",
  "prefix",
  "length",
  "status",
]);

const SCAN_MASK_AUTH = 1 << 0;
const SCAN_MASK_V1 = 1 << 1;
const SCAN_MASK_CRED = 1 << 2;
const SCAN_MASK_ALL = SCAN_MASK_AUTH | SCAN_MASK_V1 | SCAN_MASK_CRED;

interface MappedView {
  readonly cps: Int32Array;
  readonly origStarts: Int32Array;
  readonly origEnds: Int32Array;
  readonly bsLevel: Int32Array;
  readonly decodePass: number;
  readonly scanMask: number;
}

interface StripScratch {
  readonly cps: Int32Array;
  readonly starts: Int32Array;
  readonly ends: Int32Array;
  readonly levels: Int32Array;
}

interface Span {
  readonly start: number;
  readonly end: number;
}

interface CtrlStringWatermark {
  scanStart: number;
  nextTerm: number;
  termEnd: number;
}

const enum Esc2Mode {
  None = 0,
  NonIdent = 1,
  VT100 = 2,
  NonAlpha = 3,
  All = 4,
}

const enum CtrlStringMode {
  StripNone = 0,
  StripSelective = 1,
  StripAll = 2,
}

const enum PreserveFinalMode {
  None = 0,
  TokenLead = 1,
  AllIdent = 2,
  SafeStandardCsi = 3,
  NonStandardCsiFinal = 4,
  NonCursorCsiFinal = 5,
  NonEditMoveCsiFinal = 6,
  SgrOnlyKeepAllNonSgr = 7,
}

const CS_KIND_NONE = 0;
const CS_KIND_OSC = 1 << 0; // \x1b] / 0x9D
const CS_KIND_DCS = 1 << 1; // \x1bP / 0x90
const CS_KIND_SOS = 1 << 2; // \x1bX / 0x98
const CS_KIND_PM = 1 << 3; // \x1b^ / 0x9E
const CS_KIND_APC = 1 << 4; // \x1b_ / 0x9F

const ALL_CS_KINDS: readonly number[] = [
  CS_KIND_OSC,
  CS_KIND_DCS,
  CS_KIND_SOS,
  CS_KIND_PM,
  CS_KIND_APC,
];

// Control-string kinds whose 7-bit second byte is an identifier char ('_', 'P', 'X').
const IDENT_INTRO_CS_KINDS: readonly number[] = [CS_KIND_APC, CS_KIND_DCS, CS_KIND_SOS];

function createStripScratch(capacity: number): StripScratch {
  const cap = Math.max(1, capacity);
  return {
    cps: new Int32Array(cap),
    starts: new Int32Array(cap),
    ends: new Int32Array(cap),
    levels: new Int32Array(cap),
  };
}

// 128-byte fast lookup table: non-zero ONLY for the 8 ASCII letters (case-insensitive)
// that can start an auth/v1/credential lead pair: b, t, h, v, p, r, s, w.
const PREV_LEAD_TABLE = (() => {
  const tbl = new Uint8Array(128);
  for (const ch of ["b", "B", "t", "T", "h", "H", "v", "V", "p", "P", "r", "R", "s", "S", "w", "W"]) {
    tbl[ch.charCodeAt(0)] = 1;
  }
  return tbl;
})();

function updateScanMaskPair(mask: number, prev: number, cur: number): number {
  if (prev >= 128 || PREV_LEAD_TABLE[prev] === 0) return mask;
  const p = prev | 0x20;
  const c = cur | 0x20;
  if (
    (p === 0x62 && (c === 0x61 || c === 0x65)) || // ba (basic), be (bearer)
    (p === 0x74 && c === 0x6f) || // to (token)
    (p === 0x68 && c === 0x6d) // hm (hmac-sha256)
  ) {
    mask |= SCAN_MASK_AUTH;
  } else if (p === 0x76 && cur === 0x31) {
    // v1
    mask |= SCAN_MASK_V1;
  } else if (
    ((p === 0x70 || p === 0x72 || p === 0x73) && c === 0x6b) || // pk, rk, sk
    (p === 0x72 && c === 0x73) || // rs
    (p === 0x77 && (c === 0x68 || c === 0x67)) // wh (whsec_), wg (wgt_)
  ) {
    mask |= SCAN_MASK_CRED;
  }
  return mask;
}

function computeScanMask(cps: ArrayLike<number>, len: number): number {
  let mask = 0;
  for (let i = 1; i < len; i += 1) {
    mask = updateScanMaskPair(mask, cps[i - 1]!, cps[i]!);
    if (mask === SCAN_MASK_ALL) return mask;
  }
  return mask;
}

function isAsciiUpper(cp: number): boolean {
  return cp >= 0x41 && cp <= 0x5a;
}

function isAsciiLower(cp: number): boolean {
  return cp >= 0x61 && cp <= 0x7a;
}

function isAsciiDigit(cp: number): boolean {
  return cp >= 0x30 && cp <= 0x39;
}

function isAsciiAlpha(cp: number): boolean {
  return isAsciiUpper(cp) || isAsciiLower(cp);
}

function isAsciiAlnum(cp: number): boolean {
  return isAsciiAlpha(cp) || isAsciiDigit(cp);
}

function isIdentCode(cp: number): boolean {
  return isAsciiAlnum(cp) || cp === 0x5f; // '_'
}

function isHexCode(cp: number): boolean {
  return (
    (cp >= 0x30 && cp <= 0x39) ||
    (cp >= 0x41 && cp <= 0x46) ||
    (cp >= 0x61 && cp <= 0x66)
  );
}

function hexValue(cp: number): number {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30;
  if (cp >= 0x41 && cp <= 0x46) return cp - 0x41 + 10;
  if (cp >= 0x61 && cp <= 0x66) return cp - 0x61 + 10;
  return -1;
}

function isLoneSurrogateCode(cp: number): boolean {
  return cp >= 0xd800 && cp <= 0xdfff;
}

function isDisallowedControlCode(cp: number): boolean {
  return (
    cp <= 0x1f ||
    (cp >= 0x7f && cp <= 0x9f) ||
    cp === 0x2028 ||
    cp === 0x2029
  );
}

function isRawC1SequenceByte(b: number): boolean {
  return (
    b === 0x90 ||
    b === 0x98 ||
    b === 0x9b ||
    b === 0x9c ||
    b === 0x9d ||
    b === 0x9e ||
    b === 0x9f
  );
}

function classify7BitCSKind(cp: number): number {
  switch (cp) {
    case 0x5d: // ']'
      return CS_KIND_OSC;
    case 0x50: // 'P'
      return CS_KIND_DCS;
    case 0x58: // 'X'
      return CS_KIND_SOS;
    case 0x5e: // '^'
      return CS_KIND_PM;
    case 0x5f: // '_'
      return CS_KIND_APC;
    default:
      return CS_KIND_NONE;
  }
}

function classifyC1CSKind(cp: number): number {
  switch (cp) {
    case 0x9d:
      return CS_KIND_OSC;
    case 0x90:
      return CS_KIND_DCS;
    case 0x98:
      return CS_KIND_SOS;
    case 0x9e:
      return CS_KIND_PM;
    case 0x9f:
      return CS_KIND_APC;
    default:
      return CS_KIND_NONE;
  }
}

function is2ByteEcma48EscCode(cp: number): boolean {
  if (cp < 0x30 || cp > 0x7e) return false;
  switch (cp) {
    case 0x5b: // '['
    case 0x5d: // ']'
    case 0x50: // 'P'
    case 0x58: // 'X'
    case 0x5e: // '^'
    case 0x5f: // '_'
      return false;
    default:
      return true;
  }
}

function isCredentialDelimiter(cp: number): boolean {
  switch (cp) {
    case 0x22: // '"'
    case 0x27: // '\''
    case 0x60: // '`'
    case 0x3c: // '<'
    case 0x3e: // '>'
    case 0x2c: // ','
    case 0x3b: // ';'
    case 0x28: // '('
    case 0x29: // ')'
    case 0x5b: // '['
    case 0x5d: // ']'
    case 0x7b: // '{'
    case 0x7d: // '}'
    case 0x5c: // '\\'
    case 0x26: // '&'
      return true;
    default:
      return false;
  }
}

function isCredentialBodyCode(cp: number): boolean {
  return cp > 0x20 && cp < 0x7f && !isCredentialDelimiter(cp);
}

function isBasicTokenCode(cp: number): boolean {
  return (
    isAsciiAlnum(cp) ||
    cp === 0x2b || // '+'
    cp === 0x2f || // '/'
    cp === 0x3d || // '='
    cp === 0x3a || // ':'
    cp === 0x2d || // '-'
    cp === 0x5f // '_'
  );
}

function isAuthSeparator(cp: number): boolean {
  return (
    cp === 0x20 ||
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    cp === 0x0b ||
    cp === 0x0c ||
    cp === 0x2b // '+'
  );
}

function isV1Whitespace(cp: number): boolean {
  return (
    cp === 0x20 ||
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    cp === 0x0b ||
    cp === 0x0c
  );
}

function isChallengeValueBadStart(cp: number): boolean {
  switch (cp) {
    case 0x20:
    case 0x09:
    case 0x0a:
    case 0x0d:
    case 0x2c: // ','
    case 0x3b: // ';'
    case 0x3a: // ':'
    case 0x7d: // '}'
    case 0x5d: // ']'
    case 0x29: // ')'
    case 0x22: // '"'
    case 0x27: // '\''
    case 0x5c: // '\\'
    case 0x3c: // '<'
    case 0x3e: // '>'
    case 0x26: // '&'
      return true;
    default:
      return false;
  }
}

function isChallengeAfterCloseOk(cp: number): boolean {
  switch (cp) {
    case 0x20:
    case 0x09:
    case 0x0a:
    case 0x0d:
    case 0x2c: // ','
    case 0x3b: // ';'
    case 0x29: // ')'
    case 0x5d: // ']'
    case 0x7d: // '}'
    case 0x22: // '"'
    case 0x27: // '\''
    case 0x3c: // '<'
      return true;
    default:
      return false;
  }
}

/**
 * Strict RFC 9110 §5.6.2 unquoted challenge parameter value guard:
 * `tchar`-only, `<= 64` chars, rejecting `:`, `/`, `=`, `+`, and JWT `a.b.c` (>= 2 dots).
 */
function isStrictUnquotedChallengeValue(
  cps: ArrayLike<number>,
  start: number,
  end: number,
): boolean {
  const len = end - start;
  if (len <= 0 || len > MAX_UNQUOTED_CHALLENGE_VALUE_LEN) return false;
  let dots = 0;
  for (let i = start; i < end; i += 1) {
    const c = cps[i]!;
    if (c === 0x2e) {
      dots += 1;
      if (dots >= 2) return false;
      continue;
    }
    if (isAsciiAlnum(c)) continue;
    switch (c) {
      case 0x21: // !
      case 0x23: // #
      case 0x24: // $
      case 0x25: // %
      case 0x26: // &
      case 0x27: // '
      case 0x2a: // *
      case 0x2d: // -
      case 0x5e: // ^
      case 0x5f: // _
      case 0x60: // `
      case 0x7c: // |
      case 0x7e: // ~
        continue;
      default:
        return false;
    }
  }
  return true;
}

/** Locale-independent ASCII lowercasing. */
export function toAsciiLowerCase(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function startsWithAsciiCiString(text: string, offset: number, targetLower: string): boolean {
  const tLen = targetLower.length;
  if (offset < 0 || offset + tLen > text.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = text.charCodeAt(offset + k);
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function startsWithAsciiCiCps(
  cps: ArrayLike<number>,
  offset: number,
  targetLower: string,
): boolean {
  const tLen = targetLower.length;
  if (offset < 0 || offset + tLen > cps.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = cps[offset + k]!;
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function startsWithCps(
  cps: ArrayLike<number>,
  offset: number,
  target: ArrayLike<number>,
): boolean {
  const tLen = target.length;
  if (offset < 0 || offset + tLen > cps.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    if (cps[offset + k] !== target[k]) return false;
  }
  return true;
}

function cpsToAsciiLowerString(cps: ArrayLike<number>, start: number, end: number): string {
  const len = end - start;
  if (len <= 0) return "";
  const codes = new Array<number>(len);
  let hasAstral = false;
  for (let i = 0; i < len; i += 1) {
    let c = cps[start + i]!;
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c > 0xffff) hasAstral = true;
    codes[i] = c;
  }
  if (!hasAstral && len <= 4096) {
    return String.fromCharCode(...codes);
  }
  let out = "";
  for (let i = 0; i < len; i += 1) {
    const c = codes[i]!;
    out += c <= 0xffff ? String.fromCharCode(c) : String.fromCodePoint(c);
  }
  return out;
}

function cpsToString(cps: ArrayLike<number>, start = 0, end = cps.length): string {
  const total = end - start;
  if (total <= 0) return "";
  let out = "";
  const CHUNK = 4096;
  const buf = new Array<number>(Math.min(total, CHUNK));
  let pos = start;
  while (pos < end) {
    const chunkEnd = Math.min(end, pos + CHUNK);
    let bufLen = 0;
    let hasAstral = false;
    for (let i = pos; i < chunkEnd; i += 1) {
      const c = cps[i]!;
      if (c > 0xffff) {
        hasAstral = true;
        break;
      }
      buf[bufLen] = c;
      bufLen += 1;
    }
    if (!hasAstral) {
      if (bufLen < buf.length) buf.length = bufLen;
      out += String.fromCharCode(...buf);
      pos = chunkEnd;
    } else {
      for (let i = pos; i < chunkEnd; i += 1) {
        const c = cps[i]!;
        out += c <= 0xffff ? String.fromCharCode(c) : String.fromCodePoint(c);
      }
      pos = chunkEnd;
    }
  }
  return out;
}

function isLoneSurrogateAt(text: string, index: number): boolean {
  const code = text.charCodeAt(index);
  if (code >= 0xd800 && code <= 0xdbff) {
    if (index + 1 >= text.length) return true;
    const next = text.charCodeAt(index + 1);
    return next < 0xdc00 || next > 0xdfff;
  }
  if (code >= 0xdc00 && code <= 0xdfff) {
    if (index === 0) return true;
    const prev = text.charCodeAt(index - 1);
    return prev < 0xd800 || prev > 0xdbff;
  }
  return false;
}

/** Returns `true` if `value` contains any unpaired UTF-16 surrogate code unit. */
export function containsLoneSurrogate(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/** Returns `true` iff `value` is a string with no lone UTF-16 surrogates. */
export function isWellFormedUtf8String(value: unknown): value is string {
  return typeof value === "string" && !containsLoneSurrogate(value);
}

/** Returns `true` if `value` contains C0 controls, DEL, C1 controls, or U+2028/U+2029. */
export function containsControlChar(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (isDisallowedControlCode(value.charCodeAt(i))) return true;
  }
  return false;
}

/** Returns `true` if `value` contains whitespace or any disallowed control character. */
export function containsWhitespaceOrControl(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (isDisallowedControlCode(code) || code === 0x20 || /\s/.test(value[i]!)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` if `value` contains a separator-anchored Paymos credential prefix
 * of length >= 3 (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), catching even bare
 * 3-character prefixes while allowing benign identifiers like `inv_orders_live_1`,
 * `orders_live_1`, `task_live_1`, `inv_desk_live_1`, and `inv_work_test_1`.
 */
export function containsAnchoredSecretPrefix(value: unknown): boolean {
  if (typeof value !== "string" || value.length < 3) return false;
  const n = value.length;
  for (let i = 0; i <= n - 3; i += 1) {
    if (i > 0 && isAsciiAlnum(value.charCodeAt(i - 1))) continue;
    const c0 = value.charCodeAt(i);
    if (
      c0 !== 0x70 &&
      c0 !== 0x50 &&
      c0 !== 0x72 &&
      c0 !== 0x52 &&
      c0 !== 0x73 &&
      c0 !== 0x53 &&
      c0 !== 0x77 &&
      c0 !== 0x57
    ) {
      continue;
    }
    for (const pref of SHORT_ANCHORED_PREFIXES) {
      if (startsWithAsciiCiString(value, i, pref)) return true;
    }
  }
  return false;
}

/** Returns a log-safe masked representation of a Paymos key (e.g. `pk_test_****`). */
export function maskKey(key: string | null | undefined): string {
  if (typeof key !== "string" || key.trim() === "") return "(not configured)";
  if (containsControlChar(key) || containsLoneSurrogate(key)) return "(invalid)";
  const scrubbed = scrubControlChars(key).trim();
  if (scrubbed === "") return "(not configured)";
  for (const prefix of CREDENTIAL_PREFIXES) {
    if (startsWithAsciiCiString(scrubbed, 0, prefix)) {
      return `${scrubbed.slice(0, prefix.length)}****`;
    }
  }
  return "****";
}

// ---------------------------------------------------------------------------
// Strictly O(N) ECMA-48 control-string & ANSI scrubbing with monotonic watermarks
// ---------------------------------------------------------------------------

function scanControlStringTermStr(
  text: string,
  bodyStart: number,
  allowBel: boolean,
  wm: CtrlStringWatermark,
): number {
  const n = text.length;
  if (bodyStart >= wm.scanStart && bodyStart <= wm.nextTerm) {
    if (wm.termEnd >= 0) return wm.termEnd;
    if (bodyStart < wm.nextTerm) return -1;
  }
  let j = bodyStart;
  let foundNextTerm = n;
  let foundTermEnd = -1;
  while (j < n) {
    const code = text.charCodeAt(j);
    if ((allowBel && code === 0x07) || code === 0x9c) {
      foundNextTerm = j;
      foundTermEnd = j + 1;
      break;
    }
    if (code === 0x1b) {
      foundNextTerm = j;
      foundTermEnd = j + 1 < n && text.charCodeAt(j + 1) === 0x5c ? j + 2 : -1;
      break;
    }
    if (
      code === 0x0a ||
      code === 0x0d ||
      code === 0x90 ||
      code === 0x98 ||
      code === 0x9b ||
      code === 0x9d ||
      code === 0x9e ||
      code === 0x9f
    ) {
      foundNextTerm = j;
      foundTermEnd = -1;
      break;
    }
    j += 1;
  }
  if (
    foundNextTerm > wm.nextTerm ||
    (foundNextTerm === wm.nextTerm && bodyStart < wm.scanStart)
  ) {
    wm.scanStart = bodyStart;
    wm.nextTerm = foundNextTerm;
    wm.termEnd = foundTermEnd;
  }
  return foundTermEnd;
}

function consumeCsiTailStr(text: string, start: number, fallback: number): number {
  const n = text.length;
  let j = start;
  while (j < n) {
    const c = text.charCodeAt(j);
    if (c >= 0x30 && c <= 0x3f) j += 1;
    else break;
  }
  while (j < n) {
    const c = text.charCodeAt(j);
    if (c >= 0x20 && c <= 0x2f) j += 1;
    else break;
  }
  if (j < n) {
    if (text.startsWith(REDACTED, j)) return j;
    const c = text.charCodeAt(j);
    if (c >= 0x40 && c <= 0x7e) return j + 1;
  }
  return fallback;
}

function consume7BitEscStr(
  text: string,
  i: number,
  oscWm: CtrlStringWatermark,
  stWm: CtrlStringWatermark,
): number {
  const n = text.length;
  if (i + 1 >= n) return i + 1;
  const next = text.charCodeAt(i + 1);
  if (next === 0x5b) {
    // Prevent \x1b[R CSI fusion when \x1b immediately precedes "[REDACTED]".
    if (text.startsWith(REDACTED, i + 1)) return i + 1;
    return consumeCsiTailStr(text, i + 2, i + 1);
  }
  const csKind = classify7BitCSKind(next);
  if (csKind !== CS_KIND_NONE) {
    const allowBel = csKind === CS_KIND_OSC;
    const wm = allowBel ? oscWm : stWm;
    const end = scanControlStringTermStr(text, i + 2, allowBel, wm);
    return end >= 0 ? end : i + 1;
  }
  if (next >= 0x20 && next <= 0x2f) {
    let j = i + 1;
    const limit = Math.min(n, i + 1 + MAX_ESC_NF_INTERMEDIATES);
    while (j < limit) {
      const c = text.charCodeAt(j);
      if (c >= 0x20 && c <= 0x2f) j += 1;
      else break;
    }
    if (j > i + 1 && j < n) {
      if (text.startsWith(REDACTED, j)) return j;
      const fin = text.charCodeAt(j);
      if (fin >= 0x30 && fin <= 0x7e) return j + 1;
    }
    return i + 1;
  }
  if (is2ByteEcma48EscCode(next)) {
    return i + 2;
  }
  return i + 1;
}

/**
 * Strips 7-bit and 8-bit C1 ANSI CSI, OSC, DCS/SOS/PM/APC, nF ESC, 2-byte ESC,
 * lone UTF-16 surrogates, and C0/DEL/C1 controls in strictly O(N) time using
 * monotonic watermarks, converting CRLF/CR/LF/TAB/U+2028/U+2029 to single spaces.
 */
export function scrubControlChars(text: string | null | undefined): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const n = text.length;
  const out: string[] = [];
  const oscWm: CtrlStringWatermark = { scanStart: 0, nextTerm: -1, termEnd: -1 };
  const stWm: CtrlStringWatermark = { scanStart: 0, nextTerm: -1, termEnd: -1 };

  let i = 0;
  while (i < n) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(text, i)) {
      i += 1;
      continue;
    }
    if (code === 0x1b) {
      i = consume7BitEscStr(text, i, oscWm, stWm);
      continue;
    }
    if (code === 0x9b) {
      i = consumeCsiTailStr(text, i + 1, i + 1);
      continue;
    }
    const c1Kind = classifyC1CSKind(code);
    if (c1Kind !== CS_KIND_NONE) {
      const allowBel = c1Kind === CS_KIND_OSC;
      const wm = allowBel ? oscWm : stWm;
      const end = scanControlStringTermStr(text, i + 1, allowBel, wm);
      i = end >= 0 ? end : i + 1;
      continue;
    }
    if (code === 0x0d && i + 1 < n && text.charCodeAt(i + 1) === 0x0a) {
      out.push(" ");
      i += 2;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      out.push(" ");
    } else if (!isDisallowedControlCode(code)) {
      out.push(text[i]!);
    }
    i += 1;
  }
  return out.join("");
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder & streaming `forEachMappedView` builder
// ---------------------------------------------------------------------------

function buildInitialView(text: string): MappedView {
  const n = text.length;
  const cps = new Int32Array(n);
  const starts = new Int32Array(n);
  const ends = new Int32Array(n);
  const levels = new Int32Array(n);
  let out = 0;

  for (let i = 0; i < n; ) {
    const cu = text.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < n) {
      const lo = text.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cps[out] = 0x10000 + ((cu - 0xd800) << 10) + (lo - 0xdc00);
        starts[out] = i;
        ends[out] = i + 2;
        out += 1;
        i += 2;
        continue;
      }
    }
    cps[out] = cu;
    starts[out] = i;
    ends[out] = i + 1;
    out += 1;
    i += 1;
  }

  const finalCps = out === n ? cps : cps.subarray(0, out);
  const finalStarts = out === n ? starts : starts.subarray(0, out);
  const finalEnds = out === n ? ends : ends.subarray(0, out);
  const finalLevels = out === n ? levels : levels.subarray(0, out);
  return {
    cps: finalCps,
    origStarts: finalStarts,
    origEnds: finalEnds,
    bsLevel: finalLevels,
    decodePass: 0,
    scanMask: computeScanMask(finalCps, out),
  };
}

function isValidPercentCps(cps: ArrayLike<number>, i: number): boolean {
  return (
    i + 2 < cps.length &&
    cps[i] === 0x25 &&
    isHexCode(cps[i + 1]!) &&
    isHexCode(cps[i + 2]!)
  );
}

function isNHexCps(cps: ArrayLike<number>, start: number, count: number): boolean {
  if (start + count > cps.length) return false;
  for (let k = start; k < start + count; k += 1) {
    if (!isHexCode(cps[k]!)) return false;
  }
  return true;
}

function isNHexCpsBounded(
  cps: ArrayLike<number>,
  start: number,
  count: number,
  len: number,
): boolean {
  if (start + count > len) return false;
  for (let k = start; k < start + count; k += 1) {
    if (!isHexCode(cps[k]!)) return false;
  }
  return true;
}

function parseBracedUnicodeCps(
  cps: ArrayLike<number>,
  braceIdx: number,
): { closeIdx: number; cp: number } | null {
  const n = cps.length;
  if (braceIdx >= n || cps[braceIdx] !== 0x7b) return null;
  let p = braceIdx + 1;
  let sawZero = false;
  while (p < n && cps[p] === 0x30) {
    sawZero = true;
    p += 1;
  }
  const sigStart = p;
  let sigDigits = 0;
  while (p < n && sigDigits < 6 && isHexCode(cps[p]!)) {
    p += 1;
    sigDigits += 1;
  }
  if ((!sawZero && sigDigits === 0) || p >= n || cps[p] !== 0x7d) return null;
  let val = 0;
  for (let k = sigStart; k < p; k += 1) {
    val = (val << 4) | hexValue(cps[k]!);
  }
  if (val > 0x10ffff) return null;
  return { closeIdx: p, cp: val };
}

function parse8HexUnicodeCps(cps: ArrayLike<number>, start: number): number | null {
  if (!isNHexCps(cps, start, 8)) return null;
  let val = 0;
  for (let k = start; k < start + 8; k += 1) {
    val = (val << 4) | hexValue(cps[k]!);
  }
  if (val > 0x10ffff) return null;
  return val;
}

function jsonControlEscapeCode(cp: number): number {
  switch (cp) {
    case 0x6e: // 'n'
      return 0x0a;
    case 0x72: // 'r'
      return 0x0d;
    case 0x74: // 't'
      return 0x09;
    case 0x62: // 'b'
      return 0x08;
    case 0x66: // 'f'
      return 0x0c;
    default:
      return -1;
  }
}

function isNonQuoteBackslashEscapeTarget(cps: ArrayLike<number>, idx: number): boolean {
  if (idx >= cps.length) return false;
  const nxt = cps[idx]!;
  if (nxt === 0x2f) return true; // '/'
  if (jsonControlEscapeCode(nxt) >= 0) return true;
  if ((nxt === 0x78 || nxt === 0x58) && isNHexCps(cps, idx + 1, 2)) return true;
  if (nxt === 0x55 && parse8HexUnicodeCps(cps, idx + 1) !== null) return true;
  if (nxt === 0x75 || nxt === 0x55) {
    if (isNHexCps(cps, idx + 1, 4)) return true;
    if (parseBracedUnicodeCps(cps, idx + 1) !== null) return true;
  }
  return false;
}

function hasDecodableEscape(cps: ArrayLike<number>): boolean {
  const n = cps.length;
  for (let i = 0; i < n; i += 1) {
    const ch = cps[i]!;
    if (ch === 0x25 && isValidPercentCps(cps, i)) return true;
    if (ch === 0x5c) {
      const bsStart = i;
      while (i < n && cps[i] === 0x5c) i += 1;
      const k = i - bsStart;
      if (i >= n) return false;
      const nxt = cps[i]!;
      if (nxt === 0x22 || nxt === 0x27) {
        if (k % 2 === 1) return true;
      } else if (isNonQuoteBackslashEscapeTarget(cps, i)) {
        return true;
      }
      i -= 1;
    }
  }
  return false;
}

function decodeHighPercentBytes(
  rawBytes: readonly number[],
  spanStart: number,
  spanEnd: number,
  outCps: Int32Array,
  outStarts: Int32Array,
  outEnds: Int32Array,
  outLevels: Int32Array,
  outIdx: number,
): number {
  const len = rawBytes.length;
  let bi = 0;
  let pos = outIdx;
  while (bi < len) {
    const b0 = rawBytes[bi]!;
    let decoded = -1;
    let width = 1;

    if (b0 >= 0xc2 && b0 <= 0xdf && bi + 1 < len) {
      const b1 = rawBytes[bi + 1]!;
      if ((b1 & 0xc0) === 0x80) {
        decoded = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        width = 2;
      }
    } else if (b0 >= 0xe0 && b0 <= 0xef && bi + 2 < len) {
      const b1 = rawBytes[bi + 1]!;
      const b2 = rawBytes[bi + 2]!;
      if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80) {
        const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        if (cp >= 0x800 && !(cp >= 0xd800 && cp <= 0xdfff)) {
          decoded = cp;
          width = 3;
        }
      }
    } else if (b0 >= 0xf0 && b0 <= 0xf4 && bi + 3 < len) {
      const b1 = rawBytes[bi + 1]!;
      const b2 = rawBytes[bi + 2]!;
      const b3 = rawBytes[bi + 3]!;
      if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) {
        const cp =
          ((b0 & 0x07) << 18) |
          ((b1 & 0x3f) << 12) |
          ((b2 & 0x3f) << 6) |
          (b3 & 0x3f);
        if (cp >= 0x10000 && cp <= 0x10ffff) {
          decoded = cp;
          width = 4;
        }
      }
    }

    if (decoded >= 0) {
      outCps[pos] = decoded;
    } else if (isRawC1SequenceByte(b0)) {
      outCps[pos] = b0;
    } else {
      outCps[pos] = 0xfffd;
    }
    outStarts[pos] = spanStart;
    outEnds[pos] = spanEnd;
    outLevels[pos] = 0;
    pos += 1;
    bi += width;
  }
  return pos;
}

function decodeOneMappedPass(
  view: MappedView,
): { view: MappedView; changed: boolean } {
  const s = view.cps;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const inLevels = view.bsLevel;
  const n = s.length;
  const nextPass = view.decodePass + 1;

  const outCps = new Int32Array(n);
  const outStarts = new Int32Array(n);
  const outEnds = new Int32Array(n);
  const outLevels = new Int32Array(n);
  let outLen = 0;
  let changed = false;

  for (let i = 0; i < n; ) {
    const ch = s[i]!;
    if (ch !== 0x5c && ch !== 0x25) {
      outCps[outLen] = ch;
      outStarts[outLen] = inStarts[i]!;
      outEnds[outLen] = inEnds[i]!;
      outLevels[outLen] = inLevels[i]!;
      outLen += 1;
      i += 1;
      continue;
    }

    if (ch === 0x5c) {
      let bsEnd = i;
      while (bsEnd < n && s[bsEnd] === 0x5c) bsEnd += 1;
      const k = bsEnd - i;
      if (bsEnd < n && (s[bsEnd] === 0x22 || s[bsEnd] === 0x27)) {
        if (k % 2 === 0) {
          for (let t = i; t < bsEnd; t += 1) {
            outCps[outLen] = s[t]!;
            outStarts[outLen] = inStarts[t]!;
            outEnds[outLen] = inEnds[t]!;
            outLevels[outLen] = inLevels[t]!;
            outLen += 1;
          }
          i = bsEnd;
          continue;
        }
        if (k % 4 === 1) {
          const litPairs = (k - 1) >> 1;
          for (let m = 0; m < litPairs; m += 1) {
            outCps[outLen] = 0x5c;
            outStarts[outLen] = inStarts[i + m * 2]!;
            outEnds[outLen] = inEnds[i + m * 2 + 1]!;
            outLevels[outLen] = 0;
            outLen += 1;
          }
          outCps[outLen] = s[bsEnd]!;
          outStarts[outLen] = inStarts[bsEnd - 1]!;
          outEnds[outLen] = inEnds[bsEnd]!;
          outLevels[outLen] = nextPass;
          outLen += 1;
          changed = true;
          i = bsEnd + 1;
          continue;
        }
        const newCount = (k - 1) >> 1;
        for (let m = 0; m < newCount; m += 1) {
          const st = inStarts[i + m * 2]!;
          const en = m === newCount - 1 ? inEnds[bsEnd - 1]! : inEnds[i + m * 2 + 1]!;
          outCps[outLen] = 0x5c;
          outStarts[outLen] = st;
          outEnds[outLen] = en;
          outLevels[outLen] = 0;
          outLen += 1;
        }
        changed = true;
        i = bsEnd;
        continue;
      }

      if (k >= 2) {
        if (bsEnd < n && isNonQuoteBackslashEscapeTarget(s, bsEnd)) {
          const pairs = k >> 1;
          for (let m = 0; m < pairs; m += 1) {
            outCps[outLen] = 0x5c;
            outStarts[outLen] = inStarts[i + m * 2]!;
            outEnds[outLen] = inEnds[i + m * 2 + 1]!;
            outLevels[outLen] = 0;
            outLen += 1;
          }
          changed = true;
          i += pairs * 2;
          continue;
        }
        for (let t = i; t < bsEnd; t += 1) {
          outCps[outLen] = s[t]!;
          outStarts[outLen] = inStarts[t]!;
          outEnds[outLen] = inEnds[t]!;
          outLevels[outLen] = inLevels[t]!;
          outLen += 1;
        }
        i = bsEnd;
        continue;
      }
    }

    if (ch === 0x5c && i + 1 < n && (s[i + 1] === 0x75 || s[i + 1] === 0x55)) {
      const braced = parseBracedUnicodeCps(s, i + 2);
      if (braced !== null) {
        const emitted =
          braced.cp > 0x10ffff || isLoneSurrogateCode(braced.cp) ? 0xfffd : braced.cp;
        outCps[outLen] = emitted;
        outStarts[outLen] = inStarts[i]!;
        outEnds[outLen] = inEnds[braced.closeIdx]!;
        outLevels[outLen] = emitted === 0x22 || emitted === 0x27 ? nextPass : 0;
        outLen += 1;
        changed = true;
        i = braced.closeIdx + 1;
        continue;
      }
    }

    if (ch === 0x5c && i + 1 < n && s[i + 1] === 0x55 && isNHexCps(s, i + 2, 8)) {
      const cp8 = parse8HexUnicodeCps(s, i + 2);
      const emitted = cp8 !== null && !isLoneSurrogateCode(cp8) ? cp8 : 0xfffd;
      outCps[outLen] = emitted;
      outStarts[outLen] = inStarts[i]!;
      outEnds[outLen] = inEnds[i + 9]!;
      outLevels[outLen] = emitted === 0x22 || emitted === 0x27 ? nextPass : 0;
      outLen += 1;
      changed = true;
      i += 10;
      continue;
    }

    if (
      ch === 0x5c &&
      i + 1 < n &&
      (s[i + 1] === 0x75 || s[i + 1] === 0x55) &&
      isNHexCps(s, i + 2, 4)
    ) {
      const cu =
        (hexValue(s[i + 2]!) << 12) |
        (hexValue(s[i + 3]!) << 8) |
        (hexValue(s[i + 4]!) << 4) |
        hexValue(s[i + 5]!);
      if (
        cu >= 0xd800 &&
        cu <= 0xdbff &&
        i + 11 < n &&
        s[i + 6] === 0x5c &&
        (s[i + 7] === 0x75 || s[i + 7] === 0x55) &&
        isNHexCps(s, i + 8, 4)
      ) {
        const lo =
          (hexValue(s[i + 8]!) << 12) |
          (hexValue(s[i + 9]!) << 8) |
          (hexValue(s[i + 10]!) << 4) |
          hexValue(s[i + 11]!);
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          outCps[outLen] = 0x10000 + ((cu - 0xd800) << 10) + (lo - 0xdc00);
          outStarts[outLen] = inStarts[i]!;
          outEnds[outLen] = inEnds[i + 11]!;
          outLevels[outLen] = 0;
          outLen += 1;
          changed = true;
          i += 12;
          continue;
        }
      }
      const emitted4 = isLoneSurrogateCode(cu) ? 0xfffd : cu;
      outCps[outLen] = emitted4;
      outStarts[outLen] = inStarts[i]!;
      outEnds[outLen] = inEnds[i + 5]!;
      outLevels[outLen] = emitted4 === 0x22 || emitted4 === 0x27 ? nextPass : 0;
      outLen += 1;
      changed = true;
      i += 6;
      continue;
    }

    if (
      ch === 0x5c &&
      i + 1 < n &&
      (s[i + 1] === 0x78 || s[i + 1] === 0x58) &&
      isNHexCps(s, i + 2, 2)
    ) {
      const cp = (hexValue(s[i + 2]!) << 4) | hexValue(s[i + 3]!);
      outCps[outLen] = cp;
      outStarts[outLen] = inStarts[i]!;
      outEnds[outLen] = inEnds[i + 3]!;
      outLevels[outLen] = cp === 0x22 || cp === 0x27 ? nextPass : 0;
      outLen += 1;
      changed = true;
      i += 4;
      continue;
    }

    if (ch === 0x5c && i + 1 < n) {
      const nxt = s[i + 1]!;
      if (nxt === 0x2f) {
        outCps[outLen] = 0x2f;
        outStarts[outLen] = inStarts[i]!;
        outEnds[outLen] = inEnds[i + 1]!;
        outLevels[outLen] = 0;
        outLen += 1;
        changed = true;
        i += 2;
        continue;
      }
      const ctrl = jsonControlEscapeCode(nxt);
      if (ctrl >= 0) {
        outCps[outLen] = ctrl;
        outStarts[outLen] = inStarts[i]!;
        outEnds[outLen] = inEnds[i + 1]!;
        outLevels[outLen] = 0;
        outLen += 1;
        changed = true;
        i += 2;
        continue;
      }
    }

    if (ch === 0x25 && isValidPercentCps(s, i)) {
      const bVal = (hexValue(s[i + 1]!) << 4) | hexValue(s[i + 2]!);
      if (bVal < 0x80) {
        outCps[outLen] = bVal;
        outStarts[outLen] = inStarts[i]!;
        outEnds[outLen] = inEnds[i + 2]!;
        outLevels[outLen] = bVal === 0x22 || bVal === 0x27 ? nextPass : 0;
        outLen += 1;
        changed = true;
        i += 3;
        continue;
      }
      const runStart = i;
      const rawBytes: number[] = [];
      while (i < n && isValidPercentCps(s, i)) {
        const b = (hexValue(s[i + 1]!) << 4) | hexValue(s[i + 2]!);
        if (b < 0x80) break;
        rawBytes.push(b);
        i += 3;
      }
      outLen = decodeHighPercentBytes(
        rawBytes,
        inStarts[runStart]!,
        inEnds[i - 1]!,
        outCps,
        outStarts,
        outEnds,
        outLevels,
        outLen,
      );
      changed = true;
      continue;
    }

    outCps[outLen] = ch;
    outStarts[outLen] = inStarts[i]!;
    outEnds[outLen] = inEnds[i]!;
    outLevels[outLen] = inLevels[i]!;
    outLen += 1;
    i += 1;
  }

  const useSubarray = outLen > (n >> 1);
  const cpsArr =
    outLen === n ? outCps : useSubarray ? outCps.subarray(0, outLen) : outCps.slice(0, outLen);
  const startsArr =
    outLen === n
      ? outStarts
      : useSubarray
        ? outStarts.subarray(0, outLen)
        : outStarts.slice(0, outLen);
  const endsArr =
    outLen === n ? outEnds : useSubarray ? outEnds.subarray(0, outLen) : outEnds.slice(0, outLen);
  const levelsArr =
    outLen === n
      ? outLevels
      : useSubarray
        ? outLevels.subarray(0, outLen)
        : outLevels.slice(0, outLen);

  return {
    view: {
      cps: cpsArr,
      origStarts: startsArr,
      origEnds: endsArr,
      bsLevel: levelsArr,
      decodePass: nextPass,
      scanMask: computeScanMask(cpsArr, outLen),
    },
    changed,
  };
}

interface ViewEscapeProfile {
  readonly hasAnsi: boolean;
  readonly hasNonAnsiCtrl: boolean;
  readonly csMask: number;
  readonly hasEsc: boolean;
  readonly has2ByteIdent: boolean;
  readonly has2ByteAlphaOrUnderscore: boolean;
  readonly has2ByteDigit: boolean;
  readonly has2Byte78: boolean;
  readonly has2ByteOtherDigit: boolean;
  readonly hasPreservableIdent: boolean;
  readonly hasPreservableTokenLead: boolean;
  readonly hasNonStandardCsi: boolean;
  readonly hasSafeDisplayCsi: boolean;
  readonly hasDigitParamNonStandardCsi: boolean;
  readonly hasCursorCsi: boolean;
  readonly hasEditMoveCsi: boolean;
  readonly hasSgrCsi: boolean;
  readonly hasNonSgrIdentCsi: boolean;
  readonly hasAbortedCsi: boolean;
  readonly escMinIdx: number;
  readonly escMaxIdx: number;
}

function isTokenLeadCandidateChar(
  fin: number,
  explicitMatcher: AhoCorasickMatcher | null,
): boolean {
  if (fin < 128 && PREV_LEAD_TABLE[fin] !== 0) return true;
  if (explicitMatcher !== null && explicitMatcher.hasLeadChar(fin)) return true;
  return false;
}

interface TokenLeadLookaheadState {
  readonly buf: Int32Array;
  readonly oscWm: CtrlStringWatermark;
  readonly stWm: CtrlStringWatermark;
  readonly skipStarts: number[];
  readonly skipEnds: number[];
  v1WsRunStart: number;
  v1WsRunEnd: number;
}

function createTokenLeadLookaheadState(): TokenLeadLookaheadState {
  return {
    buf: new Int32Array(TOKEN_LEAD_LOOKAHEAD + 1),
    oscWm: { scanStart: 0, nextTerm: -1, termEnd: -1 },
    stWm: { scanStart: 0, nextTerm: -1, termEnd: -1 },
    skipStarts: [],
    skipEnds: [],
    v1WsRunStart: -1,
    v1WsRunEnd: -1,
  };
}

function isStrippableControlForLookahead(r: number, stripAllControls: boolean): boolean {
  if (
    r === 0x1b ||
    r === 0x9b ||
    r === 0x90 ||
    r === 0x98 ||
    r === 0x9d ||
    r === 0x9e ||
    r === 0x9f
  ) {
    return true;
  }
  return (
    stripAllControls &&
    (r === 0xfffd ||
      isLoneSurrogateCode(r) ||
      r === 0x7f ||
      (r >= 0x80 && r <= 0x9f) ||
      (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09))
  );
}

function startsWithAsciiCiBuf(
  buf: Int32Array,
  len: number,
  targetLower: string,
): boolean {
  const tLen = targetLower.length;
  if (len < tLen) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = buf[k]!;
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function matchesBuiltinTokenLeadBuf(
  buf: Int32Array,
  len: number,
  hasPrev: boolean,
  prevCp: number,
): boolean {
  if (len < 3) return false;

  const c0 = buf[0]! | 0x20;
  // Built-in Paymos credential prefixes (10)
  if (c0 === 0x73) {
    if (startsWithAsciiCiBuf(buf, len, "sk_live_") || startsWithAsciiCiBuf(buf, len, "sk_test_")) {
      return true;
    }
  } else if (c0 === 0x70) {
    if (startsWithAsciiCiBuf(buf, len, "pk_live_") || startsWithAsciiCiBuf(buf, len, "pk_test_")) {
      return true;
    }
  } else if (c0 === 0x72) {
    if (
      startsWithAsciiCiBuf(buf, len, "rk_live_") ||
      startsWithAsciiCiBuf(buf, len, "rk_test_") ||
      startsWithAsciiCiBuf(buf, len, "rs_live_") ||
      startsWithAsciiCiBuf(buf, len, "rs_test_")
    ) {
      return true;
    }
  } else if (c0 === 0x77) {
    if (startsWithAsciiCiBuf(buf, len, "whsec_") || startsWithAsciiCiBuf(buf, len, "wgt_")) {
      return true;
    }
  } else if (c0 === 0x76 && buf[1] === 0x31) {
    // v1= / v1: webhook signature (with optional matching closing quote and whitespace)
    let p = 2;
    if (hasPrev && (prevCp === 0x22 || prevCp === 0x27) && p < len && buf[p] === prevCp) {
      p += 1;
    }
    while (p < len && isV1Whitespace(buf[p]!)) p += 1;
    if (p < len && (buf[p] === 0x3d || buf[p] === 0x3a)) {
      return true;
    }
  }

  if (c0 === 0x62) {
    if (
      len >= 7 &&
      startsWithAsciiCiBuf(buf, len, "bearer") &&
      (isAuthSeparator(buf[6]!) || buf[6] === 0x3a || buf[6] === 0x3d)
    ) {
      return true;
    }
    if (
      len >= 6 &&
      startsWithAsciiCiBuf(buf, len, "basic") &&
      (isAuthSeparator(buf[5]!) || buf[5] === 0x3a || buf[5] === 0x3d)
    ) {
      return true;
    }
  } else if (c0 === 0x74) {
    if (
      len >= 6 &&
      startsWithAsciiCiBuf(buf, len, "token") &&
      (isAuthSeparator(buf[5]!) || buf[5] === 0x3a || buf[5] === 0x3d)
    ) {
      return true;
    }
  } else if (c0 === 0x68) {
    if (
      len >= 12 &&
      startsWithAsciiCiBuf(buf, len, "hmac-sha256") &&
      (isAuthSeparator(buf[11]!) || buf[11] === 0x3a || buf[11] === 0x3d)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * O(N)-amortized exact lookahead for `PreserveFinalMode.TokenLead`:
 * skips stripped controls & ANSI sequences (caching contiguous skip runs in a bounded
 * sliding window so worst-case total lookahead work across the entire view stays O(N))
 * to collect up to 12 next visible code points and verify whether `fin` starts a complete
 * built-in Paymos/auth/v1 prefix (with clean left boundary) or a live direct trie branch
 * of an explicit caller secret.
 */
function isTokenLeadFinal(
  s: ArrayLike<number>,
  j: number,
  fin: number,
  hasPrev: boolean,
  prevCp: number,
  stripAllControls: boolean,
  csMode: CtrlStringMode,
  unwrapKind: number,
  stripIntro2Byte: boolean,
  mode2Byte: Esc2Mode,
  explicitMatcher: AhoCorasickMatcher | null,
  la: TokenLeadLookaheadState,
): boolean {
  const builtinPossible = fin < 128 && PREV_LEAD_TABLE[fin] !== 0;
  const explicitPossible = explicitMatcher !== null && explicitMatcher.hasLeadChar(fin);
  if (!builtinPossible && !explicitPossible) return false;
  const isV1Lead = fin === 0x76 || fin === 0x56;

  const n = s.length;
  const buf = la.buf;
  buf[0] = fin;
  let totalLen = 1;

  // Prune skip runs strictly behind the current lookahead start `j + 1`.
  const starts = la.skipStarts;
  const ends = la.skipEnds;
  let dropCount = 0;
  while (dropCount < ends.length && ends[dropCount]! <= j + 1) {
    dropCount += 1;
  }
  if (dropCount > 0) {
    starts.splice(0, dropCount);
    ends.splice(0, dropCount);
  }

  let p = j + 1;
  while (p < n && totalLen <= TOKEN_LEAD_LOOKAHEAD) {
    // Check bounded sliding-window skip cache first (at most ~24 entries -> O(1)).
    let jumped = false;
    for (let idx = 0; idx < starts.length; idx += 1) {
      if (starts[idx]! <= p && p < ends[idx]!) {
        p = ends[idx]!;
        jumped = true;
        break;
      }
    }
    if (jumped) continue;

    const r = s[p]!;
    if (
      isV1Lead &&
      totalLen >= 2 &&
      buf[1] === 0x31 &&
      isV1Whitespace(r) &&
      (!explicitPossible ||
        explicitMatcher === null ||
        !explicitMatcher.matchesDirectPrefix(buf, totalLen))
    ) {
      let wsPrefixOk = true;
      let wsCheckStart = 2;
      if (
        hasPrev &&
        (prevCp === 0x22 || prevCp === 0x27) &&
        totalLen >= 3 &&
        buf[2] === prevCp
      ) {
        wsCheckStart = 3;
      }
      for (let k = wsCheckStart; k < totalLen; k += 1) {
        if (!isV1Whitespace(buf[k]!)) {
          wsPrefixOk = false;
          break;
        }
      }
      if (wsPrefixOk) {
        if (la.v1WsRunStart <= p && p < la.v1WsRunEnd) {
          p = la.v1WsRunEnd;
        } else {
          const wsStart = p;
          // Consume contiguous whitespace + interleaved strippable ANSI/controls in one
          // cached run so repeated `"\x1b[v".repeat(N) + "1" + (" \x1b[m").repeat(N)` stays O(N).
          while (p < n) {
            const c = s[p]!;
            if (isV1Whitespace(c)) {
              p += 1;
              continue;
            }
            if (
              c === 0x1b ||
              c === 0x9b ||
              c === 0x90 ||
              c === 0x98 ||
              c === 0x9d ||
              c === 0x9e ||
              c === 0x9f
            ) {
              const nxtP = consumeAnsiCps(
                s,
                p,
                csMode,
                unwrapKind,
                stripIntro2Byte,
                mode2Byte,
                PreserveFinalMode.None,
                false,
                0,
                stripAllControls,
                null,
                null,
                la.oscWm,
                la.stWm,
              );
              p = nxtP > p ? nxtP : p + 1;
              continue;
            }
            if (isStrippableControlForLookahead(c, stripAllControls)) {
              p += 1;
              continue;
            }
            break;
          }
          if (
            p - wsStart >= 4 &&
            (p > la.v1WsRunEnd || (p === la.v1WsRunEnd && wsStart < la.v1WsRunStart))
          ) {
            la.v1WsRunStart = wsStart;
            la.v1WsRunEnd = p;
          }
        }
        if (buf[totalLen - 1] !== 0x20) {
          buf[totalLen] = 0x20;
          totalLen += 1;
        }
        continue;
      }
    }
    if (r >= 0x20 && r <= 0x7e) {
      buf[totalLen] = r;
      totalLen += 1;
      p += 1;
      continue;
    }
    if (!isStrippableControlForLookahead(r, stripAllControls)) {
      buf[totalLen] = r;
      totalLen += 1;
      p += 1;
      continue;
    }

    // Consume an entire contiguous run of stripped ANSI / controls and cache if >= 4 chars.
    const runStart = p;
    while (p < n) {
      const c = s[p]!;
      if (c >= 0x20 && c <= 0x7e) break;
      if (
        c === 0x1b ||
        c === 0x9b ||
        c === 0x90 ||
        c === 0x98 ||
        c === 0x9d ||
        c === 0x9e ||
        c === 0x9f
      ) {
        const nxtP = consumeAnsiCps(
          s,
          p,
          csMode,
          unwrapKind,
          stripIntro2Byte,
          mode2Byte,
          PreserveFinalMode.None,
          false,
          0,
          stripAllControls,
          null,
          null,
          la.oscWm,
          la.stWm,
        );
        p = nxtP > p ? nxtP : p + 1;
        continue;
      }
      if (isStrippableControlForLookahead(c, stripAllControls)) {
        p += 1;
        continue;
      }
      break;
    }
    const runEnd = p;
    if (runEnd - runStart >= 4) {
      // Insert non-overlapping run into bounded sorted window (cap 24 entries).
      if (starts.length === 0 || runStart >= ends[ends.length - 1]!) {
        if (starts.length >= 24) {
          starts.shift();
          ends.shift();
        }
        starts.push(runStart);
        ends.push(runEnd);
      } else {
        // Merge/insert in sorted order when a shorter prefix run preceded an already-cached run.
        let pos = 0;
        while (pos < starts.length && starts[pos]! < runStart) pos += 1;
        starts.splice(pos, 0, runStart);
        ends.splice(pos, 0, runEnd);
        if (starts.length > 24) {
          starts.length = 24;
          ends.length = 24;
        }
      }
    }
  }

  if (builtinPossible && matchesBuiltinTokenLeadBuf(buf, totalLen, hasPrev, prevCp)) {
    return true;
  }
  if (explicitPossible && explicitMatcher !== null) {
    return explicitMatcher.matchesDirectPrefix(buf, totalLen);
  }
  return false;
}

function isStandardSgrCsi(
  s: ArrayLike<number>,
  start: number,
  paramEnd: number,
  fin: number,
): boolean {
  if (fin !== 0x6d) return false; // 'm'
  for (let k = start; k < paramEnd; k += 1) {
    const c = s[k]!;
    if (!isAsciiDigit(c) && c !== 0x3b) return false;
  }
  return true;
}

function isStandardEraseCsi(
  s: ArrayLike<number>,
  start: number,
  paramEnd: number,
  fin: number,
): boolean {
  if (fin !== 0x4b && fin !== 0x4a) return false; // 'K' or 'J'
  if (paramEnd === start) return true;
  if (paramEnd === start + 1) {
    const c = s[start]!;
    return c >= 0x30 && c <= 0x33;
  }
  return false;
}

function isStandardDecPrivateCsi(
  s: ArrayLike<number>,
  start: number,
  paramEnd: number,
  fin: number,
): boolean {
  if (fin !== 0x68 && fin !== 0x6c) return false; // 'h' or 'l'
  if (paramEnd <= start + 1 || s[start] !== 0x3f) return false; // '?'
  for (let k = start + 1; k < paramEnd; k += 1) {
    const c = s[k]!;
    if (!isAsciiDigit(c) && c !== 0x3b) return false;
  }
  return true;
}

function isStandardSafeDisplayCsi(
  s: ArrayLike<number>,
  start: number,
  paramEnd: number,
  fin: number,
): boolean {
  return (
    isStandardSgrCsi(s, start, paramEnd, fin) ||
    isStandardEraseCsi(s, start, paramEnd, fin) ||
    isStandardDecPrivateCsi(s, start, paramEnd, fin)
  );
}

function isStandardCursorCsi(
  s: ArrayLike<number>,
  start: number,
  paramEnd: number,
  fin: number,
): boolean {
  if (
    fin !== 0x48 && // 'H'
    fin !== 0x41 && // 'A'
    fin !== 0x43 && // 'C'
    fin !== 0x44 && // 'D'
    fin !== 0x66 // 'f'
  ) {
    return false;
  }
  for (let k = start; k < paramEnd; k += 1) {
    const c = s[k]!;
    if (!isAsciiDigit(c) && c !== 0x3b) return false;
  }
  return true;
}

function isStandardEditMoveCsi(
  s: ArrayLike<number>,
  start: number,
  paramEnd: number,
  fin: number,
): boolean {
  if (
    fin !== 0x42 && // 'B'
    fin !== 0x45 && // 'E'
    fin !== 0x46 && // 'F'
    fin !== 0x47 && // 'G'
    fin !== 0x4c && // 'L'
    fin !== 0x4d && // 'M'
    fin !== 0x50 && // 'P'
    fin !== 0x53 && // 'S'
    fin !== 0x54 && // 'T'
    fin !== 0x58 // 'X'
  ) {
    return false;
  }
  for (let k = start; k < paramEnd; k += 1) {
    const c = s[k]!;
    if (!isAsciiDigit(c) && c !== 0x3b) return false;
  }
  return true;
}

function skipOscNumericPrefixCps(s: ArrayLike<number>, bodyStart: number): number {
  const n = s.length;
  let k = bodyStart;
  const maxDigits = Math.min(n, bodyStart + 6);
  while (k < maxDigits && isAsciiDigit(s[k]!)) k += 1;
  if (k < n && s[k] === 0x3b) {
    return k + 1;
  }
  return bodyStart;
}

function analyzeViewEscapes(
  v: MappedView,
  explicitMatcher: AhoCorasickMatcher | null,
): ViewEscapeProfile {
  const s = v.cps;
  const n = s.length;
  let hasAnsi = false;
  let hasNonAnsiCtrl = false;
  let csMask = CS_KIND_NONE;
  let hasEsc = false;
  let has2ByteIdent = false;
  let has2ByteAlphaOrUnderscore = false;
  let has2ByteDigit = false;
  let has2Byte78 = false;
  let has2ByteOtherDigit = false;
  let hasPreservableIdent = false;
  let hasPreservableTokenLead = false;
  let hasNonStandardCsi = false;
  let hasSafeDisplayCsi = false;
  let hasDigitParamNonStandardCsi = false;
  let hasCursorCsi = false;
  let hasEditMoveCsi = false;
  let hasSgrCsi = false;
  let hasNonSgrIdentCsi = false;
  let hasAbortedCsi = false;
  let escMinIdx = -1;
  let escMaxIdx = -1;

  for (let i = 0; i < n; i += 1) {
    const r = s[i]!;
    if (r >= 0x20 && r <= 0x7e) {
      if (r === 0x25) {
        if (escMinIdx === -1) escMinIdx = i;
        escMaxIdx = i;
      } else if (r === 0x5c) {
        // Ignore the trailing '\\' of an ECMA-48 ST terminator (\x1b\\) when not followed by a backslash escape target.
        const isPureStBackslash =
          i > 0 &&
          s[i - 1] === 0x1b &&
          (i + 1 >= n ||
            (s[i + 1] !== 0x5c &&
              s[i + 1] !== 0x22 &&
              s[i + 1] !== 0x27 &&
              !isNonQuoteBackslashEscapeTarget(s, i + 1)));
        if (!isPureStBackslash) {
          if (escMinIdx === -1) escMinIdx = i;
          escMaxIdx = i;
        }
      }
      continue;
    }
    if (r === 0x1b) {
      hasAnsi = true;
      hasEsc = true;
      if (i + 1 < n) {
        const nxt = s[i + 1]!;
        if (nxt === 0x5b) {
          // CSI scans across disjoint 0x20..0x3f runs (0x1b/0x9b are outside 0x20..0x3f), so total work is O(N).
          const start = i + 2;
          let j = start;
          while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) j += 1;
          while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
          if (j < n) {
            const fin = s[j]!;
            if (fin >= 0x40 && fin <= 0x7e) {
              if (isStandardSgrCsi(s, start, j, fin)) {
                hasSgrCsi = true;
              } else if (isIdentCode(fin)) {
                hasNonSgrIdentCsi = true;
              }
              if (isStandardSafeDisplayCsi(s, start, j, fin)) {
                hasSafeDisplayCsi = true;
              } else {
                hasNonStandardCsi = true;
                if (j > start) {
                  hasDigitParamNonStandardCsi = true;
                }
                if (isStandardCursorCsi(s, start, j, fin)) {
                  hasCursorCsi = true;
                } else if (isStandardEditMoveCsi(s, start, j, fin)) {
                  hasEditMoveCsi = true;
                }
              }
              if ((j === start || !isAsciiDigit(s[j - 1]!)) && isIdentCode(fin)) {
                hasPreservableIdent = true;
                if (!hasPreservableTokenLead && isTokenLeadCandidateChar(fin, explicitMatcher)) {
                  hasPreservableTokenLead = true;
                }
              }
            } else {
              hasAbortedCsi = true;
            }
          } else {
            hasAbortedCsi = true;
          }
        } else if (nxt >= 0x20 && nxt <= 0x2f) {
          let j = i + 1;
          const limit = Math.min(n, i + 1 + MAX_ESC_NF_INTERMEDIATES);
          while (j < limit && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
          if (j > i + 1 && j < n) {
            const fin = s[j]!;
            if (fin >= 0x30 && fin <= 0x7e && isIdentCode(fin)) {
              hasPreservableIdent = true;
              if (!hasPreservableTokenLead && isTokenLeadCandidateChar(fin, explicitMatcher)) {
                hasPreservableTokenLead = true;
              }
            }
          }
        } else if (nxt < 0x80) {
          const k7 = classify7BitCSKind(nxt);
          if (k7 !== CS_KIND_NONE) {
            csMask |= k7;
          } else if (is2ByteEcma48EscCode(nxt) && isIdentCode(nxt)) {
            has2ByteIdent = true;
            if (isAsciiDigit(nxt)) {
              has2ByteDigit = true;
              if (nxt === 0x37 || nxt === 0x38) {
                has2Byte78 = true;
              } else {
                has2ByteOtherDigit = true;
              }
            } else {
              has2ByteAlphaOrUnderscore = true;
            }
          }
        }
      }
      continue;
    }
    if (r === 0x9b) {
      hasAnsi = true;
      const start = i + 1;
      let j = start;
      while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) j += 1;
      while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
      if (j < n) {
        const fin = s[j]!;
        if (fin >= 0x40 && fin <= 0x7e) {
          if (isStandardSgrCsi(s, start, j, fin)) {
            hasSgrCsi = true;
          } else if (isIdentCode(fin)) {
            hasNonSgrIdentCsi = true;
          }
          if (isStandardSafeDisplayCsi(s, start, j, fin)) {
            hasSafeDisplayCsi = true;
          } else {
            hasNonStandardCsi = true;
            if (j > start) {
              hasDigitParamNonStandardCsi = true;
            }
            if (isStandardCursorCsi(s, start, j, fin)) {
              hasCursorCsi = true;
            } else if (isStandardEditMoveCsi(s, start, j, fin)) {
              hasEditMoveCsi = true;
            }
          }
          if ((j === start || !isAsciiDigit(s[j - 1]!)) && isIdentCode(fin)) {
            hasPreservableIdent = true;
            if (!hasPreservableTokenLead && isTokenLeadCandidateChar(fin, explicitMatcher)) {
              hasPreservableTokenLead = true;
            }
          }
        } else {
          hasAbortedCsi = true;
        }
      } else {
        hasAbortedCsi = true;
      }
      continue;
    }
    if (r >= 0x80 && r <= 0x9f) {
      const c1 = classifyC1CSKind(r);
      if (c1 !== CS_KIND_NONE) {
        hasAnsi = true;
        csMask |= c1;
      } else {
        hasNonAnsiCtrl = true;
      }
      continue;
    }
    if (
      r === 0x7f ||
      r === 0xfffd ||
      isLoneSurrogateCode(r) ||
      (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09)
    ) {
      hasNonAnsiCtrl = true;
    }
  }

  return {
    hasAnsi,
    hasNonAnsiCtrl,
    csMask,
    hasEsc,
    has2ByteIdent,
    has2ByteAlphaOrUnderscore,
    has2ByteDigit,
    has2Byte78,
    has2ByteOtherDigit,
    hasPreservableIdent,
    hasPreservableTokenLead,
    hasNonStandardCsi,
    hasSafeDisplayCsi,
    hasDigitParamNonStandardCsi,
    hasCursorCsi,
    hasEditMoveCsi,
    hasSgrCsi,
    hasNonSgrIdentCsi,
    hasAbortedCsi,
    escMinIdx,
    escMaxIdx,
  };
}

function popcount5(mask: number): number {
  let m = mask & 0x1f;
  let count = 0;
  while (m !== 0) {
    count += m & 1;
    m >>>= 1;
  }
  return count;
}

function scanControlStringTermCps(
  s: ArrayLike<number>,
  bodyStart: number,
  allowBel: boolean,
  wm: CtrlStringWatermark,
): number {
  const n = s.length;
  if (bodyStart >= wm.scanStart && bodyStart <= wm.nextTerm) {
    if (wm.termEnd >= 0) return wm.termEnd;
    if (bodyStart < wm.nextTerm) return -1;
  }
  let j = bodyStart;
  let foundNextTerm = n;
  let foundTermEnd = -1;
  while (j < n) {
    const c = s[j]!;
    if ((allowBel && c === 0x07) || c === 0x9c) {
      foundNextTerm = j;
      foundTermEnd = j + 1;
      break;
    }
    if (c === 0x1b) {
      foundNextTerm = j;
      foundTermEnd = j + 1 < n && s[j + 1] === 0x5c ? j + 2 : -1;
      break;
    }
    if (
      c === 0x90 ||
      c === 0x98 ||
      c === 0x9b ||
      c === 0x9d ||
      c === 0x9e ||
      c === 0x9f ||
      c === 0x0a ||
      c === 0x0d
    ) {
      foundNextTerm = j;
      foundTermEnd = -1;
      break;
    }
    j += 1;
  }
  if (
    foundNextTerm > wm.nextTerm ||
    (foundNextTerm === wm.nextTerm && bodyStart < wm.scanStart)
  ) {
    wm.scanStart = bodyStart;
    wm.nextTerm = foundNextTerm;
    wm.termEnd = foundTermEnd;
  }
  return foundTermEnd;
}

function consumeAnsiCps(
  s: ArrayLike<number>,
  i: number,
  csMode: CtrlStringMode,
  unwrapKind: number,
  stripIntro2Byte: boolean,
  mode2Byte: Esc2Mode,
  preserveMode: PreserveFinalMode,
  hasPrev: boolean,
  prevCp: number,
  stripAllControls: boolean,
  explicitMatcher: AhoCorasickMatcher | null,
  lookahead: TokenLeadLookaheadState | null,
  oscWm: CtrlStringWatermark,
  stWm: CtrlStringWatermark,
): number {
  const n = s.length;
  const r = s[i]!;
  if (r === 0x1b) {
    if (i + 1 >= n) return i + 1;
    const next = s[i + 1]!;
    if (next === 0x5b) {
      if (startsWithCps(s, i + 1, REDACTED_CPS)) return i + 1;
      const start = i + 2;
      let j = start;
      while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) j += 1;
      while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
      if (j < n) {
        if (startsWithCps(s, j, REDACTED_CPS)) return j;
        const fin = s[j]!;
        if (fin >= 0x40 && fin <= 0x7e) {
          if (preserveMode === PreserveFinalMode.SafeStandardCsi) {
            return isStandardSafeDisplayCsi(s, start, j, fin) ? j + 1 : start;
          }
          if (preserveMode === PreserveFinalMode.NonStandardCsiFinal) {
            if (isStandardSafeDisplayCsi(s, start, j, fin)) return j + 1;
            return isIdentCode(fin) ? j : j + 1;
          }
          if (preserveMode === PreserveFinalMode.NonCursorCsiFinal) {
            if (
              isStandardSafeDisplayCsi(s, start, j, fin) ||
              isStandardCursorCsi(s, start, j, fin)
            ) {
              return j + 1;
            }
            return isIdentCode(fin) ? j : j + 1;
          }
          if (preserveMode === PreserveFinalMode.NonEditMoveCsiFinal) {
            if (
              isStandardSafeDisplayCsi(s, start, j, fin) ||
              isStandardEditMoveCsi(s, start, j, fin)
            ) {
              return j + 1;
            }
            return isIdentCode(fin) ? j : j + 1;
          }
          if (preserveMode === PreserveFinalMode.SgrOnlyKeepAllNonSgr) {
            if (isStandardSgrCsi(s, start, j, fin)) {
              return j + 1;
            }
            return isIdentCode(fin) ? j : j + 1;
          }
          if (
            preserveMode !== PreserveFinalMode.None &&
            (j === start || !isAsciiDigit(s[j - 1]!)) &&
            isIdentCode(fin)
          ) {
            if (
              preserveMode === PreserveFinalMode.AllIdent ||
              (lookahead !== null &&
                isTokenLeadFinal(
                  s,
                  j,
                  fin,
                  hasPrev,
                  prevCp,
                  stripAllControls,
                  csMode,
                  unwrapKind,
                  stripIntro2Byte,
                  mode2Byte,
                  explicitMatcher,
                  lookahead,
                ))
            ) {
              return j;
            }
          }
          return j + 1;
        }
      }
      if (
        preserveMode === PreserveFinalMode.SafeStandardCsi ||
        preserveMode === PreserveFinalMode.NonStandardCsiFinal
      ) {
        return start;
      }
      return i + 1;
    }
    if (next < 0x80) {
      const csKind = classify7BitCSKind(next);
      if (csKind !== CS_KIND_NONE) {
        if (csMode === CtrlStringMode.StripNone) {
          if (stripIntro2Byte) {
            return csKind === CS_KIND_OSC ? skipOscNumericPrefixCps(s, i + 2) : i + 2;
          }
          return i + 1;
        }
        if (csMode === CtrlStringMode.StripSelective && csKind === unwrapKind) {
          if (stripIntro2Byte) {
            return csKind === CS_KIND_OSC ? skipOscNumericPrefixCps(s, i + 2) : i + 2;
          }
          return i + 1;
        }
        const allowBel = csKind === CS_KIND_OSC;
        const wm = allowBel ? oscWm : stWm;
        const end = scanControlStringTermCps(s, i + 2, allowBel, wm);
        if (end >= 0) return end;
        if (csKind === CS_KIND_OSC && preserveMode === PreserveFinalMode.SafeStandardCsi) {
          return skipOscNumericPrefixCps(s, i + 2);
        }
        return i + 1;
      }
    }
    if (next >= 0x20 && next <= 0x2f) {
      let j = i + 1;
      const limit = Math.min(n, i + 1 + MAX_ESC_NF_INTERMEDIATES);
      while (j < limit && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
      if (j > i + 1 && j < n) {
        if (startsWithCps(s, j, REDACTED_CPS)) return j;
        const fin = s[j]!;
        if (fin >= 0x30 && fin <= 0x7e) {
          if (preserveMode !== PreserveFinalMode.None && isIdentCode(fin)) {
            if (
              preserveMode === PreserveFinalMode.AllIdent ||
              (lookahead !== null &&
                isTokenLeadFinal(
                  s,
                  j,
                  fin,
                  hasPrev,
                  prevCp,
                  stripAllControls,
                  csMode,
                  unwrapKind,
                  stripIntro2Byte,
                  mode2Byte,
                  explicitMatcher,
                  lookahead,
                ))
            ) {
              return j;
            }
          }
          return j + 1;
        }
      }
      return i + 1;
    }
    if (next < 0x80 && is2ByteEcma48EscCode(next)) {
      switch (mode2Byte) {
        case Esc2Mode.All:
          return i + 2;
        case Esc2Mode.NonIdent:
          if (!isIdentCode(next)) return i + 2;
          break;
        case Esc2Mode.VT100:
          if (!isIdentCode(next) || next === 0x37 || next === 0x38) return i + 2;
          break;
        case Esc2Mode.NonAlpha:
          if (!isAsciiAlpha(next) && next !== 0x5f) return i + 2;
          break;
        default:
          break;
      }
    }
    return i + 1;
  }
  if (r === 0x9b) {
    const start = i + 1;
    let j = start;
    while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) j += 1;
    while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
    if (j < n) {
      if (startsWithCps(s, j, REDACTED_CPS)) return j;
      const fin = s[j]!;
      if (fin >= 0x40 && fin <= 0x7e) {
        if (preserveMode === PreserveFinalMode.SafeStandardCsi) {
          return isStandardSafeDisplayCsi(s, start, j, fin) ? j + 1 : start;
        }
        if (preserveMode === PreserveFinalMode.NonStandardCsiFinal) {
          if (isStandardSafeDisplayCsi(s, start, j, fin)) return j + 1;
          return isIdentCode(fin) ? j : j + 1;
        }
        if (preserveMode === PreserveFinalMode.NonCursorCsiFinal) {
          if (
            isStandardSafeDisplayCsi(s, start, j, fin) ||
            isStandardCursorCsi(s, start, j, fin)
          ) {
            return j + 1;
          }
          return isIdentCode(fin) ? j : j + 1;
        }
        if (preserveMode === PreserveFinalMode.NonEditMoveCsiFinal) {
          if (
            isStandardSafeDisplayCsi(s, start, j, fin) ||
            isStandardEditMoveCsi(s, start, j, fin)
          ) {
            return j + 1;
          }
          return isIdentCode(fin) ? j : j + 1;
        }
        if (preserveMode === PreserveFinalMode.SgrOnlyKeepAllNonSgr) {
          if (isStandardSgrCsi(s, start, j, fin)) {
            return j + 1;
          }
          return isIdentCode(fin) ? j : j + 1;
        }
        if (
          preserveMode !== PreserveFinalMode.None &&
          (j === start || !isAsciiDigit(s[j - 1]!)) &&
          isIdentCode(fin)
        ) {
          if (
            preserveMode === PreserveFinalMode.AllIdent ||
            (lookahead !== null &&
              isTokenLeadFinal(
                s,
                j,
                fin,
                hasPrev,
                prevCp,
                stripAllControls,
                csMode,
                unwrapKind,
                stripIntro2Byte,
                mode2Byte,
                explicitMatcher,
                lookahead,
              ))
          ) {
            return j;
          }
        }
        return j + 1;
      }
    }
    return i + 1;
  }
  const c1Kind = classifyC1CSKind(r);
  if (c1Kind !== CS_KIND_NONE) {
    if (csMode === CtrlStringMode.StripNone) {
      return c1Kind === CS_KIND_OSC && stripIntro2Byte ? skipOscNumericPrefixCps(s, i + 1) : i + 1;
    }
    if (csMode === CtrlStringMode.StripSelective && c1Kind === unwrapKind) {
      return c1Kind === CS_KIND_OSC && stripIntro2Byte ? skipOscNumericPrefixCps(s, i + 1) : i + 1;
    }
    const allowBel = c1Kind === CS_KIND_OSC;
    const wm = allowBel ? oscWm : stWm;
    const end = scanControlStringTermCps(s, i + 1, allowBel, wm);
    if (end >= 0) return end;
    if (c1Kind === CS_KIND_OSC && preserveMode === PreserveFinalMode.SafeStandardCsi) {
      return skipOscNumericPrefixCps(s, i + 1);
    }
    return i + 1;
  }
  return i;
}

interface StripResult {
  readonly outLen: number;
  readonly changed: boolean;
  readonly hasEscapeChar: boolean;
  readonly escapeNearStrip: boolean;
  readonly strippedContainedEscape: boolean;
  readonly key: string;
  readonly scanMask: number;
}

/**
 * Computes a collision-resistant 64-bit + exact-length fingerprint covering ALL 5 view
 * dimensions: `(cps, origStarts, origEnds, bsLevel, rawNewline)` plus boundary gaps.
 */
function hashViewKey(
  cps: ArrayLike<number>,
  origStarts: ArrayLike<number>,
  origEnds: ArrayLike<number>,
  bsLevel: ArrayLike<number>,
  len: number,
): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  let prevEnd = 0;

  for (let i = 0; i < len; i += 1) {
    const c = cps[i]!;
    const st = origStarts[i]!;
    const en = origEnds[i]!;
    const lv = bsLevel[i]!;
    const rawNl = (c === 0x0a || c === 0x0d) && en - st === 1 ? 16 : 0;
    const gap = i > 0 && st !== prevEnd ? 1 : 0;
    const flags = gap | ((lv & 0x07) << 1) | rawNl;
    prevEnd = en;

    h1 = Math.imul(h1 ^ c ^ (flags << 24), 0x01000193);
    h2 = Math.imul(h2 ^ st ^ (en << 13) ^ c, 0x85ebca6b);
  }
  return `${len}:${h1 >>> 0}:${h2 >>> 0}`;
}

function stripMappedControls(
  view: MappedView,
  scratch: StripScratch,
  stripAllControls: boolean,
  csMode: CtrlStringMode,
  unwrapKind: number,
  stripIntro2Byte: boolean,
  mode2Byte: Esc2Mode,
  preserveMode: PreserveFinalMode,
  explicitMatcher: AhoCorasickMatcher | null,
  escMinIdx: number,
  escMaxIdx: number,
): StripResult {
  const s = view.cps;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const inLevels = view.bsLevel;
  const n = s.length;

  const outCps = scratch.cps;
  const outStarts = scratch.starts;
  const outEnds = scratch.ends;
  const outLevels = scratch.levels;
  let outLen = 0;
  let changed = false;
  let hasEscapeChar = false;
  let escapeNearStrip = false;
  let strippedContainedEscape = false;
  let lastPctOut = -100;
  let lastBsOut = -100;
  let sawOpenBraceAfterBs = false;
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  let scanMask = 0;
  let prevEnd = 0;
  let prevCp = 0;
  const oscWm: CtrlStringWatermark = { scanStart: 0, nextTerm: -1, termEnd: -1 };
  const stWm: CtrlStringWatermark = { scanStart: 0, nextTerm: -1, termEnd: -1 };
  const lookahead =
    preserveMode === PreserveFinalMode.TokenLead ? createTokenLeadLookaheadState() : null;

  for (let i = 0; i < n; ) {
    const r = s[i]!;

    // Fast path for contiguous printable ASCII runs past escMaxIdx (no '%' or '\\' left),
    // gated so braced Unicode escapes (`\u{0000...}`) following a trailing backslash are tracked.
    // Single tight zero-allocation loop (zero subarray() wrapper allocations).
    if (r >= 0x20 && r <= 0x7e && i > escMaxIdx && outLen - lastBsOut > 2 && !sawOpenBraceAfterBs) {
      while (i < n) {
        const c = s[i]!;
        if (c < 0x20 || c > 0x7e) break;
        const st = inStarts[i]!;
        const en = inEnds[i]!;
        const lv = inLevels[i]!;
        const flags = (st !== prevEnd && outLen > 0 ? 1 : 0) | ((lv & 0x07) << 1);
        prevEnd = en;
        h1 = Math.imul(h1 ^ c ^ (flags << 24), 0x01000193);
        h2 = Math.imul(h2 ^ st ^ (en << 13) ^ c, 0x85ebca6b);
        if (prevCp < 128 && PREV_LEAD_TABLE[prevCp] !== 0 && outLen > 0 && scanMask !== SCAN_MASK_ALL) {
          scanMask = updateScanMaskPair(scanMask, prevCp, c);
        }
        prevCp = c;
        outCps[outLen] = c;
        outStarts[outLen] = st;
        outEnds[outLen] = en;
        outLevels[outLen] = lv;
        outLen += 1;
        i += 1;
      }
      continue;
    }

    if (r < 0x20 || r >= 0x7f) {
      if (
        r === 0x1b ||
        r === 0x9b ||
        r === 0x90 ||
        r === 0x98 ||
        r === 0x9d ||
        r === 0x9e ||
        r === 0x9f
      ) {
        changed = true;
        if (
          !escapeNearStrip &&
          (outLen - lastPctOut <= 2 || outLen - lastBsOut <= 12 || sawOpenBraceAfterBs)
        ) {
          escapeNearStrip = true;
        }
        const nextI = consumeAnsiCps(
          s,
          i,
          csMode,
          unwrapKind,
          stripIntro2Byte,
          mode2Byte,
          preserveMode,
          outLen > 0,
          prevCp,
          stripAllControls,
          explicitMatcher,
          lookahead,
          oscWm,
          stWm,
        );
        if (escMinIdx >= 0 && !strippedContainedEscape && nextI > escMinIdx && i <= escMaxIdx) {
          for (let k = i; k < nextI; k += 1) {
            const sk = s[k]!;
            if (
              sk === 0x25 &&
              k + 2 < nextI &&
              isHexCode(s[k + 1]!) &&
              isHexCode(s[k + 2]!)
            ) {
              strippedContainedEscape = true;
              break;
            }
            if (
              sk === 0x5c &&
              k + 1 < nextI &&
              (s[k + 1] === 0x5c ||
                s[k + 1] === 0x22 ||
                s[k + 1] === 0x27 ||
                isNonQuoteBackslashEscapeTarget(s, k + 1))
            ) {
              strippedContainedEscape = true;
              break;
            }
          }
        }
        i = nextI;
        continue;
      }
      if (
        stripAllControls &&
        (r === 0xfffd ||
          isLoneSurrogateCode(r) ||
          r === 0x7f ||
          (r >= 0x80 && r <= 0x9f) ||
          (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09))
      ) {
        changed = true;
        if (
          !escapeNearStrip &&
          (outLen - lastPctOut <= 2 || outLen - lastBsOut <= 12 || sawOpenBraceAfterBs)
        ) {
          escapeNearStrip = true;
        }
        i += 1;
        continue;
      }
    } else {
      if (i <= escMaxIdx) {
        if (r === 0x25) {
          hasEscapeChar = true;
          lastPctOut = outLen;
        } else if (r === 0x5c) {
          hasEscapeChar = true;
          lastBsOut = outLen;
        }
      }
      if (r === 0x7b && outLen - lastBsOut <= 2) {
        sawOpenBraceAfterBs = true;
      } else if (r === 0x7d) {
        sawOpenBraceAfterBs = false;
      }
    }

    const st = inStarts[i]!;
    const en = inEnds[i]!;
    const lv = inLevels[i]!;
    const rawNl = (r === 0x0a || r === 0x0d) && en - st === 1 ? 16 : 0;
    const gap = outLen > 0 && st !== prevEnd ? 1 : 0;
    const flags = gap | ((lv & 0x07) << 1) | rawNl;
    prevEnd = en;

    h1 = Math.imul(h1 ^ r ^ (flags << 24), 0x01000193);
    h2 = Math.imul(h2 ^ st ^ (en << 13) ^ r, 0x85ebca6b);

    if (outLen > 0 && scanMask !== SCAN_MASK_ALL && prevCp < 128 && PREV_LEAD_TABLE[prevCp] !== 0) {
      scanMask = updateScanMaskPair(scanMask, prevCp, r);
    }
    prevCp = r;

    outCps[outLen] = r;
    outStarts[outLen] = st;
    outEnds[outLen] = en;
    outLevels[outLen] = lv;
    outLen += 1;
    i += 1;
  }

  return {
    outLen,
    changed,
    hasEscapeChar,
    escapeNearStrip,
    strippedContainedEscape,
    key: `${outLen}:${h1 >>> 0}:${h2 >>> 0}`,
    scanMask,
  };
}

function cpsEqual(a: ArrayLike<number>, b: ArrayLike<number>): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function viewHasControlChars(cps: ArrayLike<number>): boolean {
  const n = cps.length;
  for (let i = 0; i < n; i += 1) {
    const r = cps[i]!;
    if (
      r === 0x1b ||
      r === 0x7f ||
      r === 0xfffd ||
      (r >= 0x80 && r <= 0x9f) ||
      isLoneSurrogateCode(r) ||
      (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` if control-stripping bridged a NEW decodable `%XX` or backslash
 * escape across a stripped gap (`starts[t] !== ends[t - 1]`).
 */
function hasStripBridgedEscape(
  cps: ArrayLike<number>,
  starts: ArrayLike<number>,
  ends: ArrayLike<number>,
  len: number,
): boolean {
  for (let i = 0; i < len; i += 1) {
    const ch = cps[i]!;
    if (ch === 0x25 && i + 2 < len && isHexCode(cps[i + 1]!) && isHexCode(cps[i + 2]!)) {
      if (starts[i + 1] !== ends[i] || starts[i + 2] !== ends[i + 1]) {
        return true;
      }
      continue;
    }
    if (ch === 0x5c) {
      let bsEnd = i;
      while (bsEnd < len && cps[bsEnd] === 0x5c) bsEnd += 1;
      const k = bsEnd - i;
      if (bsEnd < len) {
        const nxt = cps[bsEnd]!;
        let escEnd = -1;
        if ((nxt === 0x22 || nxt === 0x27) && k % 2 === 1) {
          escEnd = bsEnd + 1;
        } else if (nxt === 0x2f || jsonControlEscapeCode(nxt) >= 0) {
          escEnd = bsEnd + 1;
        } else if ((nxt === 0x78 || nxt === 0x58) && isNHexCpsBounded(cps, bsEnd + 1, 2, len)) {
          escEnd = bsEnd + 3;
        } else if (nxt === 0x55 && isNHexCpsBounded(cps, bsEnd + 1, 8, len)) {
          escEnd = bsEnd + 9;
        } else if (nxt === 0x75 || nxt === 0x55) {
          if (isNHexCpsBounded(cps, bsEnd + 1, 4, len)) {
            escEnd = bsEnd + 5;
          } else if (bsEnd + 1 < len && cps[bsEnd + 1] === 0x7b) {
            let p = bsEnd + 2;
            while (p < len && cps[p] === 0x30) p += 1;
            let digits = 0;
            while (p < len && digits < 6 && isHexCode(cps[p]!)) {
              p += 1;
              digits += 1;
            }
            if (p < len && cps[p] === 0x7d && (digits > 0 || p > bsEnd + 2)) {
              escEnd = p + 1;
            }
          }
        }
        if (escEnd > i) {
          for (let t = i + 1; t < escEnd; t += 1) {
            if (starts[t] !== ends[t - 1]) return true;
          }
        }
      }
      i = bsEnd - 1;
    }
  }
  return false;
}

interface StreamOutcome {
  readonly exceededDepth: boolean;
  readonly stopped: boolean;
}

const STREAM_OK: StreamOutcome = Object.freeze({ exceededDepth: false, stopped: false });
const STREAM_EXCEEDED: StreamOutcome = Object.freeze({ exceededDepth: true, stopped: false });
const STREAM_STOPPED: StreamOutcome = Object.freeze({ exceededDepth: false, stopped: true });

function backfillRemPasses(
  chainKeys: readonly string[],
  tailRem: number,
  seenRemPasses: Map<string, number>,
): void {
  const lastIdx = chainKeys.length - 1;
  for (let k = 0; k <= lastIdx; k += 1) {
    seenRemPasses.set(chainKeys[k]!, tailRem + (lastIdx - k));
  }
}

/**
 * Streams raw, escape-decoded, multi-view control-stripped, and bounded post-strip
 * views into `onView(view, rawView)` with strictly O(N) time and bounded memory:
 * - Uses a single reusable 4-`Int32Array` `StripScratch` buffer via zero-copy `.subarray()`.
 * - Never skips intermediate base decode passes (scans ALL `idx` from `rEnd` down to `rStart`).
 * - Tracks cumulative `decodePass` + `seenRemPasses` so 7..12-pass ANSI-split evasion
 *   fails closed to `"[REDACTED]"`.
 * - Schedules bounded follow-up control-stripping when post-strip decoding reveals new controls.
 * - Fails closed if `MAX_STREAMED_VIEWS` or `MAX_FOLLOW_UP_STRIPS` is exceeded.
 */
function forEachMappedView(
  text: string,
  includeControlScrub: boolean,
  onView: (view: MappedView, rawView: MappedView) => boolean,
  explicitMatcher: AhoCorasickMatcher | null = null,
): StreamOutcome {
  const initial = buildInitialView(text);
  const initialKey = hashViewKey(
    initial.cps,
    initial.origStarts,
    initial.origEnds,
    initial.bsLevel,
    initial.cps.length,
  );
  const baseViews: MappedView[] = [initial];
  const seenViews = new Set<string>([initialKey]);
  const seenRemPasses = new Map<string, number>();
  let streamedCount = 1;
  let derivedViewChars = 0;

  if (onView(initial, initial)) return STREAM_STOPPED;

  const followUpQueue: MappedView[] = [];
  const followUpKeys = new Set<string>();
  let followUpRetainedChars = 0;

  const streamBoundedDecodes = (
    startView: MappedView,
    startKey: string,
    collectBase?: MappedView[],
    enqueueFollowUps = false,
  ): StreamOutcome => {
    const knownStartRem = seenRemPasses.get(startKey);
    if (knownStartRem !== undefined) {
      if (startView.decodePass + knownStartRem > MAX_DECODE_PASSES) {
        return STREAM_EXCEEDED;
      }
      if (collectBase === undefined) {
        return STREAM_OK;
      }
    }

    let current = startView;
    const remaining = MAX_DECODE_PASSES - current.decodePass;
    if (remaining <= 0) {
      if (hasDecodableEscape(current.cps)) {
        const probe = decodeOneMappedPass(current);
        if (probe.changed && !cpsEqual(probe.view.cps, current.cps)) {
          return STREAM_EXCEEDED;
        }
      }
      seenRemPasses.set(startKey, 0);
      return STREAM_OK;
    }

    const chainKeys: string[] = [startKey];
    for (let step = 1; step <= remaining; step += 1) {
      if (!hasDecodableEscape(current.cps)) {
        backfillRemPasses(chainKeys, 0, seenRemPasses);
        return STREAM_OK;
      }
      const { view: nxt, changed } = decodeOneMappedPass(current);
      if (!changed || cpsEqual(nxt.cps, current.cps)) {
        backfillRemPasses(chainKeys, 0, seenRemPasses);
        return STREAM_OK;
      }

      const key = hashViewKey(
        nxt.cps,
        nxt.origStarts,
        nxt.origEnds,
        nxt.bsLevel,
        nxt.cps.length,
      );
      const knownRem = seenRemPasses.get(key);
      if (knownRem !== undefined) {
        if (nxt.decodePass + knownRem > MAX_DECODE_PASSES) {
          return STREAM_EXCEEDED;
        }
        if (collectBase === undefined) {
          backfillRemPasses(chainKeys, knownRem + 1, seenRemPasses);
          return STREAM_OK;
        }
      }

      derivedViewChars += nxt.cps.length;
      if (derivedViewChars > MAX_DERIVED_VIEW_CHARS) {
        return STREAM_EXCEEDED;
      }

      if (!seenViews.has(key)) {
        streamedCount += 1;
        if (streamedCount > MAX_STREAMED_VIEWS) {
          return STREAM_EXCEEDED;
        }
        seenViews.add(key);
        if (onView(nxt, initial)) return STREAM_STOPPED;
      }

      if (collectBase !== undefined) {
        collectBase.push(nxt);
      }

      if (enqueueFollowUps && viewHasControlChars(nxt.cps)) {
        const fKey = `${key}:p${nxt.decodePass}`;
        if (!followUpKeys.has(fKey)) {
          followUpRetainedChars += nxt.cps.length;
          if (
            followUpQueue.length >= MAX_FOLLOW_UP_STRIPS ||
            followUpRetainedChars > MAX_FOLLOW_UP_RETAINED_CHARS
          ) {
            return STREAM_EXCEEDED;
          }
          followUpKeys.add(fKey);
          followUpQueue.push(nxt);
        }
      }

      chainKeys.push(key);
      current = nxt;

      if (current.decodePass === MAX_DECODE_PASSES && hasDecodableEscape(current.cps)) {
        const probe = decodeOneMappedPass(current);
        if (probe.changed && !cpsEqual(probe.view.cps, current.cps)) {
          return STREAM_EXCEEDED;
        }
      }
    }

    backfillRemPasses(chainKeys, 0, seenRemPasses);
    return STREAM_OK;
  };

  // Phase 1: Base escape-decode chain (passes 0..MAX_DECODE_PASSES).
  if (text.includes("\\") || text.includes("%")) {
    const baseOut = streamBoundedDecodes(initial, initialKey, baseViews, false);
    if (baseOut.exceededDepth || baseOut.stopped) return baseOut;
  }

  if (!includeControlScrub) {
    return STREAM_OK;
  }

  // Single reusable 4-Int32Array scratch buffer across all strip passes.
  let scratchCap = initial.cps.length;
  for (let i = 1; i < baseViews.length; i += 1) {
    const len = baseViews[i]!.cps.length;
    if (len > scratchCap) scratchCap = len;
  }
  let scratch = createStripScratch(scratchCap);

  const ensureScratch = (needed: number): StripScratch => {
    if (needed > scratchCap) {
      scratchCap = needed;
      scratch = createStripScratch(scratchCap);
    }
    return scratch;
  };

  const runControlStripMatrix = (base: MappedView): StreamOutcome => {
    const {
      hasAnsi,
      hasNonAnsiCtrl,
      csMask,
      hasEsc,
      has2ByteIdent,
      has2ByteAlphaOrUnderscore,
      has2ByteDigit,
      has2Byte78,
      has2ByteOtherDigit,
      hasPreservableIdent,
      hasPreservableTokenLead,
      hasNonStandardCsi,
      hasSafeDisplayCsi,
      hasDigitParamNonStandardCsi,
      hasCursorCsi,
      hasEditMoveCsi,
      hasSgrCsi,
      hasNonSgrIdentCsi,
      hasAbortedCsi,
      escMinIdx,
      escMaxIdx,
    } = analyzeViewEscapes(base, explicitMatcher);
    const hasCS = csMask !== CS_KIND_NONE;
    const needLeadPreserve = hasPreservableTokenLead;
    const needAllIdentPreserve = hasPreservableIdent;
    const needSafeStandardCsi = hasDigitParamNonStandardCsi || hasAbortedCsi;
    const needNonStandardCsiFinal =
      (hasSafeDisplayCsi && hasNonStandardCsi) || hasDigitParamNonStandardCsi;
    const needSgrOnlyKeepNonSgr = hasSgrCsi && hasNonSgrIdentCsi;
    if (!hasAnsi && !hasNonAnsiCtrl) return STREAM_OK;

    const curScratch = ensureScratch(base.cps.length);

    const handleStripped = (res: StripResult): StreamOutcome => {
      if (!res.changed || res.outLen === 0) return STREAM_OK;

      derivedViewChars += res.outLen;
      if (derivedViewChars > MAX_DERIVED_VIEW_CHARS) {
        return STREAM_EXCEEDED;
      }

      const shouldPostDecode =
        res.hasEscapeChar &&
        (res.strippedContainedEscape ||
          (res.escapeNearStrip &&
            hasStripBridgedEscape(curScratch.cps, curScratch.starts, curScratch.ends, res.outLen)));

      const alreadySeen = seenViews.has(res.key);
      if (!alreadySeen) {
        streamedCount += 1;
        if (streamedCount > MAX_STREAMED_VIEWS) {
          return STREAM_EXCEEDED;
        }
        seenViews.add(res.key);
        const borrowedView: MappedView = {
          cps: curScratch.cps.subarray(0, res.outLen),
          origStarts: curScratch.starts.subarray(0, res.outLen),
          origEnds: curScratch.ends.subarray(0, res.outLen),
          bsLevel: curScratch.levels.subarray(0, res.outLen),
          decodePass: base.decodePass,
          scanMask: res.scanMask,
        };
        if (onView(borrowedView, initial)) return STREAM_STOPPED;
      }

      if (shouldPostDecode) {
        const knownRem = seenRemPasses.get(res.key);
        if (knownRem !== undefined) {
          if (base.decodePass + knownRem > MAX_DECODE_PASSES) {
            return STREAM_EXCEEDED;
          }
          return STREAM_OK;
        }
        const owned: MappedView = {
          cps: curScratch.cps.slice(0, res.outLen),
          origStarts: curScratch.starts.slice(0, res.outLen),
          origEnds: curScratch.ends.slice(0, res.outLen),
          bsLevel: curScratch.levels.slice(0, res.outLen),
          decodePass: base.decodePass,
          scanMask: res.scanMask,
        };
        const decOut = streamBoundedDecodes(owned, res.key, undefined, true);
        if (decOut.exceededDepth || decOut.stopped) return decOut;
      }

      return STREAM_OK;
    };

    const runEsc2Sweep = (
      csMode: CtrlStringMode,
      unwrapKind: number,
      stripIntro2Byte: boolean,
      includeAllEsc2: boolean,
      preserveMode: PreserveFinalMode,
    ): StreamOutcome => {
      let out = handleStripped(
        stripMappedControls(
          base,
          curScratch,
          true,
          csMode,
          unwrapKind,
          stripIntro2Byte,
          Esc2Mode.VT100,
          preserveMode,
          explicitMatcher,
          escMinIdx,
          escMaxIdx,
        ),
      );
      if (out.exceededDepth || out.stopped) return out;

      if (includeAllEsc2 && has2ByteAlphaOrUnderscore) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            csMode,
            unwrapKind,
            stripIntro2Byte,
            Esc2Mode.All,
            preserveMode,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (has2ByteDigit) {
        if (has2ByteOtherDigit) {
          out = handleStripped(
            stripMappedControls(
              base,
              curScratch,
              true,
              csMode,
              unwrapKind,
              stripIntro2Byte,
              Esc2Mode.NonAlpha,
              preserveMode,
              explicitMatcher,
              escMinIdx,
              escMaxIdx,
            ),
          );
          if (out.exceededDepth || out.stopped) return out;
        }
        if (has2Byte78) {
          out = handleStripped(
            stripMappedControls(
              base,
              curScratch,
              true,
              csMode,
              unwrapKind,
              stripIntro2Byte,
              Esc2Mode.NonIdent,
              preserveMode,
              explicitMatcher,
              escMinIdx,
              escMaxIdx,
            ),
          );
          if (out.exceededDepth || out.stopped) return out;
        }
      }
      return STREAM_OK;
    };

    const runPreservedUnwrap = (
      stripIntro2Byte: boolean,
      preserveMode: PreserveFinalMode,
    ): StreamOutcome => {
      let out = handleStripped(
        stripMappedControls(
          base,
          curScratch,
          true,
          CtrlStringMode.StripNone,
          CS_KIND_NONE,
          stripIntro2Byte,
          Esc2Mode.VT100,
          preserveMode,
          explicitMatcher,
          escMinIdx,
          escMaxIdx,
        ),
      );
      if (out.exceededDepth || out.stopped) return out;

      if (has2ByteAlphaOrUnderscore) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            stripIntro2Byte,
            Esc2Mode.All,
            preserveMode,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      return STREAM_OK;
    };

    // Mode 1: Full ANSI strip (CSI/nF/terminated control strings/all 2-byte ESC).
    if (hasAnsi) {
      let out = handleStripped(
        stripMappedControls(
          base,
          curScratch,
          false,
          CtrlStringMode.StripAll,
          CS_KIND_NONE,
          false,
          Esc2Mode.All,
          PreserveFinalMode.None,
          explicitMatcher,
          escMinIdx,
          escMaxIdx,
        ),
      );
      if (out.exceededDepth || out.stopped) return out;

      if (needLeadPreserve) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.TokenLead,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needAllIdentPreserve) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.AllIdent,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needSafeStandardCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.SafeStandardCsi,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needNonStandardCsiFinal) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.NonStandardCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (hasCursorCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.NonCursorCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (hasEditMoveCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.NonEditMoveCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needSgrOnlyKeepNonSgr) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.SgrOnlyKeepAllNonSgr,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
    }

    // Mode 2: Full ANSI + all C0/C1/DEL/lone-surrogate controls.
    if (hasNonAnsiCtrl) {
      let out = handleStripped(
        stripMappedControls(
          base,
          curScratch,
          true,
          CtrlStringMode.StripAll,
          CS_KIND_NONE,
          false,
          Esc2Mode.All,
          PreserveFinalMode.None,
          explicitMatcher,
          escMinIdx,
          escMaxIdx,
        ),
      );
      if (out.exceededDepth || out.stopped) return out;

      if (needLeadPreserve) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.TokenLead,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needAllIdentPreserve) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.AllIdent,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needSafeStandardCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.SafeStandardCsi,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needNonStandardCsiFinal) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.NonStandardCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (hasCursorCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.NonCursorCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (hasEditMoveCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.NonEditMoveCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }

      if (needSgrOnlyKeepNonSgr) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            PreserveFinalMode.SgrOnlyKeepAllNonSgr,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
    }

    // Mode 3a/3b/3c: 2-byte ESC preservation variants (VT100 / NonAlpha / NonIdent).
    if (has2ByteIdent) {
      let out = runEsc2Sweep(
        CtrlStringMode.StripAll,
        CS_KIND_NONE,
        false,
        false,
        PreserveFinalMode.None,
      );
      if (out.exceededDepth || out.stopped) return out;

      if (needLeadPreserve) {
        out = runEsc2Sweep(
          CtrlStringMode.StripAll,
          CS_KIND_NONE,
          false,
          false,
          PreserveFinalMode.TokenLead,
        );
        if (out.exceededDepth || out.stopped) return out;
      }
    }

    // Mode 3d: 5-bit selective control-string unwrap (never doubled with preserveMode to prevent CPU amplification).
    // Honors stripIntro2Byte = true for ALL 5 kinds [OSC, DCS, SOS, PM, APC],
    // AND stripIntro2Byte = false for [APC, DCS, SOS] (preserving '_', 'P', 'X').
    if (popcount5(csMask) >= 2) {
      for (const targetKind of ALL_CS_KINDS) {
        if ((csMask & targetKind) === 0) continue;
        const out = runEsc2Sweep(
          CtrlStringMode.StripSelective,
          targetKind,
          true,
          true,
          PreserveFinalMode.None,
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      for (const identKind of IDENT_INTRO_CS_KINDS) {
        if ((csMask & identKind) === 0) continue;
        const out = runEsc2Sweep(
          CtrlStringMode.StripSelective,
          identKind,
          false,
          true,
          PreserveFinalMode.None,
        );
        if (out.exceededDepth || out.stopped) return out;
      }
    }

    // Mode 4: Unwrap all control strings stripping 2-byte introducers (including Esc2Mode.All for alpha/underscore).
    if (hasCS) {
      let out = runEsc2Sweep(
        CtrlStringMode.StripNone,
        CS_KIND_NONE,
        true,
        true,
        PreserveFinalMode.None,
      );
      if (out.exceededDepth || out.stopped) return out;

      if (needLeadPreserve) {
        out = runPreservedUnwrap(true, PreserveFinalMode.TokenLead);
        if (out.exceededDepth || out.stopped) return out;
      }
      if (needAllIdentPreserve) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            true,
            Esc2Mode.All,
            PreserveFinalMode.AllIdent,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      if (needSafeStandardCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            true,
            Esc2Mode.All,
            PreserveFinalMode.SafeStandardCsi,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      if (needNonStandardCsiFinal) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            true,
            Esc2Mode.All,
            PreserveFinalMode.NonStandardCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      if (hasCursorCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            true,
            Esc2Mode.All,
            PreserveFinalMode.NonCursorCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      if (hasEditMoveCsi) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            true,
            Esc2Mode.All,
            PreserveFinalMode.NonEditMoveCsiFinal,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
      if (needSgrOnlyKeepNonSgr) {
        out = handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripNone,
            CS_KIND_NONE,
            true,
            Esc2Mode.All,
            PreserveFinalMode.SgrOnlyKeepAllNonSgr,
            explicitMatcher,
            escMinIdx,
            escMaxIdx,
          ),
        );
        if (out.exceededDepth || out.stopped) return out;
      }
    }

    // Mode 5: Bare-ESC-only for control-string introducers (strips ONLY \x1b).
    if (hasEsc && (hasCS || has2ByteIdent)) {
      let out = runEsc2Sweep(
        CtrlStringMode.StripNone,
        CS_KIND_NONE,
        false,
        true,
        PreserveFinalMode.None,
      );
      if (out.exceededDepth || out.stopped) return out;

      if (hasCS && needLeadPreserve) {
        out = runPreservedUnwrap(false, PreserveFinalMode.TokenLead);
        if (out.exceededDepth || out.stopped) return out;
      }
    }

    return STREAM_OK;
  };

  // Phase 2: Check ALL base views from rEnd (baseCount - 1) down to rStart (0) — NO intermediate-pass skipping!
  const rStart = 0;
  const rEnd = baseViews.length - 1;
  for (let idx = rEnd; idx >= rStart; idx -= 1) {
    const out = runControlStripMatrix(baseViews[idx]!);
    if (out.exceededDepth || out.stopped) return out;
  }

  // Phase 3: Bounded follow-up control-stripping when post-strip decoding revealed new controls.
  let fqIdx = 0;
  while (fqIdx < followUpQueue.length) {
    const qView = followUpQueue[fqIdx]!;
    fqIdx += 1;
    const out = runControlStripMatrix(qView);
    if (out.exceededDepth || out.stopped) return out;
  }

  return STREAM_OK;
}

/** Returns bounded multi-pass escape-decoded text variants (raw + up to 6 passes). */
export function decodeEscapedVariants(text: string | null | undefined): string[] {
  if (typeof text !== "string" || text.length === 0) return [];
  const variants: string[] = [];
  forEachMappedView(text, false, (view) => {
    variants.push(cpsToString(view.cps));
    return false;
  });
  return variants;
}

// ---------------------------------------------------------------------------
// O(N) DFA Aho-Corasick explicit secret matcher
// ---------------------------------------------------------------------------

interface AhoNode {
  readonly ascii: Int32Array;
  next: Map<number, number> | null;
  fail: number;
  maxMatchLen: number;
  readonly depth: number;
  isTerminal: boolean;
}

function createAhoNode(depth: number): AhoNode {
  const ascii = new Int32Array(128);
  ascii.fill(-1);
  return { ascii, next: null, fail: 0, maxMatchLen: 0, depth, isTerminal: false };
}

class AhoCorasickMatcher {
  private readonly nodes: AhoNode[] = [createAhoNode(0)];
  private readonly leadChars = new Set<number>();

  constructor(patterns: readonly (readonly number[])[]) {
    for (const pattern of patterns) {
      if (pattern.length === 0) continue;
      this.leadChars.add(pattern[0]!);
      let state = 0;
      for (let i = 0; i < pattern.length; i += 1) {
        const cp = pattern[i]!;
        const node = this.nodes[state]!;
        let nxt: number;
        if (cp < 128) {
          nxt = node.ascii[cp]!;
          if (nxt === -1) {
            nxt = this.nodes.length;
            node.ascii[cp] = nxt;
            this.nodes.push(createAhoNode(i + 1));
          }
        } else {
          if (node.next === null) node.next = new Map();
          const existing = node.next.get(cp);
          if (existing === undefined) {
            nxt = this.nodes.length;
            node.next.set(cp, nxt);
            this.nodes.push(createAhoNode(i + 1));
          } else {
            nxt = existing;
          }
        }
        state = nxt;
      }
      const endNode = this.nodes[state]!;
      endNode.isTerminal = true;
      if (pattern.length > endNode.maxMatchLen) {
        endNode.maxMatchLen = pattern.length;
      }
    }

    const queue: number[] = [];
    const root = this.nodes[0]!;
    for (let c = 0; c < 128; c += 1) {
      const child = root.ascii[c]!;
      if (child !== -1) {
        this.nodes[child]!.fail = 0;
        queue.push(child);
      } else {
        root.ascii[c] = 0;
      }
    }
    if (root.next !== null) {
      for (const child of root.next.values()) {
        this.nodes[child]!.fail = 0;
        queue.push(child);
      }
    }

    let head = 0;
    while (head < queue.length) {
      const current = queue[head]!;
      head += 1;
      const curNode = this.nodes[current]!;
      const failNode = this.nodes[curNode.fail]!;

      for (let c = 0; c < 128; c += 1) {
        const child = curNode.ascii[c]!;
        if (child !== -1) {
          const failTarget = failNode.ascii[c]!;
          const childNode = this.nodes[child]!;
          childNode.fail = failTarget;
          const failMatchLen = this.nodes[failTarget]!.maxMatchLen;
          if (failMatchLen > childNode.maxMatchLen) {
            childNode.maxMatchLen = failMatchLen;
          }
          queue.push(child);
        } else {
          curNode.ascii[c] = failNode.ascii[c]!;
        }
      }

      if (curNode.next !== null) {
        for (const [cp, child] of curNode.next.entries()) {
          let f = curNode.fail;
          while (f !== 0 && (this.nodes[f]!.next === null || !this.nodes[f]!.next!.has(cp))) {
            f = this.nodes[f]!.fail;
          }
          const failTarget = this.nodes[f]!.next?.get(cp) ?? 0;
          const childNode = this.nodes[child]!;
          childNode.fail = failTarget;
          const failMatchLen = this.nodes[failTarget]!.maxMatchLen;
          if (failMatchLen > childNode.maxMatchLen) {
            childNode.maxMatchLen = failMatchLen;
          }
          queue.push(child);
        }
      }
    }
  }

  hasLeadChar(c0: number): boolean {
    return this.leadChars.has(c0);
  }

  /**
   * Walks ONLY direct trie `goto` edges from root (never failure links) across
   * `buf[0..len-1]`, returning `true` iff a pattern terminates or survives all
   * `TOKEN_LEAD_LOOKAHEAD + 1` code points along a live trie branch.
   */
  matchesDirectPrefix(buf: ArrayLike<number>, len: number): boolean {
    const nodes = this.nodes;
    if (nodes.length <= 1 || len <= 0) return false;
    let state = 0;
    for (let k = 0; k < len; k += 1) {
      const cp = buf[k]!;
      const node = nodes[state]!;
      const nxt = cp < 128 ? node.ascii[cp]! : (node.next?.get(cp) ?? 0);
      if (nxt === 0 || nodes[nxt]!.depth !== k + 1) return false;
      state = nxt;
      if (nodes[state]!.isTerminal) return true;
    }
    return len > TOKEN_LEAD_LOOKAHEAD;
  }

  collectSpans(view: MappedView, outSpans: Span[]): void {
    const nodes = this.nodes;
    if (nodes.length <= 1) return;
    const s = view.cps;
    const os = view.origStarts;
    const oe = view.origEnds;
    const n = s.length;
    let state = 0;
    for (let i = 0; i < n; i += 1) {
      const cp = s[i]!;
      if (cp < 128) {
        state = nodes[state]!.ascii[cp]!;
      } else {
        while (state !== 0 && (nodes[state]!.next === null || !nodes[state]!.next!.has(cp))) {
          state = nodes[state]!.fail;
        }
        state = nodes[state]!.next?.get(cp) ?? 0;
      }
      const matchLen = nodes[state]!.maxMatchLen;
      if (matchLen > 0) {
        const startIdx = i - matchLen + 1;
        outSpans.push({ start: os[startIdx]!, end: oe[i]! });
      }
    }
  }
}

function safePercentEncodeAll(value: string): string | null {
  if (containsLoneSurrogate(value)) return null;
  try {
    return encodeURIComponent(value).replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    return null;
  }
}

function stripSpliceControlsOnlyString(s: string): string {
  const out: string[] = [];
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (
      (c >= 0xd800 && c <= 0xdfff && isLoneSurrogateAt(s, i)) ||
      c === 0x7f ||
      (c >= 0x80 && c <= 0x9f) ||
      (c <= 0x1f && c !== 0x0a && c !== 0x0d && c !== 0x09)
    ) {
      continue;
    }
    out.push(s[i]!);
  }
  return out.join("");
}

function stringToCodePoints(str: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < str.length; ) {
    const cu = str.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < str.length) {
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        out.push(0x10000 + ((cu - 0xd800) << 10) + (lo - 0xdc00));
        i += 2;
        continue;
      }
    }
    out.push(cu);
    i += 1;
  }
  return out;
}

function expandExplicitSecrets(
  secrets: readonly (string | null | undefined)[] | undefined,
): number[][] {
  if (!secrets || secrets.length === 0) return [];
  const variants = new Set<string>();

  const add = (candidate: string | null | undefined): void => {
    if (!candidate || candidate.length < MIN_EXPLICIT_SECRET_LENGTH) return;
    if (candidate.trim().length === 0) return;
    if (REDACTED_UPPER.includes(candidate.toUpperCase())) return;
    variants.add(candidate);
  };

  const expandOne = (base: string): void => {
    if (
      base.length < MIN_EXPLICIT_SECRET_LENGTH ||
      base.trim().length === 0 ||
      REDACTED_UPPER.includes(base.toUpperCase())
    ) {
      return;
    }
    add(base);
    if (!containsLoneSurrogate(base)) {
      try {
        const jsonEscaped = JSON.stringify(base).slice(1, -1);
        add(jsonEscaped);
        if (jsonEscaped.includes("/")) {
          add(jsonEscaped.replaceAll("/", "\\/"));
        }
      } catch {
        // Ignore unserializable strings
      }
    }
    if (base.includes("/")) {
      add(base.replaceAll("/", "\\/"));
    }
    const pct = safePercentEncodeAll(base);
    if (pct !== null) {
      add(pct);
      add(toAsciiLowerCase(pct));
      const dblPct = safePercentEncodeAll(pct);
      if (dblPct !== null) add(dblPct);
    }
  };

  const expandWithTrim = (candidate: string): void => {
    expandOne(candidate);
    const trimmed = candidate.trim();
    if (trimmed !== candidate) expandOne(trimmed);
  };

  for (const item of secrets) {
    if (typeof item !== "string" || item.length === 0) continue;
    expandWithTrim(item);

    if (item.includes("\r") || item.includes("\n")) {
      const lf = item.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      if (lf !== item) expandWithTrim(lf);
      const crlf = lf.replace(/\n/g, "\r\n");
      if (crlf !== item && crlf !== lf) expandWithTrim(crlf);
      const cr = lf.replace(/\n/g, "\r");
      if (cr !== item && cr !== lf) expandWithTrim(cr);
      const oneSpace = lf.replace(/\n/g, " ");
      expandWithTrim(oneSpace);
      const twoSpace = lf.replace(/\n/g, "  ");
      expandWithTrim(twoSpace);
      const scrubbedLf = scrubControlChars(lf);
      if (scrubbedLf !== lf) expandWithTrim(scrubbedLf);
    }

    if (containsControlChar(item) || containsLoneSurrogate(item)) {
      const scrubbed = scrubControlChars(item);
      if (scrubbed.length > 0 && scrubbed !== item) {
        expandWithTrim(scrubbed);
      }
      const ctrlOnly = stripSpliceControlsOnlyString(item);
      if (ctrlOnly.length > 0 && ctrlOnly !== item) {
        expandWithTrim(ctrlOnly);
      }
    }
  }

  return [...variants].map(stringToCodePoints);
}

// ---------------------------------------------------------------------------
// Auth scheme, scoped quote-stack, v1 hex, and credential prefix span scanners
// ---------------------------------------------------------------------------

function isRedactedPlaceholderToken(
  cps: ArrayLike<number>,
  start: number,
  end: number,
): boolean {
  const len = end - start;
  if (len === REDACTED_CPS.length && startsWithCps(cps, start, REDACTED_CPS)) {
    return true;
  }
  if (
    len === REDACTED_CPS.length + 1 &&
    cps[end - 1] === 0x2e &&
    startsWithCps(cps, start, REDACTED_CPS)
  ) {
    return true;
  }
  return false;
}

function isAuthProseWord(cps: ArrayLike<number>, start: number, end: number): boolean {
  if (end <= start) return false;
  let allLower = true;
  let allUpper = true;
  let titleCase = isAsciiUpper(cps[start]!);
  for (let i = start; i < end; i += 1) {
    const r = cps[i]!;
    if (!isAsciiAlpha(r)) return false;
    if (isAsciiUpper(r)) {
      allLower = false;
      if (i > start) titleCase = false;
    } else {
      allUpper = false;
    }
  }
  if (!(allLower || allUpper || titleCase)) return false;
  return AUTH_PROSE_STOPWORDS.has(cpsToAsciiLowerString(cps, start, end));
}

function looksLikeBearerToken(cps: ArrayLike<number>, start: number, end: number): boolean {
  const len = end - start;
  if (
    len < 4 ||
    isRedactedPlaceholderToken(cps, start, end) ||
    isAuthProseWord(cps, start, end)
  ) {
    return false;
  }
  if (len >= 6) return true;
  for (let i = start; i < end; i += 1) {
    if (!isAsciiLower(cps[i]!)) return true;
  }
  return false;
}

function looksLikeBasicToken(cps: ArrayLike<number>, start: number, end: number): boolean {
  const len = end - start;
  if (
    len < 4 ||
    isRedactedPlaceholderToken(cps, start, end) ||
    isAuthProseWord(cps, start, end)
  ) {
    return false;
  }
  let hasUpper = false;
  let hasLower = false;
  let hasSpecial = false;
  for (let i = start; i < end; i += 1) {
    const c = cps[i]!;
    if (isAsciiUpper(c)) hasUpper = true;
    else if (isAsciiLower(c)) hasLower = true;
    else if (
      isAsciiDigit(c) ||
      c === 0x2b ||
      c === 0x2f ||
      c === 0x3d ||
      c === 0x3a ||
      c === 0x2d ||
      c === 0x5f
    ) {
      hasSpecial = true;
    } else {
      return false;
    }
  }
  if (len >= 8) return true;
  return (hasUpper && hasLower) || hasSpecial;
}

type AuthSchemeKind = "bearer" | "basic" | "token" | "hmac";

function matchAuthSchemeAt(
  cps: ArrayLike<number>,
  offset: number,
): { readonly scheme: AuthSchemeKind; readonly len: number } | null {
  const c0 = cps[offset];
  if (c0 === 0x62 || c0 === 0x42) {
    if (startsWithAsciiCiCps(cps, offset, "bearer")) return { scheme: "bearer", len: 6 };
    if (startsWithAsciiCiCps(cps, offset, "basic")) return { scheme: "basic", len: 5 };
    return null;
  }
  if (c0 === 0x74 || c0 === 0x54) {
    if (startsWithAsciiCiCps(cps, offset, "token")) return { scheme: "token", len: 5 };
    return null;
  }
  if (c0 === 0x68 || c0 === 0x48) {
    if (startsWithAsciiCiCps(cps, offset, "hmac-sha256")) return { scheme: "hmac", len: 11 };
    return null;
  }
  return null;
}

function isAdjacentAuthScheme(cps: ArrayLike<number>, pos: number): boolean {
  const matched = matchAuthSchemeAt(cps, pos);
  if (matched === null) return false;
  const after = pos + matched.len;
  if (after >= cps.length) return true;
  const ch = cps[after]!;
  return isAuthSeparator(ch) || ch === 0x3a || ch === 0x3d || !isCredentialBodyCode(ch);
}

function isHighEntropyCsiSplitTail(cps: ArrayLike<number>, start: number, end: number): boolean {
  const len = end - start;
  if (
    len < 4 ||
    isRedactedPlaceholderToken(cps, start, end) ||
    isAuthProseWord(cps, start, end)
  ) {
    return false;
  }
  let hasDigit = false;
  let hasUpper = false;
  let hasLower = false;
  let hasTokenPunct = false;
  let upperCount = 0;
  for (let k = start; k < end; k += 1) {
    const c = cps[k]!;
    if (isAsciiDigit(c)) hasDigit = true;
    else if (isAsciiUpper(c)) {
      hasUpper = true;
      upperCount += 1;
    } else if (isAsciiLower(c)) hasLower = true;
    else if (
      c === 0x5f || // _
      c === 0x2d || // -
      c === 0x2e || // .
      c === 0x2f || // /
      c === 0x2b || // +
      c === 0x3a || // :
      c === 0x3d // =
    ) {
      hasTokenPunct = true;
    }
  }
  if (hasDigit || hasTokenPunct) return true;
  if (hasUpper && !hasLower && len >= 6) return true;
  const isTitleCase = hasUpper && hasLower && upperCount === 1 && isAsciiUpper(cps[start]!);
  return hasUpper && hasLower && !isTitleCase;
}

function isEnglishContractionAt(s: ArrayLike<number>, idx: number): boolean {
  const n = s.length;
  if (idx <= 0 || idx + 1 >= n || s[idx] !== 0x27 || !isAsciiAlpha(s[idx - 1]!)) {
    return false;
  }

  let wordStart = idx - 1;
  while (wordStart > 0 && isAsciiAlpha(s[wordStart - 1]!)) {
    wordStart -= 1;
  }
  const wordLen = idx - wordStart;

  if (wordLen === 1 && (s[wordStart] === 0x6f || s[wordStart] === 0x4f)) {
    if (wordStart === 0 || !isAsciiAlnum(s[wordStart - 1]!)) {
      if (idx + 5 < n && (idx + 6 >= n || !isAsciiAlnum(s[idx + 6]!))) {
        const tail = cpsToString(s, idx + 1, idx + 6);
        if (tail === "clock" || (s[wordStart] === 0x4f && tail === "CLOCK")) {
          return true;
        }
      }
    }
  }

  if (wordLen === 1 && (s[wordStart] === 0x49 || s[wordStart] === 0x69)) {
    if (wordStart === 0 || !isAsciiAlnum(s[wordStart - 1]!)) {
      const upperPrefix = s[wordStart] === 0x49;
      const c1 = s[idx + 1]!;
      if (idx + 2 >= n || !isAsciiAlnum(s[idx + 2]!)) {
        if (c1 === 0x6d || c1 === 0x64 || (upperPrefix && (c1 === 0x4d || c1 === 0x44))) {
          return true;
        }
      }
      if (idx + 2 < n && (idx + 3 >= n || !isAsciiAlnum(s[idx + 3]!))) {
        const c2 = s[idx + 2]!;
        if ((c1 === 0x76 && c2 === 0x65) || (c1 === 0x6c && c2 === 0x6c)) {
          return true;
        }
        if (
          upperPrefix &&
          ((c1 === 0x56 && c2 === 0x45) || (c1 === 0x4c && c2 === 0x4c))
        ) {
          return true;
        }
      }
    }
    return false;
  }

  if (wordLen < 2) return false;
  let prevAllUpper = true;
  for (let k = wordStart; k < idx; k += 1) {
    if (!isAsciiUpper(s[k]!)) {
      prevAllUpper = false;
      break;
    }
  }
  const c1 = s[idx + 1]!;
  if (idx + 2 >= n || !isAsciiAlnum(s[idx + 2]!)) {
    if (c1 === 0x73 || c1 === 0x74 || c1 === 0x6d || c1 === 0x64) return true;
    if (c1 === 0x53 || c1 === 0x54 || c1 === 0x4d || c1 === 0x44) return prevAllUpper;
    return false;
  }
  if (idx + 2 < n && (idx + 3 >= n || !isAsciiAlnum(s[idx + 3]!))) {
    const c2 = s[idx + 2]!;
    if (
      (c1 === 0x72 && c2 === 0x65) ||
      (c1 === 0x76 && c2 === 0x65) ||
      (c1 === 0x6c && c2 === 0x6c)
    ) {
      return true;
    }
    if (
      prevAllUpper &&
      ((c1 === 0x52 && c2 === 0x45) ||
        (c1 === 0x56 && c2 === 0x45) ||
        (c1 === 0x4c && c2 === 0x4c))
    ) {
      return true;
    }
  }
  return false;
}

function isEnglishPluralPossessiveAt(s: ArrayLike<number>, idx: number): boolean {
  return (
    idx >= 2 &&
    s[idx] === 0x27 &&
    (s[idx - 1] === 0x73 || s[idx - 1] === 0x53) &&
    isAsciiAlpha(s[idx - 2]!) &&
    (idx + 1 >= s.length || !isAsciiAlnum(s[idx + 1]!))
  );
}

function escapedBackslashLevel(oddK: number): number {
  let x = (oddK + 1) >>> 0;
  if (x === 0) return 32;
  let zeros = 0;
  while ((x & 1) === 0) {
    x >>>= 1;
    zeros += 1;
  }
  return zeros;
}

const AUTH_LEAD_TABLE = (() => {
  const tbl = new Uint8Array(128);
  for (const ch of ["h", "H", "b", "B", "t", "T"]) {
    tbl[ch.charCodeAt(0)] = 1;
  }
  return tbl;
})();

const QUOTE_SPECIAL_TABLE = (() => {
  const tbl = new Uint8Array(128);
  tbl[0x0a] = 1;
  tbl[0x0d] = 1;
  tbl[0x22] = 1;
  tbl[0x27] = 1;
  tbl[0x5c] = 1;
  return tbl;
})();

function isChallengeParamNameCps(cps: ArrayLike<number>, start: number, end: number): boolean {
  const len = end - start;
  switch (len) {
    case 5:
      return (
        startsWithAsciiCiCps(cps, start, "realm") ||
        startsWithAsciiCiCps(cps, start, "error") ||
        startsWithAsciiCiCps(cps, start, "scope")
      );
    case 7:
      return startsWithAsciiCiCps(cps, start, "charset");
    case 9:
      return startsWithAsciiCiCps(cps, start, "error_uri");
    case 17:
      return startsWithAsciiCiCps(cps, start, "error_description");
    default:
      return false;
  }
}

const enum QuoteKind {
  Raw = 0,
  Decoded = 1,
  Escaped = 2,
}

class QuoteTracker {
  private readonly cps: ArrayLike<number>;
  private readonly origStarts: ArrayLike<number>;
  private readonly origEnds: ArrayLike<number>;
  private readonly bsLevel: ArrayLike<number>;
  private pos = 0;
  // Packed SMI frames: quote | (kind << 8) | (level << 12) for zero-allocation toggling.
  private readonly stack: number[] = [];

  constructor(view: MappedView) {
    this.cps = view.cps;
    this.origStarts = view.origStarts;
    this.origEnds = view.origEnds;
    this.bsLevel = view.bsLevel;
  }

  isOpen(quote: number, kind: QuoteKind, level: number): boolean {
    const packed = quote | (kind << 8) | (level << 12);
    const st = this.stack;
    for (let i = 0; i < st.length; i += 1) {
      if (st[i] === packed) return true;
    }
    return false;
  }

  private toggle(quote: number, kind: QuoteKind, level: number): void {
    const packed = quote | (kind << 8) | (level << 12);
    const st = this.stack;
    for (let i = st.length - 1; i >= 0; i -= 1) {
      if (st[i] === packed) {
        st.length = i;
        return;
      }
    }
    st.push(packed);
  }

  private stepOnce(): void {
    const s = this.cps;
    const os = this.origStarts;
    const oe = this.origEnds;
    const lvl = this.bsLevel;
    const n = s.length;
    const c = s[this.pos]!;
    if (c < 128 && QUOTE_SPECIAL_TABLE[c] === 0) {
      this.pos += 1;
      return;
    }
    if (c === 0x0a || c === 0x0d) {
      if (oe[this.pos]! - os[this.pos]! === 1) {
        this.stack.length = 0;
      }
      this.pos += 1;
      return;
    }
    if (c === 0x5c) {
      const bsStart = this.pos;
      while (this.pos < n && s[this.pos] === 0x5c) this.pos += 1;
      const k = this.pos - bsStart;
      if (k % 2 === 1 && this.pos < n) {
        const escapedChar = s[this.pos]!;
        if (escapedChar === 0x22 || escapedChar === 0x27) {
          const escLvl = escapedBackslashLevel(k);
          if (escapedChar === 0x27 && isEnglishContractionAt(s, this.pos)) {
            this.pos += 1;
            return;
          }
          if (
            escapedChar === 0x27 &&
            !this.isOpen(0x27, QuoteKind.Escaped, escLvl) &&
            isEnglishPluralPossessiveAt(s, this.pos)
          ) {
            this.pos += 1;
            return;
          }
          this.toggle(escapedChar, QuoteKind.Escaped, escLvl);
        }
        this.pos += 1;
      }
      return;
    }
    if (c === 0x22 || c === 0x27) {
      const dl = lvl[this.pos]!;
      const kind = dl > 0 ? QuoteKind.Decoded : QuoteKind.Raw;
      if (c === 0x27 && isEnglishContractionAt(s, this.pos)) {
        this.pos += 1;
        return;
      }
      if (
        c === 0x27 &&
        !this.isOpen(0x27, kind, dl) &&
        isEnglishPluralPossessiveAt(s, this.pos)
      ) {
        this.pos += 1;
        return;
      }
      this.toggle(c, kind, dl);
    }
    this.pos += 1;
  }

  advanceTo(target: number): void {
    const s = this.cps;
    const lvl = this.bsLevel;
    const st = this.stack;
    const n = s.length;
    const limit = Math.min(target, n);
    let pos = this.pos;

    while (pos < limit) {
      const c = s[pos]!;
      if (c < 128 && QUOTE_SPECIAL_TABLE[c] === 0) {
        pos += 1;
        continue;
      }
      if (c === 0x22 && lvl[pos] === 0) {
        const len = st.length;
        if (len > 0 && st[len - 1] === 0x22) {
          st.length = len - 1;
        } else {
          let found = -1;
          for (let k = len - 1; k >= 0; k -= 1) {
            if (st[k] === 0x22) {
              found = k;
              break;
            }
          }
          if (found >= 0) st.length = found;
          else st.push(0x22);
        }
        pos += 1;
        continue;
      }
      this.pos = pos;
      this.stepOnce();
      pos = this.pos;
    }
    this.pos = pos;
  }

  fillRawOpenMask(mask: Uint8Array): void {
    const s = this.cps;
    const n = s.length;
    let curBits = 0;
    let pos = this.pos;
    mask[0] = 0;
    while (pos < n) {
      const c = s[pos]!;
      if (c < 128 && QUOTE_SPECIAL_TABLE[c] === 0) {
        pos += 1;
        mask[pos] = curBits;
        continue;
      }
      const beforePos = pos;
      this.pos = pos;
      this.stepOnce();
      pos = this.pos;
      curBits =
        (this.isOpen(0x22, QuoteKind.Raw, 0) ? 1 : 0) |
        (this.isOpen(0x27, QuoteKind.Raw, 0) ? 2 : 0);
      for (let t = beforePos + 1; t <= pos; t += 1) {
        mask[t] = curBits;
      }
    }
    this.pos = pos;
  }
}

/**
 * Lazily-built O(N)-once quote-state index over `rawView`, reused across ALL
 * streamed views with monotonic galloping lookup per quoted RFC 9110 challenge check.
 */
class RawQuoteStateIndex {
  private readonly origStarts: ArrayLike<number>;
  private readonly mask: Uint8Array;
  private readonly len: number;

  constructor(rawView: MappedView) {
    const len = rawView.cps.length;
    this.origStarts = rawView.origStarts;
    this.len = len;
    const mask = new Uint8Array(len + 1);
    const qt = new QuoteTracker(rawView);
    qt.fillRawOpenMask(mask);
    this.mask = mask;
  }

  findRawIdx(origPos: number, startHint: number): number {
    const os = this.origStarts;
    const len = this.len;
    let lo = startHint < len ? startHint : len;
    if (lo < len && os[lo]! < origPos) {
      let step = 1;
      while (lo + step < len && os[lo + step]! < origPos) {
        lo += step;
        step <<= 1;
      }
      let hi = lo + step < len ? lo + step : len;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (os[mid]! < origPos) lo = mid + 1;
        else hi = mid;
      }
    }
    return lo;
  }

  isRawQuoteOpenAtIdx(rawIdx: number, quote: number): boolean {
    const bit = quote === 0x22 ? 1 : quote === 0x27 ? 2 : 0;
    return (this.mask[rawIdx]! & bit) !== 0;
  }
}

function isRfc9110ChallengeParamAt(
  view: MappedView,
  schemeViewIdx: number,
  isRawQuoteOpenAt: (origPos: number, quote: number) => boolean,
  advanceViewQuotesTo: (viewIdx: number) => QuoteTracker,
  tokStart: number,
  coreEnd: number,
): boolean {
  const s = view.cps;
  const lvl = view.bsLevel;
  const n = s.length;

  const limit = Math.min(coreEnd, tokStart + MAX_CHALLENGE_PARAM_LEN + 1);
  let eqIdx = -1;
  for (let k = tokStart; k < limit; k += 1) {
    if (s[k] === 0x3d) {
      eqIdx = k;
      break;
    }
  }
  if (eqIdx <= tokStart) return false;
  if (eqIdx + 1 < n && s[eqIdx + 1] === 0x3d) return false;

  if (!isChallengeParamNameCps(s, tokStart, eqIdx)) return false;

  if (eqIdx + 1 < coreEnd) {
    return isStrictUnquotedChallengeValue(s, eqIdx + 1, coreEnd);
  }

  if (coreEnd >= n) return false;

  let q = 0;
  let escLvl = 0;
  let decLvl = 0;
  let valStart = -1;

  const ch = s[coreEnd]!;
  if (ch === 0x5c) {
    let bsEnd = coreEnd;
    while (bsEnd < n && s[bsEnd] === 0x5c) bsEnd += 1;
    const k = bsEnd - coreEnd;
    if (k % 2 === 1 && bsEnd < n && (s[bsEnd] === 0x22 || s[bsEnd] === 0x27)) {
      q = s[bsEnd]!;
      escLvl = escapedBackslashLevel(k);
      valStart = bsEnd + 1;
    } else {
      return false;
    }
  } else if (ch === 0x22 || ch === 0x27) {
    q = ch;
    const dl = lvl[coreEnd]!;
    if (dl > 0) {
      decLvl = dl;
      valStart = coreEnd + 1;
    } else {
      const origPos = view.origStarts[schemeViewIdx]!;
      if (
        isRawQuoteOpenAt(origPos, q) ||
        advanceViewQuotesTo(schemeViewIdx).isOpen(q, QuoteKind.Raw, 0)
      ) {
        return false;
      }
      valStart = coreEnd + 1;
    }
  } else {
    return false;
  }

  if (escLvl > 0 && advanceViewQuotesTo(schemeViewIdx).isOpen(q, QuoteKind.Escaped, escLvl)) {
    return false;
  }
  if (decLvl > 0 && advanceViewQuotesTo(schemeViewIdx).isOpen(q, QuoteKind.Decoded, decLvl)) {
    return false;
  }

  if (valStart >= n || isChallengeValueBadStart(s[valStart]!)) return false;

  const scanLimit = Math.min(n, valStart + MAX_CHALLENGE_VALUE_LEN);
  let foundClose = -1;
  let afterClose = -1;

  for (let p = valStart; p < scanLimit; ) {
    const c = s[p]!;
    if (
      c <= 0x1f ||
      c >= 0x7f ||
      c === 0x7b ||
      c === 0x7d ||
      c === 0x5b ||
      c === 0x5d
    ) {
      return false;
    }
    if (escLvl > 0) {
      if (c === q) return false;
      if (c === 0x5c) {
        let bsEnd = p;
        while (bsEnd < n && s[bsEnd] === 0x5c) bsEnd += 1;
        const k = bsEnd - p;
        if (bsEnd < n && s[bsEnd] === q) {
          if (k % 2 === 0) return false;
          const cLvl = escapedBackslashLevel(k);
          if (cLvl === escLvl) {
            foundClose = p;
            afterClose = bsEnd + 1;
            break;
          }
          if (cLvl < escLvl) return false;
          p = bsEnd + 1;
          continue;
        }
        p = bsEnd;
        if (k % 2 === 1 && p < n) p += 1;
        continue;
      }
    } else if (decLvl > 0) {
      if (c === q) {
        const curLvl = lvl[p]!;
        if (curLvl === decLvl) {
          foundClose = p;
          afterClose = p + 1;
          break;
        }
        if (curLvl < decLvl) return false;
      }
    } else {
      if (c === 0x5c) {
        if (p + 1 < n) {
          p += 2;
          continue;
        }
        return false;
      }
      if (c === q && lvl[p] === 0) {
        foundClose = p;
        afterClose = p + 1;
        break;
      }
    }
    p += 1;
  }

  if (foundClose <= valStart) return false;
  if (afterClose < n && !isChallengeAfterCloseOk(s[afterClose]!)) {
    if (!((escLvl > 0 || decLvl > 0) && s[afterClose] === 0x5c)) {
      return false;
    }
  }
  return true;
}

function collectAuthSchemeSpans(
  rawView: MappedView,
  view: MappedView,
  getRawQuoteIndex: (rv: MappedView) => RawQuoteStateIndex,
  outSpans: Span[],
): void {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const lvl = view.bsLevel;
  const n = s.length;

  let viewQT: QuoteTracker | null = null;
  let rawIdxHint = 0;
  let cachedRawIdxObj: RawQuoteStateIndex | null = null;
  const isRawQuoteOpenAt = (origPos: number, quote: number): boolean => {
    if (cachedRawIdxObj === null) cachedRawIdxObj = getRawQuoteIndex(rawView);
    rawIdxHint = cachedRawIdxObj.findRawIdx(origPos, rawIdxHint);
    return cachedRawIdxObj.isRawQuoteOpenAtIdx(rawIdxHint, quote);
  };
  const advanceViewQuotesTo = (viewIdx: number): QuoteTracker => {
    if (viewQT === null) viewQT = new QuoteTracker(view);
    viewQT.advanceTo(viewIdx);
    return viewQT;
  };

  let cachedRunStart = -1;
  let cachedRunEnd = -1;
  let cachedCoreEnd = -1;
  let cachedBasicFirstBad = -2;

  for (let i = 0; i < n; ) {
    const c0 = s[i]!;
    if (c0 >= 128 || AUTH_LEAD_TABLE[c0] === 0) {
      i += 1;
      continue;
    }
    if (i > 0 && os[i] === oe[i - 1] && (isAsciiAlnum(s[i - 1]!) || s[i - 1] === 0x5f)) {
      i += 1;
      continue;
    }

    const matched = matchAuthSchemeAt(s, i);
    if (matched === null) {
      i += 1;
      continue;
    }

    const wsStart = i + matched.len;
    let wsEnd = wsStart;
    let sawColonOrEq = false;
    while (wsEnd < n && (isAuthSeparator(s[wsEnd]!) || s[wsEnd] === 0x3a || s[wsEnd] === 0x3d)) {
      if (s[wsEnd] === 0x3a || s[wsEnd] === 0x3d) sawColonOrEq = true;
      wsEnd += 1;
    }
    if (wsEnd === wsStart || wsEnd >= n) {
      i = wsEnd > i + 1 ? wsEnd : i + 1;
      continue;
    }

    // Handle wrapped repeated schemes like `Bearer "Bearer" REALTOKEN99`, `Bearer 'Bearer' REALTOKEN99`,
    // `Bearer \"Bearer\" REALTOKEN99`, and `Bearer (Bearer) REALTOKEN99`.
    if (s[wsEnd] === 0x22 || s[wsEnd] === 0x27 || s[wsEnd] === 0x28) {
      const wrapOpen = s[wsEnd]!;
      const wrapClose = wrapOpen === 0x28 ? 0x29 : wrapOpen;
      const innerMatch = matchAuthSchemeAt(s, wsEnd + 1);
      if (innerMatch !== null) {
        const closeIdx = wsEnd + 1 + innerMatch.len;
        if (closeIdx < n && s[closeIdx] === wrapClose) {
          let afterWrap = closeIdx + 1;
          while (
            afterWrap < n &&
            (isAuthSeparator(s[afterWrap]!) || s[afterWrap] === 0x3a || s[afterWrap] === 0x3d)
          ) {
            if (s[afterWrap] === 0x3a || s[afterWrap] === 0x3d) sawColonOrEq = true;
            afterWrap += 1;
          }
          if (afterWrap > closeIdx + 1 && afterWrap < n) {
            wsEnd = afterWrap;
          }
        }
      }
    }

    const quoteChar = s[wsEnd] === 0x22 || s[wsEnd] === 0x27 ? s[wsEnd]! : 0;
    const quoteLvl = quoteChar !== 0 ? lvl[wsEnd]! : 0;
    let quoted =
      quoteChar !== 0 &&
      (quoteLvl === 0 || !advanceViewQuotesTo(i).isOpen(quoteChar, QuoteKind.Decoded, quoteLvl));

    // When an odd prior escaped quote opened Decoded quote tracking on the same line, still recognize
    // a genuinely paired quoted credential (`Bearer \"REALTOKEN99\"`) if a matching closing quote
    // at the same `quoteLvl` terminates the token.
    if (!quoted && quoteChar !== 0 && quoteLvl > 0) {
      let probe = wsEnd + 1;
      while (probe < n && (s[probe] === 0x20 || s[probe] === 0x09)) probe += 1;
      const pStart = probe;
      while (probe < n) {
        if (s[probe] === quoteChar && lvl[probe] === quoteLvl) break;
        if (isCredentialBodyCode(s[probe]!)) probe += 1;
        else if (s[probe] === 0x5c && probe + 1 < n && s[probe + 1] === 0x2f) probe += 2;
        else break;
      }
      if (probe > pStart && probe < n && s[probe] === quoteChar && lvl[probe] === quoteLvl) {
        quoted = true;
      }
    }

    let innerStart = quoted ? wsEnd + 1 : wsEnd;
    if (quoted) {
      while (innerStart < n && (s[innerStart] === 0x20 || s[innerStart] === 0x09)) {
        innerStart += 1;
      }
    }
    if (innerStart >= n) {
      i = wsEnd > i + 1 ? wsEnd : i + 1;
      continue;
    }

    if (isAdjacentAuthScheme(s, innerStart)) {
      i = innerStart;
      continue;
    }

    let tokEnd: number;
    let coreEnd: number;
    if (!quoted && cachedRunStart <= innerStart && innerStart < cachedRunEnd) {
      tokEnd = cachedRunEnd;
      coreEnd = cachedCoreEnd;
    } else {
      tokEnd = innerStart;
      while (tokEnd < n) {
        if (quoted && s[tokEnd] === quoteChar) {
          if (lvl[tokEnd] === quoteLvl || (quoteLvl > 0 && lvl[tokEnd] === 0)) {
            break;
          }
          // Embedded escaped/decoded quote (\", \u0022, \x22, %22) inside outer quoted credential.
          tokEnd += 1;
          continue;
        }
        if (startsWithCps(s, tokEnd, REDACTED_CPS)) {
          tokEnd += REDACTED_CPS.length;
        } else if (isCredentialBodyCode(s[tokEnd]!)) {
          tokEnd += 1;
        } else if (s[tokEnd] === 0x5c && tokEnd + 1 < n && s[tokEnd + 1] === 0x2f) {
          tokEnd += 2;
        } else {
          break;
        }
      }
      coreEnd = tokEnd;
      if (tokEnd === n || !isCredentialBodyCode(s[tokEnd]!)) {
        while (coreEnd > innerStart && s[coreEnd - 1] === 0x2e) {
          coreEnd -= 1;
        }
      }
      if (!quoted) {
        cachedRunStart = innerStart;
        cachedRunEnd = tokEnd;
        cachedCoreEnd = coreEnd;
        cachedBasicFirstBad = -2;
      }
    }

    if (coreEnd > innerStart) {
      if (!quoted && !sawColonOrEq && (matched.scheme === "basic" || matched.scheme === "bearer")) {
        if (
          isRfc9110ChallengeParamAt(
            view,
            i,
            isRawQuoteOpenAt,
            advanceViewQuotesTo,
            innerStart,
            coreEnd,
          )
        ) {
          i = wsEnd > i + 1 ? wsEnd : i + 1;
          continue;
        }
      }

      let shouldRedact = false;
      let redactEnd = coreEnd;
      if (matched.scheme === "basic") {
        let basicEnd: number;
        if (!quoted) {
          if (cachedBasicFirstBad === -1) {
            basicEnd = coreEnd;
          } else if (cachedBasicFirstBad >= innerStart) {
            basicEnd = cachedBasicFirstBad;
          } else {
            let idx = innerStart;
            while (idx < coreEnd && isBasicTokenCode(s[idx]!)) {
              idx += 1;
            }
            cachedBasicFirstBad = idx < coreEnd ? idx : -1;
            basicEnd = idx;
          }
        } else {
          let idx = innerStart;
          while (idx < coreEnd && isBasicTokenCode(s[idx]!)) {
            idx += 1;
          }
          basicEnd = idx;
        }
        redactEnd = basicEnd;
        shouldRedact = basicEnd > innerStart && looksLikeBasicToken(s, innerStart, basicEnd);
      } else if (matched.scheme === "hmac") {
        let hasColon = false;
        for (let idx = innerStart; idx < coreEnd; idx += 1) {
          if (s[idx] === 0x3a) {
            hasColon = true;
            break;
          }
        }
        shouldRedact =
          !isRedactedPlaceholderToken(s, innerStart, coreEnd) &&
          !isAuthProseWord(s, innerStart, coreEnd) &&
          (hasColon || coreEnd - innerStart >= 6);
      } else {
        shouldRedact = looksLikeBearerToken(s, innerStart, coreEnd);
      }

      if (shouldRedact) {
        // Extend across a stripped ANSI/control gap + space + high-entropy tail
        // (e.g. `Bearer ABCD1234\x1b[31m EFGH5678`) without eating normal trailing prose words.
        if (
          !quoted &&
          redactEnd === coreEnd &&
          tokEnd < n &&
          s[tokEnd] === 0x20 &&
          os[tokEnd]! > oe[tokEnd - 1]!
        ) {
          const tailStart = tokEnd + 1;
          let tailEnd = tailStart;
          while (tailEnd < n && isCredentialBodyCode(s[tailEnd]!)) {
            tailEnd += 1;
          }
          if (tailEnd > tailStart && isHighEntropyCsiSplitTail(s, tailStart, tailEnd)) {
            redactEnd = tailEnd;
            tokEnd = tailEnd;
          }
        }
        outSpans.push({ start: os[innerStart]!, end: oe[redactEnd - 1]! });
        if (matched.scheme === "basic" && redactEnd < coreEnd) {
          i = redactEnd;
        } else {
          i =
            quoted &&
            tokEnd < n &&
            s[tokEnd] === quoteChar &&
            (lvl[tokEnd] === quoteLvl || lvl[tokEnd] === 0)
              ? tokEnd + 1
              : tokEnd;
        }
        continue;
      }
    }

    i = quoted ? innerStart : wsEnd > i + 1 ? wsEnd : i + 1;
  }
}

function collectV1HexSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const n = s.length;
  if (n < 19) return;

  for (let i = 0; i <= n - 3; ) {
    const c0 = s[i]!;
    if ((c0 !== 0x76 && c0 !== 0x56) || s[i + 1] !== 0x31) {
      i += 1;
      continue;
    }
    if (i > 0 && os[i] === oe[i - 1] && isAsciiAlnum(s[i - 1]!)) {
      i += 1;
      continue;
    }
    let p = i + 2;
    if (i > 0 && (s[i - 1] === 0x22 || s[i - 1] === 0x27) && p < n && s[p] === s[i - 1]) {
      p += 1;
    }
    while (p < n && isV1Whitespace(s[p]!)) p += 1;
    if (p >= n || (s[p] !== 0x3d && s[p] !== 0x3a)) {
      i += 2;
      continue;
    }
    while (p < n && (s[p] === 0x3d || s[p] === 0x3a || isV1Whitespace(s[p]!))) {
      p += 1;
    }
    const quoted = p < n && (s[p] === 0x22 || s[p] === 0x27);
    const quoteChar = quoted ? s[p]! : 0;
    if (quoted) p += 1;

    const hexStart = p;
    while (p < n && isHexCode(s[p]!)) p += 1;
    const hexLen = p - hexStart;
    const rightOk = p === n || (quoted && s[p] === quoteChar) || !isAsciiAlnum(s[p]!);

    if (hexLen >= 64 || (hexLen >= 16 && rightOk)) {
      outSpans.push({ start: os[hexStart]!, end: oe[p - 1]! });
      i = quoted && p < n && s[p] === quoteChar ? p + 1 : p;
    } else if (quoted) {
      i = hexStart;
    } else if (p > i + 2) {
      i = p;
    } else {
      i += 2;
    }
  }
}

function matchCredentialPrefixAt(cps: ArrayLike<number>, offset: number): number {
  const c0 = cps[offset];
  if (c0 === 0x70 || c0 === 0x50) {
    if (
      startsWithAsciiCiCps(cps, offset, "pk_live_") ||
      startsWithAsciiCiCps(cps, offset, "pk_test_")
    ) {
      return 8;
    }
    return 0;
  }
  if (c0 === 0x72 || c0 === 0x52) {
    if (
      startsWithAsciiCiCps(cps, offset, "rk_live_") ||
      startsWithAsciiCiCps(cps, offset, "rk_test_") ||
      startsWithAsciiCiCps(cps, offset, "rs_live_") ||
      startsWithAsciiCiCps(cps, offset, "rs_test_")
    ) {
      return 8;
    }
    return 0;
  }
  if (c0 === 0x73 || c0 === 0x53) {
    if (
      startsWithAsciiCiCps(cps, offset, "sk_live_") ||
      startsWithAsciiCiCps(cps, offset, "sk_test_")
    ) {
      return 8;
    }
    return 0;
  }
  if (c0 === 0x77 || c0 === 0x57) {
    if (startsWithAsciiCiCps(cps, offset, "whsec_")) return 6;
    if (startsWithAsciiCiCps(cps, offset, "wgt_")) return 4;
    return 0;
  }
  return 0;
}

function collectCredentialPrefixSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const n = s.length;
  if (n < 5) return;

  for (let i = 0; i < n; ) {
    const c0 = s[i]!;
    if (
      c0 !== 0x70 &&
      c0 !== 0x50 &&
      c0 !== 0x72 &&
      c0 !== 0x52 &&
      c0 !== 0x73 &&
      c0 !== 0x53 &&
      c0 !== 0x77 &&
      c0 !== 0x57
    ) {
      i += 1;
      continue;
    }
    if (i > 0 && os[i] === oe[i - 1] && isAsciiAlnum(s[i - 1]!)) {
      i += 1;
      continue;
    }
    const prefLen = matchCredentialPrefixAt(s, i);
    if (prefLen === 0) {
      i += 1;
      continue;
    }

    const bodyStart = i + prefLen;
    let bodyEnd = bodyStart;
    while (bodyEnd < n) {
      const ch = s[bodyEnd]!;
      if (ch === 0x25) {
        if (isValidPercentCps(s, bodyEnd)) {
          const decByte = (hexValue(s[bodyEnd + 1]!) << 4) | hexValue(s[bodyEnd + 2]!);
          if (
            decByte <= 0x20 ||
            decByte === 0x7f ||
            (decByte < 0x80 && isCredentialDelimiter(decByte))
          ) {
            break;
          }
          bodyEnd += 3;
          continue;
        }
        bodyEnd += 1;
      } else if (isCredentialBodyCode(ch)) {
        bodyEnd += 1;
      } else if (ch === 0x5c && bodyEnd + 1 < n && s[bodyEnd + 1] === 0x2f) {
        bodyEnd += 2;
      } else {
        break;
      }
    }

    let coreEnd = bodyEnd;
    if (bodyEnd > bodyStart && (bodyEnd === n || !isCredentialBodyCode(s[bodyEnd]!))) {
      let trimmed = coreEnd;
      while (trimmed > bodyStart && s[trimmed - 1] === 0x2e) trimmed -= 1;
      if (trimmed > bodyStart) coreEnd = trimmed;
    }

    if (coreEnd > bodyStart) {
      let starsStart = coreEnd;
      while (starsStart > bodyStart && s[starsStart - 1] === 0x2a) starsStart -= 1;
      if (starsStart === bodyStart) {
        i = bodyEnd;
        continue;
      }
      outSpans.push({ start: os[i]!, end: oe[coreEnd - 1]! });
    }
    i = bodyEnd > bodyStart ? bodyEnd : bodyStart;
  }
}

function mergeSpans(spans: readonly Span[], textLen: number): Span[] {
  const valid: Span[] = [];
  for (const sp of spans) {
    if (sp.start >= 0 && sp.start < sp.end && sp.end <= textLen) {
      valid.push(sp);
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Span[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const cur = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (cur.start <= last.end) {
      if (cur.end > last.end) {
        merged[merged.length - 1] = { start: last.start, end: cur.end };
      }
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function applySpans(text: string, spans: readonly Span[]): string {
  const merged = mergeSpans(spans, text.length);
  if (merged.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const sp of merged) {
    if (sp.start > cursor) parts.push(text.slice(cursor, sp.start));
    parts.push(REDACTED);
    cursor = sp.end;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts.join("");
}

function collectSpansForView(
  view: MappedView,
  rawView: MappedView,
  explicitMatcher: AhoCorasickMatcher | null,
  getRawQuoteIndex: (rv: MappedView) => RawQuoteStateIndex,
  spans: Span[],
): void {
  explicitMatcher?.collectSpans(view, spans);
  if ((view.scanMask & SCAN_MASK_AUTH) !== 0) {
    collectAuthSchemeSpans(rawView, view, getRawQuoteIndex, spans);
  }
  if ((view.scanMask & SCAN_MASK_V1) !== 0) {
    collectV1HexSpans(view, spans);
  }
  if ((view.scanMask & SCAN_MASK_CRED) !== 0) {
    collectCredentialPrefixSpans(view, spans);
  }
}

function redactExplicitSecretsOnly(
  text: string,
  controlSecrets: readonly string[],
): string {
  if (text.length === 0 || controlSecrets.length === 0) return text;
  const expanded = expandExplicitSecrets(controlSecrets);
  if (expanded.length === 0) return text;
  const matcher = new AhoCorasickMatcher(expanded);
  const spans: Span[] = [];
  const outcome = forEachMappedView(
    text,
    true,
    (view) => {
      matcher.collectSpans(view, spans);
      return false;
    },
    matcher,
  );
  if (outcome.exceededDepth) return REDACTED;
  if (spans.length === 0) return text;
  return applySpans(text, spans);
}

/**
 * Redacts Paymos credentials, auth schemes, webhook `v1=` signatures, ANSI/C1/control-spliced
 * credentials, multi-pass escaped credentials, and Aho-Corasick explicit caller secrets in
 * guaranteed linear O(N) time. Fails closed to `"[REDACTED]"` on deeply nested escape evasion
 * (> 6 passes), view/char cap exhaustion, or any residual sensitive span detected on post-check.
 */
export function redactSecrets(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";

  const expanded = expandExplicitSecrets(secrets);
  const matcher = expanded.length > 0 ? new AhoCorasickMatcher(expanded) : null;

  const spans: Span[] = [];
  let pass1RawQuoteIdx: RawQuoteStateIndex | null = null;
  const getPass1RawQuoteIdx = (rv: MappedView): RawQuoteStateIndex => {
    if (pass1RawQuoteIdx === null) pass1RawQuoteIdx = new RawQuoteStateIndex(rv);
    return pass1RawQuoteIdx;
  };
  const pass1 = forEachMappedView(
    text,
    true,
    (view, rawView) => {
      collectSpansForView(view, rawView, matcher, getPass1RawQuoteIdx, spans);
      return false;
    },
    matcher,
  );
  if (pass1.exceededDepth) return REDACTED;
  if (spans.length === 0) return text;
  const result = applySpans(text, spans);

  const checkSpans: Span[] = [];
  let checkRawQuoteIdx: RawQuoteStateIndex | null = null;
  const getCheckRawQuoteIdx = (rv: MappedView): RawQuoteStateIndex => {
    if (checkRawQuoteIdx === null) checkRawQuoteIdx = new RawQuoteStateIndex(rv);
    return checkRawQuoteIdx;
  };
  const check = forEachMappedView(
    result,
    true,
    (view, rawView) => {
      collectSpansForView(view, rawView, matcher, getCheckRawQuoteIdx, checkSpans);
      return checkSpans.length > 0;
    },
    matcher,
  );
  if (check.exceededDepth || checkSpans.length > 0) return REDACTED;
  return result;
}

/**
 * Redacts secrets (including control-bearing explicit secrets and all multi-view
 * ANSI/C1/control splices) BEFORE stripping ANSI/control characters and lone surrogates,
 * then runs a post-scrub redaction pass for safe single-line display/log/telemetry/RFC 9457 output.
 */
export function sanitizeForDisplay(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";
  let work = text;
  if (secrets && secrets.length > 0) {
    const controlBearing: string[] = [];
    for (const s of secrets) {
      if (
        typeof s === "string" &&
        s.length > 0 &&
        (containsControlChar(s) || containsLoneSurrogate(s))
      ) {
        controlBearing.push(s);
      }
    }
    if (controlBearing.length > 0) {
      work = redactExplicitSecretsOnly(work, controlBearing);
    }
  }
  work = redactSecrets(work, secrets);
  const scrubbed = scrubControlChars(work);
  return redactSecrets(scrubbed, secrets).trim();
}

function computeSafeSliceCut(
  sanitized: string,
  budget: number,
  trimTrailingSpace: boolean,
): number {
  let cut = Math.max(0, Math.min(budget, sanitized.length));

  if (cut > 0 && cut < sanitized.length) {
    const prev = sanitized.charCodeAt(cut - 1);
    const next = sanitized.charCodeAt(cut);
    if (prev >= 0xd800 && prev <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
      cut -= 1;
    }
  }

  const markerLen = REDACTED.length;
  let searchPos = 0;
  while (true) {
    const found = sanitized.indexOf(REDACTED, searchPos);
    if (found === -1 || found >= cut) break;
    if (found < cut && cut < found + markerLen) {
      cut = found;
      break;
    }
    searchPos = found + markerLen;
  }

  if (trimTrailingSpace) {
    while (cut > 0 && sanitized[cut - 1] === " ") cut -= 1;
  }

  return cut;
}

/**
 * Redacts secrets, scrubs controls/surrogates on both `text` and `ellipsis`,
 * truncates safely to `<= maxLen` without splitting `"[REDACTED]"` or UTF-16
 * surrogate pairs, and fails closed if `prefix + ellipsis` synthesizes a secret
 * across the truncation boundary.
 */
export function redactAndTruncate(
  text: string | null | undefined,
  maxLen: number,
  secrets?: readonly (string | null | undefined)[],
  ellipsis = "...",
): string {
  if (!Number.isInteger(maxLen) || maxLen < 0) {
    throw new RangeError("maxLen must be a non-negative integer.");
  }
  if (typeof ellipsis !== "string" || containsLoneSurrogate(ellipsis)) {
    throw new TypeError("ellipsis must be a valid string without lone surrogates.");
  }
  if (maxLen === 0 || typeof text !== "string" || text.length === 0) return "";

  const sanitized = sanitizeForDisplay(text, secrets);
  if (sanitized.length <= maxLen) return sanitized;

  const scrubbedEllipsis = sanitizeForDisplay(ellipsis, secrets);
  const ellipsisWasRedacted =
    redactSecrets(ellipsis, secrets) !== ellipsis ||
    redactSecrets(scrubControlChars(ellipsis), secrets) !== scrubControlChars(ellipsis);
  const cleanEllipsis = ellipsisWasRedacted ? "..." : scrubbedEllipsis;
  const effEllipsis = cleanEllipsis.length <= maxLen ? cleanEllipsis : "";

  const cut = computeSafeSliceCut(sanitized, maxLen - effEllipsis.length, effEllipsis.length > 0);
  const combined = sanitized.slice(0, cut) + effEllipsis;

  if (!containsControlChar(combined) && redactSecrets(combined, secrets) === combined) {
    return combined;
  }

  return REDACTED.length <= maxLen ? REDACTED : "";
}

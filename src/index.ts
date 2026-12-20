/**
 * Browser-safe default entrypoint for `rxdb-paymos`.
 *
 * Contains ZERO `node:*`, `Buffer`, `process`, or `rxdb` runtime imports so
 * local-first POS apps bundled with Vite, Webpack, esbuild, or Rollup work
 * out of the box with zero runtime dependencies.
 *
 * For server-side HMAC-SHA256 signing, RxDB pull/push checkpoint endpoints,
 * and constant-time dual-secret webhook verification, import from `rxdb-paymos/server`.
 */

export * from "./catalog.js";
export * from "./problem-details.js";
export * from "./redactor.js";
export * from "./rxdb-types.js";
export * from "./schemas.js";
export * from "./plugin.js";
export {
  createPaymosOutboxPushHandler,
  createPaymosPullHandler,
  createPaymosPushHandler,
  isBrowserOrWorkerRuntime,
  normalizeProxyBaseUrl,
  type BrowserFetchLike,
  type PaymosPullHandlerOptions,
  type PaymosPushHandlerOptions,
  type PaymosReplicationHandlerBaseOptions,
} from "./replication.js";

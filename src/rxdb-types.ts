/**
 * Zero-dependency structural TypeScript definitions compatible with RxDB
 * (`rxdb` v15, v16, and v17) schemas, plugins, conflict handlers, and
 * `replicateRxCollection` pull/push replication handlers.
 *
 * Emits ZERO `import` or `import type` references to `rxdb` or `rxjs`
 * while remaining structurally assignable to RxDB's native interfaces under
 * `--strict` and `--exactOptionalPropertyTypes`.
 */

import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelNetwork,
  PaymosPaymentChannelNetworkStatus,
  PaymosPaymentChannelStatus,
} from "./catalog.js";

/** Structural equivalent of RxDB's `WithDeleted<T>`. */
export type RxWithDeleted<RxDocType> = RxDocType & {
  _deleted: boolean;
};

/** JSON Schema draft-07 / RxDB property schema node. */
export interface PaymosJsonSchemaProperty {
  type?:
    | "array"
    | "boolean"
    | "integer"
    | "number"
    | "null"
    | "object"
    | "string"
    | readonly string[];
  title?: string;
  description?: string;
  enum?: readonly unknown[];
  const?: unknown;
  default?: unknown;
  pattern?: string;
  format?: string;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  multipleOf?: number;
  minItems?: number;
  maxItems?: number;
  uniqueItems?: boolean;
  items?: PaymosJsonSchemaProperty;
  properties?: Record<string, PaymosJsonSchemaProperty>;
  required?: readonly string[];
  additionalProperties?: boolean | PaymosJsonSchemaProperty;
  ref?: string;
  final?: boolean;
}

/**
 * Structural equivalent of RxDB's `RxJsonSchema<RxDocType>` (JSON Schema draft-07 compliant).
 */
export interface PaymosRxJsonSchema<RxDocType> {
  title?: string;
  description?: string;
  version: number;
  primaryKey: Extract<keyof RxDocType, string>;
  type: "object";
  properties: { [K in Extract<keyof RxDocType, string>]: PaymosJsonSchemaProperty };
  required: readonly Extract<keyof RxDocType, string>[];
  indexes?: readonly (string | readonly string[])[];
  additionalProperties: false;
}

/** Structural equivalent of RxDB's `RxConflictHandlerInput<RxDocType>`. */
export interface PaymosRxConflictHandlerInput<RxDocType> {
  assumedMasterState?: RxWithDeleted<RxDocType>;
  realMasterState: RxWithDeleted<RxDocType>;
  newDocumentState: RxWithDeleted<RxDocType>;
}

/** Structural equivalent of RxDB's `RxConflictHandler<RxDocType>` (v15/v16/v17). */
export interface PaymosRxConflictHandler<RxDocType> {
  isEqual: (
    a: RxWithDeleted<RxDocType>,
    b: RxWithDeleted<RxDocType>,
    context?: string,
  ) => boolean;
  resolve: (
    input: PaymosRxConflictHandlerInput<RxDocType>,
    context?: string,
  ) => RxWithDeleted<RxDocType> | Promise<RxWithDeleted<RxDocType>>;
}

/** Structural equivalent of RxDB's `RxReplicationWriteToMasterRow<RxDocType>`. */
export interface PaymosReplicationWriteToMasterRow<RxDocType> {
  assumedMasterState?: RxWithDeleted<RxDocType>;
  newDocumentState: RxWithDeleted<RxDocType>;
}

/** Structural equivalent of RxDB's `ReplicationPullHandlerResult<RxDocType, CheckpointType>`. */
export interface PaymosReplicationPullResult<RxDocType, CheckpointType> {
  checkpoint: CheckpointType | undefined;
  documents: RxWithDeleted<RxDocType>[];
}

/** Structural equivalent of RxDB's `ReplicationPullHandler<RxDocType, CheckpointType>`. */
export type PaymosReplicationPullHandler<RxDocType, CheckpointType> = (
  lastPulledCheckpoint: CheckpointType | undefined,
  batchSize: number,
) => Promise<PaymosReplicationPullResult<RxDocType, CheckpointType>>;

/** Structural equivalent of RxDB's `ReplicationPushHandler<RxDocType>`. */
export type PaymosReplicationPushHandler<RxDocType> = (
  rows: readonly PaymosReplicationWriteToMasterRow<RxDocType>[],
) => Promise<RxWithDeleted<RxDocType>[]>;

/** Structural equivalent of RxDB's `RxPlugin` (`name`, `rxdb: true`, `prototypes`, `hooks`). */
export interface PaymosRxPlugin {
  readonly name: string;
  readonly rxdb: true;
  init?: () => void;
  prototypes?: {
    RxSchema?: (proto: any) => void;
    RxDocument?: (proto: any) => void;
    RxQuery?: (proto: any) => void;
    RxCollection?: (proto: any) => void;
    RxDatabase?: (proto: any) => void;
  };
}

/** Canonical Paymos invoice line item (`products[]` on `POST /v1/invoices`). */
export interface PaymosInvoiceLineItem {
  title: string;
  description?: string;
  quantity: number;
  unit_amount: string;
}

/**
 * Canonical Paymos Invoice RxDB document stored in local-first POS collections.
 *
 * Monetary fields (`amount`, `payment_expected`, `payment_received`, `unit_amount`)
 * are strictly fixed-decimal strings — never JavaScript floating-point numbers.
 */
export interface PaymosInvoiceDoc {
  id: string;
  project_id: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  external_order_id: string;
  amount: string;
  currency: PaymosCurrency;
  created_at: number;
  updated_at: number;
  client_id?: string;
  network?: PaymosDepositNetwork;
  payment_currency?: PaymosCryptoAsset;
  payment_address?: string;
  payment_expected?: string;
  payment_received?: string;
  hosted_checkout_url?: string;
  payment_url?: string;
  products?: PaymosInvoiceLineItem[];
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number;
  last_event_id?: string;
  pos_note?: string;
}

/** Accepted token rail inside a Paymos Payment Channel network entry. */
export interface PaymosPaymentChannelTokenItem {
  symbol: PaymosCryptoAsset;
  minimum_deposit?: string;
}

/** Single network route inside a Paymos Payment Channel (11 networks; NEAR/SUI excluded). */
export interface PaymosPaymentChannelNetworkItem {
  network: PaymosPaymentChannelNetwork;
  status: PaymosPaymentChannelNetworkStatus;
  address?: string;
  tokens: PaymosPaymentChannelTokenItem[];
}

/**
 * Canonical Paymos Payment Channel RxDB document.
 *
 * Strictly restricted to the 11 Payment Channel networks (excluding deposit-only `NEAR` and `SUI`).
 */
export interface PaymosPaymentChannelDoc {
  id: string;
  project_id: string;
  external_id: string;
  status: PaymosPaymentChannelStatus;
  is_accepting_payments: boolean;
  is_fully_provisioned: boolean;
  is_test: boolean;
  networks: PaymosPaymentChannelNetworkItem[];
  created_at: number;
  updated_at: number;
  applied_fee_percent?: string;
  customer_fee_percent?: number;
  primary_network?: PaymosPaymentChannelNetwork;
}

/** Offline POS outbox queue item status. */
export type PaymosOutboxSyncStatus =
  | "pending"
  | "syncing"
  | "completed"
  | "failed"
  | "cancelled";

/**
 * Local-first POS offline invoice-creation outbox document.
 *
 * Queued locally while offline and flushed via `createPaymosPushHandler({ collection: "outbox" })`
 * to `POST /v1/invoices` once connectivity returns. Uses `sync_status` (never reserved RxDB
 * document property names like `synced` or `deleted`).
 */
export interface PaymosOutboxDoc {
  id: string;
  project_id: string;
  external_order_id: string;
  amount: string;
  currency: PaymosCurrency;
  sync_status: PaymosOutboxSyncStatus;
  is_test: boolean;
  attempts: number;
  created_at: number;
  updated_at: number;
  network?: PaymosDepositNetwork;
  payment_currency?: PaymosCryptoAsset;
  products?: PaymosInvoiceLineItem[];
  pos_note?: string;
  remote_invoice_id?: string;
  hosted_checkout_url?: string;
  last_error_code?: string;
  last_error_detail?: string;
}

/** Composite pull replication checkpoint cursor (`(updated_at, id)` + optional upstream cursor). */
export interface PaymosReplicationCheckpoint {
  updated_at: number;
  id: string;
  cursor?: string;
}

/** Canonical collection names handled by the Paymos RxDB replication protocol. */
export type PaymosReplicationCollectionName = "invoices" | "payment-channels" | "outbox";

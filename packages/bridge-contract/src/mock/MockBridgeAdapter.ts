import type {
  BridgeFrame,
  Column,
  ColumnarPage,
  ColumnValue,
  DeviceTier,
  ErMetadata,
  ErMetadataRequest,
  GeometryRef,
  MemoryAction,
  MemoryBudget,
  MemorySample,
  MemoryTransition,
  MemoryTransitionReason,
  MemoryWatchdogState,
  MobileReconnectRequest,
  MobileReconnectResult,
  PageRequest,
  TerminalStreamRequest,
  TunnelHopState,
  TunnelState,
  TunnelStateRequest,
} from "../generated/plugin-abi";
import type { JumpHop } from "../generated/core-vault";
import {
  DEFAULT_MAX_CHUNK_BYTES,
  DEFAULT_MAX_IN_FLIGHT_BYTES,
  encodeBridgeFrame,
} from "../codec/bridge-frame";
import { BridgeContractError, throwIfAborted } from "../codec/errors";

export interface TerminalStreamOptions {
  signal?: AbortSignal;
}

export interface MockBridgeAdapterOptions {
  datasetRows?: number;
  deviceTier?: DeviceTier;
  tunnelDelayMs?: number;
}

export interface BridgeAdapter {
  queryPage(request: PageRequest, options?: TerminalStreamOptions): Promise<ArrayBuffer>;
  openTerminal(
    request: TerminalStreamRequest,
    options?: TerminalStreamOptions,
  ): AsyncIterable<ArrayBuffer>;
  connectTunnel(request: TunnelStateRequest, options?: TerminalStreamOptions): Promise<TunnelState>;
  getTunnelState(request: TunnelStateRequest): TunnelState;
  getErMetadata(request: ErMetadataRequest): Promise<ErMetadata>;
  observeMemory(sample: MemorySample): MemoryTransition;
  reconnectMobile(request: MobileReconnectRequest): Promise<MobileReconnectResult>;
  dispose(): void;
}

function invalid(message: string): never {
  throw new BridgeContractError("INVALID_DATA", message);
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

const PAGE_CONTINUATION_BYTES = 24;
const PAGE_CONTINUATION_MAGIC = new Uint8Array([0x50, 0x4b, 0x50, 0x47]);

function encodePageContinuation(offset: number, pageSize: number): Uint8Array {
  const bytes = new Uint8Array(PAGE_CONTINUATION_BYTES);
  bytes.set(PAGE_CONTINUATION_MAGIC, 0);
  const view = new DataView(bytes.buffer);
  view.setUint16(4, 1, true);
  view.setUint16(6, 0, true);
  view.setUint32(8, pageSize, true);
  view.setUint32(12, 0, true);
  view.setBigUint64(16, BigInt(offset), true);
  return bytes;
}

function decodePageContinuation(bytes: Uint8Array, pageSize: number): number {
  if (bytes.byteLength !== PAGE_CONTINUATION_BYTES) {
    invalid("continuation has an invalid length");
  }
  if (!PAGE_CONTINUATION_MAGIC.every((byte, index) => bytes[index] === byte)) {
    invalid("continuation has an invalid magic");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint16(4, true) !== 1 || view.getUint16(6, true) !== 0) {
    invalid("continuation has an unsupported version");
  }
  if (view.getUint32(8, true) !== pageSize) {
    invalid("continuation page size does not match the request");
  }
  if (view.getUint32(12, true) !== 0) invalid("continuation reserved field is invalid");
  const offset = view.getBigUint64(16, true);
  if (offset > BigInt(Number.MAX_SAFE_INTEGER)) invalid("continuation offset is too large");
  return Number(offset);
}

function abortableDelay(milliseconds: number, signal: AbortSignal): Promise<void> {
  throwIfAborted(signal);
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
      reject(new BridgeContractError("CANCELLED", "bridge operation cancelled"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, milliseconds);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function budgetFor(tier: DeviceTier): MemoryBudget {
  return tier === "MobileRestricted"
    ? { warning_rss_mib: 128n, critical_rss_mib: 256n }
    : { warning_rss_mib: 256n, critical_rss_mib: 512n };
}

class MockMemoryWatchdog {
  private readonly budget: MemoryBudget;
  private state: MemoryWatchdogState = "normal";

  constructor(tier: DeviceTier) {
    this.budget = budgetFor(tier);
  }

  observe(sample: MemorySample): MemoryTransition {
    if (
      typeof sample.process_rss_mib !== "bigint" ||
      sample.process_rss_mib < 0n ||
      !Number.isFinite(sample.available_memory_percent) ||
      sample.available_memory_percent < 0 ||
      sample.available_memory_percent > 100
    ) {
      invalid("invalid memory sample");
    }
    const from = this.state;
    const criticalRss = sample.process_rss_mib >= this.budget.critical_rss_mib;
    const criticalAvailable = sample.available_memory_percent < 5;
    let to: MemoryWatchdogState;
    let reason: MemoryTransitionReason;

    if (criticalRss || criticalAvailable) {
      to = "circuit-breaker";
      reason = criticalRss ? "CriticalRss" : "CriticalAvailableMemory";
    } else if (from === "normal") {
      if (sample.process_rss_mib >= this.budget.warning_rss_mib) {
        to = "warning";
        reason = "WarningRss";
      } else if (sample.available_memory_percent < 15) {
        to = "warning";
        reason = "LowAvailableMemory";
      } else {
        to = "normal";
        reason = "Normal";
      }
    } else if (from === "warning") {
      const rssRecovered =
        sample.process_rss_mib * 10n < this.budget.warning_rss_mib * 9n;
      if (rssRecovered && sample.available_memory_percent >= 20) {
        to = "normal";
        reason = "WarningRecovered";
      } else if (sample.process_rss_mib >= this.budget.warning_rss_mib) {
        to = "warning";
        reason = "WarningRss";
      } else if (sample.available_memory_percent < 15) {
        to = "warning";
        reason = "LowAvailableMemory";
      } else {
        to = "warning";
        reason = "WarningHysteresis";
      }
    } else {
      const rssRecovered =
        sample.process_rss_mib * 10n < this.budget.critical_rss_mib * 9n;
      if (rssRecovered && sample.available_memory_percent >= 10) {
        to = "warning";
        reason = "CircuitBreakerRecovered";
      } else {
        to = "circuit-breaker";
        reason = criticalRss ? "CriticalRss" : "CircuitBreakerHysteresis";
      }
    }

    this.state = to;
    const action: MemoryAction =
      to === "normal"
        ? "None"
        : to === "warning"
          ? "ReleaseCachesAndReducePolling"
          : "CancelHeavyWorkAndPersistDrafts";
    return { from, to, reason, action };
  }
}

const jumpChains: ReadonlyMap<string, readonly JumpHop[]> = new Map([
  [
    "edge-two-hop",
    [
      {
        id: "hop-edge-bastion",
        host: "bastion.example.internal",
        port: 22,
        credential_ref: "credential-edge-bastion",
      },
      {
        id: "hop-db-gateway",
        host: "db-gateway.example.internal",
        port: 22,
        credential_ref: "credential-db-gateway",
      },
    ],
  ],
  [
    "offline-two-hop",
    [
      {
        id: "hop-offline-bastion",
        host: "offline-bastion.example.internal",
        port: 22,
        credential_ref: "credential-offline-bastion",
      },
      {
        id: "hop-offline-gateway",
        host: "offline-gateway.example.internal",
        port: 22,
        credential_ref: "credential-offline-gateway",
      },
    ],
  ],
]);

function column(name: string, values: ColumnValue[]): Column {
  const first = values.find((value) => value !== "Null");
  let valueType: Column["value_type"] = "Null";
  if (first !== undefined) {
    valueType = Object.keys(first)[0] as Column["value_type"];
  }
  return { name, value_type: valueType, values };
}

function erMetadata(schema: string): ErMetadata {
  if (schema !== "public") {
    throw new BridgeContractError("INVALID_DATA", `unsupported mock schema ${schema}`);
  }
  const users = { schema, name: "users" };
  const posts = { schema, name: "posts" };
  const comments = { schema, name: "comments" };
  return {
    tables: [
      {
        name: users,
        kind: "table",
        columns: [
          {
            name: "id",
            "data-type": "bigint",
            nullable: false,
            "ordinal-position": 1,
            "default-value": null,
          },
          {
            name: "email",
            "data-type": "text",
            nullable: false,
            "ordinal-position": 2,
            "default-value": null,
          },
          {
            name: "created_at",
            "data-type": "timestamp with time zone",
            nullable: false,
            "ordinal-position": 3,
            "default-value": "now()",
          },
        ],
      },
      {
        name: posts,
        kind: "table",
        columns: [
          {
            name: "id",
            "data-type": "bigint",
            nullable: false,
            "ordinal-position": 1,
            "default-value": null,
          },
          {
            name: "user_id",
            "data-type": "bigint",
            nullable: false,
            "ordinal-position": 2,
            "default-value": null,
          },
          {
            name: "title",
            "data-type": "text",
            nullable: false,
            "ordinal-position": 3,
            "default-value": null,
          },
        ],
      },
      {
        name: comments,
        kind: "table",
        columns: [
          {
            name: "id",
            "data-type": "bigint",
            nullable: false,
            "ordinal-position": 1,
            "default-value": null,
          },
          {
            name: "post_id",
            "data-type": "bigint",
            nullable: false,
            "ordinal-position": 2,
            "default-value": null,
          },
          {
            name: "user_id",
            "data-type": "bigint",
            nullable: false,
            "ordinal-position": 3,
            "default-value": null,
          },
          {
            name: "body",
            "data-type": "text",
            nullable: false,
            "ordinal-position": 4,
            "default-value": null,
          },
        ],
      },
    ],
    "primary-keys": [
      { table: users, name: "users_pkey", columns: ["id"] },
      { table: posts, name: "posts_pkey", columns: ["id"] },
      { table: comments, name: "comments_pkey", columns: ["id"] },
    ],
    "foreign-keys": [
      {
        table: posts,
        name: "posts_user_id_fkey",
        columns: ["user_id"],
        "referenced-table": users,
        "referenced-columns": ["id"],
        "on-update": "cascade",
        "on-delete": "cascade",
      },
      {
        table: comments,
        name: "comments_post_id_fkey",
        columns: ["post_id"],
        "referenced-table": posts,
        "referenced-columns": ["id"],
        "on-update": "cascade",
        "on-delete": "cascade",
      },
      {
        table: comments,
        name: "comments_user_id_fkey",
        columns: ["user_id"],
        "referenced-table": users,
        "referenced-columns": ["id"],
        "on-update": "cascade",
        "on-delete": "cascade",
      },
    ],
    indexes: [
      {
        table: users,
        name: "users_email_key",
        columns: ["email"],
        unique: true,
        method: "btree",
      },
      {
        table: posts,
        name: "posts_user_id_idx",
        columns: ["user_id"],
        unique: false,
        method: "btree",
      },
    ],
  };
}

export class MockBridgeAdapter implements BridgeAdapter {
  private readonly datasetRows: number;
  private readonly tunnelDelayMs: number;
  private readonly watchdog: MockMemoryWatchdog;
  private readonly tunnelStates = new Map<string, TunnelState>();
  private readonly controllers = new Map<AbortController, () => void>();
  private disposed = false;

  constructor(options: MockBridgeAdapterOptions = {}) {
    this.datasetRows = options.datasetRows ?? 50_000;
    this.tunnelDelayMs = options.tunnelDelayMs ?? 1;
    if (!Number.isSafeInteger(this.datasetRows) || this.datasetRows <= 0 || this.datasetRows > 1_000_000) {
      invalid("datasetRows must be between 1 and 1000000");
    }
    if (!Number.isSafeInteger(this.tunnelDelayMs) || this.tunnelDelayMs < 0) {
      invalid("tunnelDelayMs must be a non-negative integer");
    }
    this.watchdog = new MockMemoryWatchdog(options.deviceTier ?? "DesktopRegular");
  }

  private assertActive(): void {
    if (this.disposed) {
      throw new BridgeContractError("CANCELLED", "mock bridge adapter is disposed");
    }
  }

  private controller(signal: AbortSignal | undefined): {
    controller: AbortController;
    cleanup: () => void;
  } {
    this.assertActive();
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    if (signal?.aborted) {
      controller.abort();
    } else {
      signal?.addEventListener("abort", onAbort, { once: true });
    }
    const cleanup = () => signal?.removeEventListener("abort", onAbort);
    this.controllers.set(controller, cleanup);
    return {
      controller,
      cleanup,
    };
  }

  async queryPage(
    request: PageRequest,
    options: TerminalStreamOptions = {},
  ): Promise<ArrayBuffer> {
    this.assertActive();
    throwIfAborted(options.signal);
    if (
      !Number.isSafeInteger(request["page-size"]) ||
      request["page-size"] <= 0 ||
      request["page-size"] > 10_000
    ) {
      invalid("page-size must be between 1 and 10000");
    }
    if (typeof request["stream-id"] !== "bigint" || request["stream-id"] < 0n) {
      invalid("stream-id must be a non-negative bigint");
    }
    let offset = 0;
    if (request.continuation !== null) {
      if (!(request.continuation instanceof Uint8Array)) {
        invalid("continuation must be Uint8Array or null");
      }
      offset = decodePageContinuation(request.continuation, request["page-size"]);
    }
    if (offset > this.datasetRows) invalid("continuation offset is outside the result set");
    const start = offset;
    const end = Math.min(start + request["page-size"], this.datasetRows);
    const rows = end - start;
    const ids: ColumnValue[] = [];
    const names: ColumnValue[] = [];
    const active: ColumnValue[] = [];
    const ratios: ColumnValue[] = [];
    const payloads: ColumnValue[] = [];
    const geometries: ColumnValue[] = [];
    for (let index = start; index < end; index += 1) {
      const id = BigInt(index + 1);
      ids.push({ Int64: id });
      names.push({ Utf8: `asset-${String(index + 1).padStart(6, "0")}` });
      active.push({ Boolean: index % 3 !== 0 });
      ratios.push({ Float64: (index % 1000) / 1000 });
      const payload = new Uint8Array(8);
      new DataView(payload.buffer).setBigUint64(0, id, true);
      payloads.push({ Binary: payload });
      geometries.push(
        index % 1000 === 0
          ? {
              GeometrySummary: {
                srid: 4326,
                kind: "point",
                bbox: [index, index, index, index],
                "byte-len": 32,
                "vertex-count": 1,
              } satisfies GeometryRef,
            }
          : "Null",
      );
    }
    const page: ColumnarPage = {
      layout_version: 1,
      row_count: rows,
      columns: [
        column("id", ids),
        column("name", names),
        column("active", active),
        column("ratio", ratios),
        column("payload", payloads),
        column("geometry", geometries),
      ],
    };
    const endOfStream = end === this.datasetRows;
    const nextContinuation = endOfStream
      ? null
      : encodePageContinuation(end, request["page-size"]);
    const frame: BridgeFrame = {
      protocol_version: 1,
      stream_id: request["stream-id"],
      payload: {
        kind: "columnar",
        value: {
          sequence: BigInt(Math.floor(offset / request["page-size"])),
          end_of_stream: endOfStream,
          next_continuation: nextContinuation,
          page,
        },
      },
    };
    throwIfAborted(options.signal);
    return encodeBridgeFrame(frame, {
      maxFrameBytes: DEFAULT_MAX_IN_FLIGHT_BYTES,
      maxChunkBytes: DEFAULT_MAX_CHUNK_BYTES,
    });
  }

  async *openTerminal(
    request: TerminalStreamRequest,
    options: TerminalStreamOptions = {},
  ): AsyncIterable<ArrayBuffer> {
    const { controller, cleanup } = this.controller(options.signal);
    try {
      if (!Number.isSafeInteger(request.chunks) || request.chunks <= 0) {
        invalid("chunks must be a positive integer");
      }
      if (
        !Number.isSafeInteger(request["chunk-bytes"]) ||
        request["chunk-bytes"] <= 0 ||
        request["chunk-bytes"] > DEFAULT_MAX_CHUNK_BYTES
      ) {
        invalid("chunk-bytes must be between 1 and 64 KiB");
      }
      if (
        !Number.isSafeInteger(request["interval-ms"]) ||
        request["interval-ms"] < 0
      ) {
        invalid("interval-ms must be a non-negative integer");
      }
      if (typeof request["stream-id"] !== "bigint" || request["stream-id"] < 0n) {
        invalid("stream-id must be a non-negative bigint");
      }
      const encoder = new TextEncoder();
      for (let sequence = 0; sequence < request.chunks; sequence += 1) {
        throwIfAborted(controller.signal);
        this.assertActive();
        const payload = new Uint8Array(request["chunk-bytes"]);
        const header = encoder.encode(`terminal:${sequence}:`);
        payload.set(header.subarray(0, payload.byteLength));
        for (let index = header.length; index < payload.length; index += 1) {
          payload[index] = (sequence * 31 + index) & 0xff;
        }
        const frame: BridgeFrame = {
          protocol_version: 1,
          stream_id: request["stream-id"],
          payload: {
            kind: "binary",
            value: {
              sequence: BigInt(sequence),
              end_of_stream: sequence + 1 === request.chunks,
              payload,
            },
          },
        };
        yield encodeBridgeFrame(frame, {
          maxFrameBytes: DEFAULT_MAX_IN_FLIGHT_BYTES,
          maxChunkBytes: DEFAULT_MAX_CHUNK_BYTES,
          signal: controller.signal,
        });
        if (request["interval-ms"] > 0 && sequence + 1 < request.chunks) {
          await abortableDelay(request["interval-ms"], controller.signal);
        }
      }
    } finally {
      cleanup();
      this.controllers.delete(controller);
    }
  }

  async connectTunnel(
    request: TunnelStateRequest,
    options: TerminalStreamOptions = {},
  ): Promise<TunnelState> {
    const { controller, cleanup } = this.controller(options.signal);
    try {
      const hops = jumpChains.get(request["chain-id"]);
      if (hops === undefined) {
        throw new BridgeContractError("INVALID_DATA", `unknown jump chain ${request["chain-id"]}`);
      }
      const state: TunnelState = {
        "chain-id": request["chain-id"],
        route: "zero-port-stream",
        hops: hops.map((hop) => ({
          "hop-id": hop.id,
          host: hop.host,
          port: hop.port,
          status: "pending",
          "latency-ms": null,
        })),
        connected: false,
        "last-error": null,
      };
      this.tunnelStates.set(request["chain-id"], state);
      for (let index = 0; index < state.hops.length; index += 1) {
        throwIfAborted(controller.signal);
        this.assertActive();
        const hop = state.hops[index] as TunnelHopState;
        hop.status = "connecting";
        if (this.tunnelDelayMs > 0) {
          await abortableDelay(this.tunnelDelayMs, controller.signal);
        }
        throwIfAborted(controller.signal);
        this.assertActive();
        if (request["chain-id"] === "offline-two-hop" && index === 1) {
          hop.status = "failed";
          state.connected = false;
          state["last-error"] = {
            code: "TUNNEL_CONNECT_FAILED",
            message: `jump hop ${hop["hop-id"]} is unavailable`,
            retryable: true,
          };
          return clone(state);
        }
        hop.status = "connected";
        hop["latency-ms"] = BigInt(8 + index * 5);
      }
      state.connected = true;
      return clone(state);
    } catch (error) {
      if (controller.signal.aborted || this.disposed) {
        this.tunnelStates.delete(request["chain-id"]);
      }
      throw error;
    } finally {
      cleanup();
      this.controllers.delete(controller);
    }
  }

  getTunnelState(request: TunnelStateRequest): TunnelState {
    this.assertActive();
    const state = this.tunnelStates.get(request["chain-id"]);
    if (state === undefined) {
      throw new BridgeContractError("INVALID_DATA", `jump chain ${request["chain-id"]} is not connected`);
    }
    return clone(state);
  }

  async getErMetadata(request: ErMetadataRequest): Promise<ErMetadata> {
    this.assertActive();
    return clone(erMetadata(request.schema ?? "public"));
  }

  observeMemory(sample: MemorySample): MemoryTransition {
    this.assertActive();
    return this.watchdog.observe(sample);
  }

  async reconnectMobile(request: MobileReconnectRequest): Promise<MobileReconnectResult> {
    this.assertActive();
    if (request["data-source-id"].trim().length === 0) invalid("data-source-id must not be empty");
    if (!request["had-in-flight-write"]) {
      return {
        "transport-connected": true,
        receipt: null,
        "recovery-action": "read-only-refresh",
        "automatic-write-replay": false,
      };
    }
    return {
      "transport-connected": true,
      receipt: {
        "affected-rows": null,
        "recovery-state": "unknown-outcome",
        "server-evidence": null,
      },
      "recovery-action": "reconcile-remote-state",
      "automatic-write-replay": false,
    };
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    for (const [controller, cleanup] of this.controllers) {
      cleanup();
      controller.abort();
    }
    this.controllers.clear();
    this.tunnelStates.clear();
  }
}

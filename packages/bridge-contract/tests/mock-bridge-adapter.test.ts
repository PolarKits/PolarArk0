import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import test from "node:test";

import type { BridgeFrame, PageRequest } from "../src/generated/plugin-abi";
import { decodeBridgeFrame } from "../src/codec/bridge-frame";
import { BridgeContractError } from "../src/codec/errors";
import { MockBridgeAdapter } from "../src/mock/MockBridgeAdapter";

function hasCode(code: string) {
  return (error: unknown) =>
    error instanceof BridgeContractError && error.code === code;
}

test("MockBridgeAdapter paginates a large columnar result set without overlap", async () => {
  const adapter = new MockBridgeAdapter({ datasetRows: 25_000, tunnelDelayMs: 0 });
  try {
    const request: PageRequest = {
      "stream-id": 7n,
      "page-size": 10_000,
      continuation: null,
    };
    const counts: number[] = [];
    const firstIds: bigint[] = [];
    let pageNumber = 0;
    for (;;) {
      const bytes = await adapter.queryPage(request);
      const frame = decodeBridgeFrame(bytes);
      assert.equal(frame.protocol_version, 1);
      assert.equal(frame.stream_id, 7n);
      assert.equal(frame.payload.kind, "columnar");
      if (frame.payload.kind !== "columnar") break;
      const columnar = frame.payload.value;
      counts.push(columnar.page.row_count);
      const idColumn = columnar.page.columns.find((column) => column.name === "id");
      assert.ok(idColumn);
      const first = idColumn.values[0];
      assert.ok(first !== null && typeof first === "object" && "Int64" in first);
      firstIds.push(first.Int64);
      assert.equal(columnar.sequence, BigInt(pageNumber));
      if (columnar.end_of_stream) {
        assert.equal(columnar.next_continuation, null);
        break;
      }
      assert.ok(columnar.next_continuation instanceof Uint8Array);
      assert.equal(columnar.next_continuation.byteLength, 24);
      await assert.rejects(
        adapter.queryPage({
          "stream-id": 7n,
          "page-size": 5_000,
          continuation: columnar.next_continuation,
        }),
        hasCode("INVALID_DATA"),
      );
      request.continuation = columnar.next_continuation;
      pageNumber += 1;
    }
    assert.deepEqual(counts, [10_000, 10_000, 5_000]);
    assert.deepEqual(firstIds, [1n, 10_001n, 20_001n]);

    await assert.rejects(
      adapter.queryPage({ "stream-id": 7n, "page-size": 0, continuation: null }),
      hasCode("INVALID_DATA"),
    );
    await assert.rejects(
      adapter.queryPage({
        "stream-id": 7n,
        "page-size": 10,
        continuation: new Uint8Array([1, 2, 3]),
      }),
      hasCode("INVALID_DATA"),
    );
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter emits bounded high-refresh terminal frames in sequence", async () => {
  const adapter = new MockBridgeAdapter({ tunnelDelayMs: 0 });
  try {
    const frames: BridgeFrame[] = [];
    for await (const bytes of adapter.openTerminal({
      "stream-id": 9n,
      chunks: 64,
      "chunk-bytes": 1024,
      "interval-ms": 0,
    })) {
      frames.push(decodeBridgeFrame(bytes));
    }
    assert.equal(frames.length, 64);
    for (let index = 0; index < frames.length; index += 1) {
      const frame = frames[index] as BridgeFrame;
      assert.equal(frame.stream_id, 9n);
      assert.equal(frame.payload.kind, "binary");
      if (frame.payload.kind !== "binary") continue;
      assert.equal(frame.payload.value.sequence, BigInt(index));
      assert.equal(frame.payload.value.end_of_stream, index === frames.length - 1);
      assert.equal(frame.payload.value.payload.byteLength, 1024);
      assert.equal(
        new TextDecoder().decode(frame.payload.value.payload.subarray(0, 10)),
        `terminal:${index}:`.slice(0, 10),
      );
    }

    const controller = new AbortController();
    const iterator = adapter.openTerminal(
      {
        "stream-id": 10n,
        chunks: 100,
        "chunk-bytes": 64,
        "interval-ms": 5,
      },
      { signal: controller.signal },
    )[Symbol.asyncIterator]();
    const first = await iterator.next();
    assert.equal(first.done, false);
    controller.abort();
    await assert.rejects(iterator.next(), hasCode("CANCELLED"));
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter exposes credential-free jump-chain state", async () => {
  const adapter = new MockBridgeAdapter({ tunnelDelayMs: 0 });
  try {
    const state = await adapter.connectTunnel({ "chain-id": "edge-two-hop" });
    assert.equal(state.route, "zero-port-stream");
    assert.equal(state.connected, true);
    assert.equal(state.hops.length, 2);
    assert.ok(state.hops.every((hop) => hop.status === "connected"));
    assert.ok(state.hops.every((hop) => hop["latency-ms"] !== null));
    assert.ok(state.hops.every((hop) => !("credential_ref" in hop)));
    assert.ok(state.hops.every((hop) => !("credential-ref" in hop)));
    assert.deepEqual(adapter.getTunnelState({ "chain-id": "edge-two-hop" }), state);
    await assert.rejects(
      adapter.connectTunnel({ "chain-id": "missing" }),
      hasCode("INVALID_DATA"),
    );
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter reports offline jump-chain failure with last_error", async () => {
  const adapter = new MockBridgeAdapter({ tunnelDelayMs: 0 });
  try {
    const state = await adapter.connectTunnel({ "chain-id": "offline-two-hop" });
    assert.equal(state.connected, false);
    assert.deepEqual(
      state.hops.map((hop) => hop.status),
      ["connected", "failed"],
    );
    assert.equal(state["last-error"]?.code, "TUNNEL_CONNECT_FAILED");
    assert.equal(state["last-error"]?.retryable, true);
    assert.deepEqual(adapter.getTunnelState({ "chain-id": "offline-two-hop" }), state);
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter returns complete ER metadata", async () => {
  const adapter = new MockBridgeAdapter();
  try {
    const metadata = await adapter.getErMetadata({ schema: "public" });
    assert.deepEqual(
      metadata.tables.map((table) => table.name.name),
      ["users", "posts", "comments"],
    );
    assert.equal(metadata["primary-keys"].length, 3);
    assert.equal(metadata["foreign-keys"].length, 3);
    assert.equal(metadata.indexes.length, 2);
    const foreignKey = metadata["foreign-keys"][0];
    assert.ok(foreignKey);
    assert.equal(foreignKey.table.name, "posts");
    assert.equal(foreignKey["referenced-table"].name, "users");
    assert.equal(foreignKey["on-delete"], "cascade");
    await assert.rejects(
      adapter.getErMetadata({ schema: "missing" }),
      hasCode("INVALID_DATA"),
    );
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter emits memory watchdog warning and circuit-breaker alerts", () => {
  const adapter = new MockBridgeAdapter({ deviceTier: "DesktopRegular" });
  try {
    const warning = adapter.observeMemory({
      process_rss_mib: 256n,
      available_memory_percent: 50,
    });
    assert.deepEqual(warning, {
      from: "normal",
      to: "warning",
      reason: "WarningRss",
      action: "ReleaseCachesAndReducePolling",
    });
    const critical = adapter.observeMemory({
      process_rss_mib: 512n,
      available_memory_percent: 50,
    });
    assert.equal(critical.to, "circuit-breaker");
    assert.equal(critical.action, "CancelHeavyWorkAndPersistDrafts");
    const recovered = adapter.observeMemory({
      process_rss_mib: 459n,
      available_memory_percent: 10,
    });
    assert.equal(recovered.to, "warning");
    assert.equal(recovered.reason, "CircuitBreakerRecovered");
    const normal = adapter.observeMemory({
      process_rss_mib: 100n,
      available_memory_percent: 25,
    });
    assert.equal(normal.to, "normal");
    assert.equal(normal.action, "None");
  } finally {
    adapter.dispose();
  }

  const mobile = new MockBridgeAdapter({ deviceTier: "MobileRestricted" });
  try {
    const transition = mobile.observeMemory({
      process_rss_mib: 128n,
      available_memory_percent: 50,
    });
    assert.equal(transition.to, "warning");
  } finally {
    mobile.dispose();
  }
});

test("MockBridgeAdapter marks interrupted mobile writes as unknown and never replays them", async () => {
  const adapter = new MockBridgeAdapter();
  try {
    const interrupted = await adapter.reconnectMobile({
      "data-source-id": "db-1",
      "had-in-flight-write": true,
    });
    assert.equal(interrupted["transport-connected"], true);
    assert.equal(interrupted.receipt?.["recovery-state"], "unknown-outcome");
    assert.equal(interrupted["recovery-action"], "reconcile-remote-state");
    assert.equal(interrupted["automatic-write-replay"], false);

    const clean = await adapter.reconnectMobile({
      "data-source-id": "db-1",
      "had-in-flight-write": false,
    });
    assert.equal(clean.receipt, null);
    assert.equal(clean["recovery-action"], "read-only-refresh");
    assert.equal(clean["automatic-write-replay"], false);
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter abort removes tunnel snapshots and query cancellation is immediate", async () => {
  const adapter = new MockBridgeAdapter({ tunnelDelayMs: 50 });
  const controller = new AbortController();
  try {
    const connection = adapter.connectTunnel(
      { "chain-id": "edge-two-hop" },
      { signal: controller.signal },
    );
    await Promise.resolve();
    controller.abort();
    await assert.rejects(connection, hasCode("CANCELLED"));
    assert.throws(
      () => adapter.getTunnelState({ "chain-id": "edge-two-hop" }),
      hasCode("INVALID_DATA"),
    );

    const queryController = new AbortController();
    queryController.abort();
    await assert.rejects(
      adapter.queryPage(
        { "stream-id": 1n, "page-size": 1, continuation: null },
        { signal: queryController.signal },
      ),
      hasCode("CANCELLED"),
    );
  } finally {
    adapter.dispose();
  }
});

test("MockBridgeAdapter dispose cleans listeners for a paused terminal iterator", async () => {
  const adapter = new MockBridgeAdapter({ tunnelDelayMs: 0 });
  const controller = new AbortController();
  const iterator = adapter.openTerminal(
    {
      "stream-id": 11n,
      chunks: 10,
      "chunk-bytes": 32,
      "interval-ms": 0,
    },
    { signal: controller.signal },
  )[Symbol.asyncIterator]();
  try {
    const first = await iterator.next();
    assert.equal(first.done, false);
    assert.equal(getEventListeners(controller.signal, "abort").length, 1);
    adapter.dispose();
    assert.equal(getEventListeners(controller.signal, "abort").length, 0);
  } finally {
    adapter.dispose();
    await iterator.return?.();
  }
});

test("MockBridgeAdapter dispose cancels pending work", async () => {
  const adapter = new MockBridgeAdapter({ tunnelDelayMs: 5 });
  const connection = adapter.connectTunnel({ "chain-id": "edge-two-hop" });
  adapter.dispose();
  await assert.rejects(connection, hasCode("CANCELLED"));
  await assert.rejects(
    adapter.queryPage({ "stream-id": 1n, "page-size": 1, continuation: null }),
    hasCode("CANCELLED"),
  );
});

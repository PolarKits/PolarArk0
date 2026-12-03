import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import type { BridgeFrame, ColumnValue } from "../src/generated/plugin-abi";
import {
  BRIDGE_FRAME_LAYOUT_VERSION,
  DEFAULT_MAX_CHUNK_BYTES,
  decodeBridgeFrame,
  encodeBridgeFrame,
} from "../src/codec/bridge-frame";
import { decodeHex, encodeHex } from "../src/codec/binary";
import { BridgeContractError } from "../src/codec/errors";

interface FixtureEntry {
  name: string;
  hex: string;
  expected: unknown;
}

interface FixtureFile {
  layoutVersion: number;
  frames: FixtureEntry[];
}

const fixture = JSON.parse(
  readFileSync(new URL("../fixtures/bridge-frames.json", import.meta.url), "utf8"),
) as FixtureFile;

function hydrateValue(value: unknown): ColumnValue {
  if (value === "Null") return value;
  assert.equal(typeof value, "object");
  const tagged = value as Record<string, unknown>;
  if ("Binary" in tagged) {
    return { Binary: Uint8Array.from(tagged.Binary as number[]) };
  }
  if ("Int64" in tagged) {
    return { Int64: BigInt(tagged.Int64 as number | string) };
  }
  return value as ColumnValue;
}

function hydrateFrame(value: unknown): BridgeFrame {
  const frame = structuredClone(value) as BridgeFrame;
  frame.stream_id = BigInt(frame.stream_id as unknown as number | string);
  if (frame.payload.kind === "columnar") {
    const columnar = frame.payload.value;
    columnar.sequence = BigInt(columnar.sequence as unknown as number | string);
    if (columnar.next_continuation !== null) {
      columnar.next_continuation = Uint8Array.from(columnar.next_continuation);
    }
    for (const column of columnar.page.columns) {
      column.values = column.values.map(hydrateValue);
    }
  } else {
    frame.payload.value.sequence = BigInt(
      frame.payload.value.sequence as unknown as number | string,
    );
    frame.payload.value.payload = Uint8Array.from(frame.payload.value.payload);
  }
  return frame;
}

function normalize(value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) return Array.from(value);
  if (Array.isArray(value)) return value.map(normalize);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, entry]) => [
        key,
        normalize(entry),
      ]),
    );
  }
  return value;
}

function hasCode(code: string) {
  return (error: unknown) =>
    error instanceof BridgeContractError && error.code === code;
}

function float64Bytes(value: number): Uint8Array {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setFloat64(0, value, true);
  return bytes;
}

test("Golden Fixtures encode and decode identically in TypeScript and Rust", () => {
  assert.equal(fixture.layoutVersion, 1);
  assert.equal(fixture.frames.length, 2);
  for (const entry of fixture.frames) {
    const fixtureBytes = decodeHex(entry.hex);
    const expected = hydrateFrame(entry.expected);
    assert.deepEqual(normalize(decodeBridgeFrame(fixtureBytes)), entry.expected, entry.name);
    assert.deepEqual(decodeBridgeFrame(fixtureBytes), expected, entry.name);
    assert.equal(encodeHex(new Uint8Array(encodeBridgeFrame(expected))), entry.hex, entry.name);
    const decoded = decodeBridgeFrame(fixtureBytes);
    assert.equal(encodeHex(new Uint8Array(encodeBridgeFrame(decoded))), entry.hex, entry.name);
  }
});

test("binary frame decoder rejects corruption, trailing bytes and oversized input", () => {
  const entry = fixture.frames.find((candidate) => candidate.name === "binary-terminal-chunk");
  assert.ok(entry);
  const bytes = decodeHex(entry.hex);

  const badMagic = bytes.slice();
  badMagic[0] = 0x58;
  assert.throws(() => decodeBridgeFrame(badMagic), hasCode("INVALID_MAGIC"));

  const badVersion = bytes.slice();
  new DataView(badVersion.buffer).setUint16(4, 2, true);
  assert.throws(() => decodeBridgeFrame(badVersion), hasCode("UNSUPPORTED_VERSION"));

  const trailing = new Uint8Array(bytes.byteLength + 1);
  trailing.set(bytes);
  assert.throws(() => decodeBridgeFrame(trailing), hasCode("TRAILING_BYTES"));
  assert.throws(() => decodeBridgeFrame(bytes.subarray(0, bytes.byteLength - 1)), hasCode("INVALID_DATA"));
  assert.throws(
    () =>
      decodeBridgeFrame(bytes, {
        maxFrameBytes: bytes.byteLength - 1,
        maxChunkBytes: 4,
      }),
    hasCode("LIMIT_EXCEEDED"),
  );
});

test("binary frame codec enforces cancellation, continuation and chunk limits", () => {
  const columnarEntry = fixture.frames.find((entry) => entry.name === "columnar-mixed-values");
  const binaryEntry = fixture.frames.find((entry) => entry.name === "binary-terminal-chunk");
  assert.ok(columnarEntry);
  assert.ok(binaryEntry);

  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => decodeBridgeFrame(decodeHex(columnarEntry.hex), { signal: controller.signal }),
    hasCode("CANCELLED"),
  );

  const invalidColumnar = hydrateFrame(columnarEntry.expected);
  assert.equal(invalidColumnar.payload.kind, "columnar");
  if (invalidColumnar.payload.kind === "columnar") {
    invalidColumnar.payload.value.end_of_stream = true;
  }
  assert.throws(() => encodeBridgeFrame(invalidColumnar), hasCode("CONTINUATION_MISMATCH"));

  const binary = hydrateFrame(binaryEntry.expected);
  assert.equal(binary.payload.kind, "binary");
  if (binary.payload.kind === "binary") {
    binary.payload.value.payload = new Uint8Array(DEFAULT_MAX_CHUNK_BYTES + 1);
  }
  assert.throws(() => encodeBridgeFrame(binary), hasCode("LIMIT_EXCEEDED"));

  const eightByteChunk = hydrateFrame(binaryEntry.expected);
  if (eightByteChunk.payload.kind === "binary") {
    eightByteChunk.payload.value.payload = new Uint8Array(8);
  }
  const encodedChunk = encodeBridgeFrame(eightByteChunk);
  assert.throws(
    () => decodeBridgeFrame(encodedChunk, { maxChunkBytes: 4 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => encodeBridgeFrame(eightByteChunk, { maxChunkBytes: 4 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => encodeBridgeFrame(eightByteChunk, { maxFrameBytes: 16, maxChunkBytes: 32 }),
    hasCode("INVALID_DATA"),
  );
});

test("columnar frames enforce row, LOB and geometry limits on encode and decode", () => {
  const entry = fixture.frames.find((candidate) => candidate.name === "columnar-mixed-values");
  assert.ok(entry);
  const frame = hydrateFrame(entry.expected);
  const encoded = encodeBridgeFrame(frame);

  assert.throws(
    () => encodeBridgeFrame(frame, { maxRows: 2 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => decodeBridgeFrame(encoded, { maxRows: 2 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => encodeBridgeFrame(frame, { maxLobBytes: 4 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => decodeBridgeFrame(encoded, { maxLobBytes: 4 }),
    hasCode("LIMIT_EXCEEDED"),
  );

  assert.equal(frame.payload.kind, "columnar");
  if (frame.payload.kind === "columnar") {
    const geometry = frame.payload.value.page.columns.find(
      (column) => column.name === "geometry",
    )?.values[0];
    assert.ok(geometry !== null && typeof geometry === "object" && "GeometrySummary" in geometry);
    geometry.GeometrySummary["vertex-count"] = 2;
  }
  const geometryEncoded = encodeBridgeFrame(frame);
  assert.throws(
    () => encodeBridgeFrame(frame, { maxGeometryVertices: 1 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => decodeBridgeFrame(geometryEncoded, { maxGeometryVertices: 1 }),
    hasCode("LIMIT_EXCEEDED"),
  );
});

test("non-finite Float64 values are rejected on encode and decode", () => {
  const entry = fixture.frames.find((candidate) => candidate.name === "columnar-mixed-values");
  assert.ok(entry);
  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const frame = hydrateFrame(entry.expected);
    assert.equal(frame.payload.kind, "columnar");
    if (frame.payload.kind === "columnar") {
      const ratio = frame.payload.value.page.columns.find(
        (column) => column.name === "ratio",
      )?.values[0];
      assert.ok(ratio !== null && typeof ratio === "object" && "Float64" in ratio);
      ratio.Float64 = value;
    }
    assert.throws(() => encodeBridgeFrame(frame), hasCode("INVALID_DATA"));
  }

  const valid = hydrateFrame(entry.expected);
  const bytes = new Uint8Array(encodeBridgeFrame(valid));
  const needle = float64Bytes(0.5);
  let position = -1;
  for (let index = 0; index <= bytes.length - needle.length; index += 1) {
    if (needle.every((byte, offset) => bytes[index + offset] === byte)) {
      position = index;
      break;
    }
  }
  assert.ok(position >= 0);
  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const corrupted = bytes.slice();
    corrupted.set(float64Bytes(value), position);
    assert.throws(() => decodeBridgeFrame(corrupted), hasCode("INVALID_DATA"));
  }
});

test("Golden Fixture large integers remain exact beyond 2^53", () => {
  const columnar = fixture.frames.find((entry) => entry.name === "columnar-mixed-values");
  const binary = fixture.frames.find((entry) => entry.name === "binary-terminal-chunk");
  assert.ok(columnar);
  assert.ok(binary);
  const columnarFrame = hydrateFrame(columnar.expected);
  const binaryFrame = hydrateFrame(binary.expected);
  assert.equal(columnarFrame.stream_id, 9_007_199_254_740_995n);
  assert.equal(binaryFrame.stream_id, 9_007_199_254_740_999n);
  assert.equal(columnarFrame.payload.kind, "columnar");
  if (columnarFrame.payload.kind === "columnar") {
    assert.equal(columnarFrame.payload.value.sequence, 9_007_199_254_740_997n);
    const id = columnarFrame.payload.value.page.columns[0]?.values[0];
    assert.ok(id !== null && typeof id === "object" && "Int64" in id);
    assert.equal(id.Int64, 9_007_199_254_740_993n);
  }
});

test("frame protocol version is frozen at version 1", () => {
  assert.equal(BRIDGE_FRAME_LAYOUT_VERSION, 1);
});

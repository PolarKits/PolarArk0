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
import { ByteWriter, decodeHex, encodeHex } from "../src/codec/binary";
import { decodeColumnarPage, encodeColumnarPage } from "../src/codec/columnar";
import { BridgeContractError } from "../src/codec/errors";
import {
  float64FromString,
  float64ToString,
  parseBridgeFrameJson,
  stringifyBridgeFrameJson,
} from "../src/codec/wire";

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
  if ("Float64" in tagged) {
    return { Float64: float64FromString(tagged.Float64 as string) };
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
    if ("Float64" in value) {
      return { Float64: float64ToString((value as { Float64: number }).Float64) };
    }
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

test("Golden Fixtures encode and decode identically in TypeScript and Rust", () => {
  assert.equal(fixture.layoutVersion, 1);
  assert.equal(fixture.frames.length, 5);
  for (const entry of fixture.frames) {
    const fixtureBytes = decodeHex(entry.hex);
    const expected = hydrateFrame(entry.expected);
    assert.deepEqual(normalize(decodeBridgeFrame(fixtureBytes)), entry.expected, entry.name);
    assert.deepEqual(decodeBridgeFrame(fixtureBytes), expected, entry.name);
    assert.equal(encodeHex(new Uint8Array(encodeBridgeFrame(expected))), entry.hex, entry.name);
    const decoded = decodeBridgeFrame(fixtureBytes);
    assert.equal(encodeHex(new Uint8Array(encodeBridgeFrame(decoded))), entry.hex, entry.name);
    assert.deepEqual(
      JSON.parse(stringifyBridgeFrameJson(decoded)),
      entry.expected,
      `${entry.name} wire JSON`,
    );
    assert.deepEqual(
      normalize(parseBridgeFrameJson(JSON.stringify(entry.expected))),
      entry.expected,
      `${entry.name} wire parse`,
    );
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

test("non-finite Float64 values round-trip as IEEE-754 bit patterns", () => {
  const entry = fixture.frames.find((candidate) => candidate.name === "columnar-non-finite-float");
  assert.ok(entry);
  const frame = decodeBridgeFrame(decodeHex(entry.hex));
  assert.equal(frame.payload.kind, "columnar");
  if (frame.payload.kind === "columnar") {
    const values = frame.payload.value.page.columns[0]?.values;
    assert.ok(values);
    assert.deepEqual(
      values.map((value) =>
        value !== null && typeof value === "object" && "Float64" in value
          ? float64ToString(value.Float64)
          : null,
      ),
      ["0x7ff8000000000000", "0x7ff0000000000000", "0xfff0000000000000", "0x8000000000000000"],
    );
  }
  assert.deepEqual(
    JSON.parse(stringifyBridgeFrameJson(frame)),
    entry.expected,
  );
});

test("Float64 fixtures preserve exact IEEE-754 bit patterns and reject malformed input", () => {
  const entry = fixture.frames.find((candidate) => candidate.name === "columnar-float-exponents");
  assert.ok(entry);
  const frame = decodeBridgeFrame(decodeHex(entry.hex));
  assert.deepEqual(JSON.parse(stringifyBridgeFrameJson(frame)), entry.expected);
  assert.equal(frame.payload.kind, "columnar");
  if (frame.payload.kind === "columnar") {
    assert.deepEqual(
      frame.payload.value.page.columns[0]?.values.map((value) =>
        value !== null && typeof value === "object" && "Float64" in value
          ? float64ToString(value.Float64)
          : null,
      ),
      [
        "0x3ff0000000000000",
        "0x412e848000000000",
        "0x3eb0c6f7a0b5ed8d",
        "0x4341c37937e08000",
        "0x444b1ae4d6e2ef50",
        "0x3e7ad7f29abcaf48",
        "0x7e41eb2d66005835",
        "0x7ff8000000001234",
        "0x8000000000000000",
      ],
    );
  }
  assert.equal(float64ToString(float64FromString("0x7ff8000000001234")), "0x7ff8000000001234");
  assert.equal(Object.is(float64FromString("0x8000000000000000"), -0), true);
  for (const value of [
    "0x1",
    "0x000000000000000",
    "0x00000000000000000",
    "0X3ff0000000000000",
    "0x3FF0000000000000",
    "3ff0000000000000",
    "0xgg00000000000000",
    "NaN",
    "Infinity",
    "-Infinity",
    "-0",
    "0.5",
    " 0x3ff0000000000000",
  ]) {
    assert.throws(() => float64FromString(value), hasCode("INVALID_DATA"));
  }
});

test("BOM in column names and UTF-8 cells is preserved", () => {
  const entry = fixture.frames.find((candidate) => candidate.name === "columnar-bom-text");
  assert.ok(entry);
  const frame = decodeBridgeFrame(decodeHex(entry.hex));
  assert.equal(frame.payload.kind, "columnar");
  if (frame.payload.kind === "columnar") {
    const column = frame.payload.value.page.columns[0];
    assert.ok(column);
    assert.equal(column.name, "\uFEFFname");
    assert.deepEqual(column.values, [{ Utf8: "\uFEFFalpha" }]);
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

test("bigint writers reject out-of-range u64 and i64 values", () => {
  const u64 = new ByteWriter(8);
  assert.throws(() => u64.writeBigUint64(-1n), hasCode("INVALID_DATA"));
  assert.throws(() => u64.writeBigUint64(0x1_0000_0000_0000_0000n), hasCode("INVALID_DATA"));
  const i64 = new ByteWriter(8);
  assert.throws(() => i64.writeBigInt64(-0x8000_0000_0000_0001n), hasCode("INVALID_DATA"));
  assert.throws(() => i64.writeBigInt64(0x8000_0000_0000_0000n), hasCode("INVALID_DATA"));
});

test("decoding Node Buffer inputs copies continuation, binary cells and chunk payloads", () => {
  const binaryEntry = fixture.frames.find((entry) => entry.name === "binary-terminal-chunk");
  const columnarEntry = fixture.frames.find((entry) => entry.name === "columnar-mixed-values");
  assert.ok(binaryEntry);
  assert.ok(columnarEntry);

  const binaryInput = Buffer.from(decodeHex(binaryEntry.hex));
  const binary = decodeBridgeFrame(binaryInput);
  binaryInput[28] ^= 0xff;
  assert.equal(binary.payload.kind, "binary");
  if (binary.payload.kind === "binary") {
    assert.deepEqual(Array.from(binary.payload.value.payload), [0, 255, 13, 10, 80, 75]);
  }

  const columnarInput = Buffer.from(decodeHex(columnarEntry.hex));
  const columnar = decodeBridgeFrame(columnarInput);
  columnarInput[32] ^= 0xff;
  assert.equal(columnar.payload.kind, "columnar");
  if (columnar.payload.kind === "columnar") {
    assert.deepEqual(Array.from(columnar.payload.value.next_continuation ?? []), [3, 0, 0, 0, 0, 0, 0, 0]);
    const binaryCell = columnar.payload.value.page.columns
      .find((column) => column.name === "payload")
      ?.values[0];
    assert.ok(binaryCell !== null && typeof binaryCell === "object" && "Binary" in binaryCell);
    const pattern = Uint8Array.from([0, 255, 1]);
    let position = -1;
    for (let index = 0; index <= columnarInput.length - pattern.length; index += 1) {
      if (pattern.every((byte, offset) => columnarInput[index + offset] === byte)) {
        position = index;
        break;
      }
    }
    assert.ok(position >= 0);
    columnarInput[position] = 99;
    assert.deepEqual(Array.from(binaryCell.Binary), [0, 255, 1]);
  }
});

function columnarHeader(rowCount: number, columnCount: number): Uint8Array {
  const writer = new ByteWriter(14);
  writer.writeBytes(new Uint8Array([0x50, 0x4b, 0x43, 0x50]));
  writer.writeUint16(1);
  writer.writeUint32(rowCount);
  writer.writeUint32(columnCount);
  return writer.finish();
}

test("columnar decoder rejects oversized declarations before allocating payloads", () => {
  assert.throws(
    () => decodeColumnarPage(columnarHeader(3, 1), { maxRows: 2 }),
    hasCode("LIMIT_EXCEEDED"),
  );
  assert.throws(
    () => decodeColumnarPage(columnarHeader(10_000, 104), { maxCells: 1_000_000 }),
    hasCode("LIMIT_EXCEEDED"),
  );

  const lob = new ByteWriter(14 + 4 + 1 + 1 + 4 + 1 + 4);
  lob.writeBytes(new Uint8Array([0x50, 0x4b, 0x43, 0x50]));
  lob.writeUint16(1);
  lob.writeUint32(1);
  lob.writeUint32(1);
  lob.writeUint32(1);
  lob.writeBytes(new TextEncoder().encode("x"));
  lob.writeUint8(4);
  lob.writeUint32(1);
  lob.writeUint8(0);
  lob.writeUint32(100);
  assert.throws(
    () => decodeColumnarPage(lob.finish(), { maxLobBytes: 4 }),
    hasCode("LIMIT_EXCEEDED"),
  );

  const geometry = new ByteWriter(14 + 4 + 1 + 1 + 4 + 1 + 1 + 1 + 1 + 4 + 1 + 4);
  geometry.writeBytes(new Uint8Array([0x50, 0x4b, 0x43, 0x50]));
  geometry.writeUint16(1);
  geometry.writeUint32(1);
  geometry.writeUint32(1);
  geometry.writeUint32(1);
  geometry.writeBytes(new TextEncoder().encode("g"));
  geometry.writeUint8(6);
  geometry.writeUint32(1);
  geometry.writeUint8(0);
  geometry.writeUint8(0);
  geometry.writeUint8(0);
  geometry.writeUint8(0);
  geometry.writeUint32(0);
  geometry.writeUint8(1);
  geometry.writeUint32(100);
  assert.throws(
    () => decodeColumnarPage(geometry.finish(), { maxGeometryVertices: 1 }),
    hasCode("LIMIT_EXCEEDED"),
  );
});

test("duplicate column errors use the column index without echoing identifiers", () => {
  const page = {
    layout_version: 1,
    row_count: 1,
    columns: [
      { name: "secret-name", value_type: "Null" as const, values: ["Null" as const] },
      { name: "secret-name", value_type: "Null" as const, values: ["Null" as const] },
    ],
  };
  assert.throws(
    () => encodeColumnarPage(page),
    (error: unknown) =>
      error instanceof BridgeContractError &&
      error.code === "INVALID_DATA" &&
      error.message.includes("index 1") &&
      !error.message.includes("secret-name"),
  );
});

test("frame protocol version is frozen at version 1", () => {
  assert.equal(BRIDGE_FRAME_LAYOUT_VERSION, 1);
});

import type {
  BridgeFrame,
  BridgeFramePayload,
  BinaryChunk,
  ColumnarFrame,
} from "../generated/plugin-abi";
import { ByteReader, ByteWriter } from "./binary";
import {
  COLUMNAR_LAYOUT_VERSION,
  MAX_COLUMNAR_PAGE_BYTES,
  columnarEncodedLen,
  decodeColumnarPage,
  encodeColumnarPage,
} from "./columnar";
import { BridgeContractError, throwIfAborted } from "./errors";

export const BRIDGE_FRAME_MAGIC = new Uint8Array([0x50, 0x4b, 0x42, 0x46]);
export const BRIDGE_FRAME_LAYOUT_VERSION = 1;
export const BRIDGE_PAYLOAD_COLUMNAR = 1;
export const BRIDGE_PAYLOAD_BINARY = 2;
export const MAX_BRIDGE_FRAME_BYTES = MAX_COLUMNAR_PAGE_BYTES;
export const MAX_FRAME_CONTINUATION_BYTES = 16 * 1024;
export const DEFAULT_MAX_IN_FLIGHT_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_CHUNK_BYTES = 64 * 1024;
export const DEFAULT_MAX_ROWS = 10_000;
export const DEFAULT_MAX_CELLS = 1_000_000;
export const DEFAULT_MAX_LOB_BYTES = 1024 * 1024;
export const DEFAULT_MAX_GEOMETRY_VERTICES = 100_000;

const HEADER_BYTES = 19;
const COLUMNAR_PREFIX_BYTES = 13;
const BINARY_PREFIX_BYTES = 9;

export interface FrameCodecOptions {
  maxFrameBytes?: number;
  maxChunkBytes?: number;
  maxRows?: number;
  maxCells?: number;
  maxLobBytes?: number;
  maxGeometryVertices?: number;
  signal?: AbortSignal;
}

interface ResolvedFrameCodecOptions {
  maxFrameBytes: number;
  maxChunkBytes: number;
  maxRows: number;
  maxCells: number;
  maxLobBytes: number;
  maxGeometryVertices: number;
  signal: AbortSignal | undefined;
}

function resolveOptions(options: FrameCodecOptions): ResolvedFrameCodecOptions {
  const maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_IN_FLIGHT_BYTES;
  const maxChunkBytes = options.maxChunkBytes ?? DEFAULT_MAX_CHUNK_BYTES;
  const maxRows = options.maxRows ?? DEFAULT_MAX_ROWS;
  const maxCells = options.maxCells ?? DEFAULT_MAX_CELLS;
  const maxLobBytes = options.maxLobBytes ?? DEFAULT_MAX_LOB_BYTES;
  const maxGeometryVertices =
    options.maxGeometryVertices ?? DEFAULT_MAX_GEOMETRY_VERTICES;
  if (!Number.isSafeInteger(maxFrameBytes) || maxFrameBytes <= 0) {
    throw new BridgeContractError("INVALID_DATA", "maxFrameBytes must be a positive integer");
  }
  if (!Number.isSafeInteger(maxChunkBytes) || maxChunkBytes <= 0) {
    throw new BridgeContractError("INVALID_DATA", "maxChunkBytes must be a positive integer");
  }
  if (maxChunkBytes > maxFrameBytes) {
    throw new BridgeContractError(
      "INVALID_DATA",
      "maxChunkBytes cannot exceed maxFrameBytes",
    );
  }
  if (!Number.isSafeInteger(maxRows) || maxRows <= 0) {
    throw new BridgeContractError("INVALID_DATA", "maxRows must be a positive integer");
  }
  if (!Number.isSafeInteger(maxCells) || maxCells <= 0) {
    throw new BridgeContractError("INVALID_DATA", "maxCells must be a positive integer");
  }
  if (!Number.isSafeInteger(maxLobBytes) || maxLobBytes <= 0) {
    throw new BridgeContractError("INVALID_DATA", "maxLobBytes must be a positive integer");
  }
  if (!Number.isSafeInteger(maxGeometryVertices) || maxGeometryVertices <= 0) {
    throw new BridgeContractError(
      "INVALID_DATA",
      "maxGeometryVertices must be a positive integer",
    );
  }
  return {
    maxFrameBytes,
    maxChunkBytes,
    maxRows,
    maxCells,
    maxLobBytes,
    maxGeometryVertices,
    signal: options.signal,
  };
}

function checkFrameSize(length: number, options: ResolvedFrameCodecOptions): void {
  if (length > MAX_BRIDGE_FRAME_BYTES) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-frame-bytes exceeded", {
      limit: "max-frame-bytes",
      observed: BigInt(length),
    });
  }
  if (length > options.maxFrameBytes) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-in-flight-bytes exceeded", {
      limit: "max-in-flight-bytes",
      observed: BigInt(length),
    });
  }
}

function validateContinuation(continuation: Uint8Array | null): void {
  if (continuation === null) return;
  if (!(continuation instanceof Uint8Array)) {
    throw new BridgeContractError("INVALID_DATA", "continuation must be Uint8Array or null");
  }
  if (continuation.byteLength === 0 || continuation.byteLength > MAX_FRAME_CONTINUATION_BYTES) {
    throw new BridgeContractError(
      "INVALID_DATA",
      "continuation must contain between 1 byte and 16 KiB",
    );
  }
}

function validateColumnarFrame(
  frame: ColumnarFrame,
  options: ResolvedFrameCodecOptions,
): void {
  validateContinuation(frame.next_continuation);
  if (frame.end_of_stream === (frame.next_continuation !== null)) {
    throw new BridgeContractError(
      "CONTINUATION_MISMATCH",
      "columnar frame continuation does not match end-of-stream",
    );
  }
  columnarEncodedLen(frame.page);
  if (frame.page.row_count > options.maxRows) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-rows exceeded", {
      limit: "max-rows",
      observed: BigInt(frame.page.row_count),
    });
  }
  const cells = frame.page.row_count * frame.page.columns.length;
  if (!Number.isSafeInteger(cells) || cells > options.maxCells) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-cells exceeded", {
      limit: "max-cells",
      observed: BigInt(cells),
    });
  }
  const encoder = new TextEncoder();
  for (const column of frame.page.columns) {
    for (const value of column.values) {
      if (value === "Null") continue;
      if ("Utf8" in value) {
        const observed = encoder.encode(value.Utf8).byteLength;
        if (observed > options.maxLobBytes) {
          throw new BridgeContractError("LIMIT_EXCEEDED", "max-lob-bytes exceeded", {
            limit: "max-lob-bytes",
            observed: BigInt(observed),
          });
        }
      } else if ("Binary" in value) {
        if (value.Binary.byteLength > options.maxLobBytes) {
          throw new BridgeContractError("LIMIT_EXCEEDED", "max-lob-bytes exceeded", {
            limit: "max-lob-bytes",
            observed: BigInt(value.Binary.byteLength),
          });
        }
      } else if ("GeometrySummary" in value) {
        const vertices = value.GeometrySummary["vertex-count"];
        if (vertices !== null && vertices > options.maxGeometryVertices) {
          throw new BridgeContractError(
            "LIMIT_EXCEEDED",
            "max-geometry-vertices exceeded",
            {
              limit: "max-geometry-vertices",
              observed: BigInt(vertices),
            },
          );
        }
      }
    }
  }
}

function validateBinaryChunk(chunk: BinaryChunk, options: ResolvedFrameCodecOptions): void {
  if (!(chunk.payload instanceof Uint8Array)) {
    throw new BridgeContractError("INVALID_DATA", "binary chunk payload must be Uint8Array");
  }
  if (chunk.payload.byteLength > options.maxChunkBytes) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-chunk-bytes exceeded", {
      limit: "max-chunk-bytes",
      observed: BigInt(chunk.payload.byteLength),
    });
  }
}

function payloadLength(frame: BridgeFrame, options: ResolvedFrameCodecOptions): number {
  switch (frame.payload.kind) {
    case "columnar": {
      const value = frame.payload.value;
      validateColumnarFrame(value, options);
      const continuationLength = value.next_continuation?.byteLength ?? 0;
      return COLUMNAR_PREFIX_BYTES + continuationLength + columnarEncodedLen(value.page);
    }
    case "binary": {
      const value = frame.payload.value;
      validateBinaryChunk(value, options);
      return BINARY_PREFIX_BYTES + value.payload.byteLength;
    }
    default:
      throw new BridgeContractError("INVALID_DATA", "unknown bridge payload kind");
  }
}

export function encodeBridgeFrame(
  frame: BridgeFrame,
  options: FrameCodecOptions = {},
): ArrayBuffer {
  const resolved = resolveOptions(options);
  throwIfAborted(resolved.signal);
  if (frame.protocol_version !== BRIDGE_FRAME_LAYOUT_VERSION) {
    throw new BridgeContractError(
      "UNSUPPORTED_VERSION",
      `unsupported bridge frame layout version ${frame.protocol_version}`,
    );
  }
  const payloadBytes = payloadLength(frame, resolved);
  const totalBytes = HEADER_BYTES + payloadBytes;
  checkFrameSize(totalBytes, resolved);

  const writer = new ByteWriter(totalBytes);
  writer.writeBytes(BRIDGE_FRAME_MAGIC);
  writer.writeUint16(frame.protocol_version);
  writer.writeUint8(
    frame.payload.kind === "columnar" ? BRIDGE_PAYLOAD_COLUMNAR : BRIDGE_PAYLOAD_BINARY,
  );
  writer.writeBigUint64(frame.stream_id);
  writer.writeUint32(payloadBytes);

  if (frame.payload.kind === "columnar") {
    const value = frame.payload.value;
    writer.writeBigUint64(value.sequence);
    writer.writeUint8(value.end_of_stream ? 1 : 0);
    if (value.next_continuation === null) {
      writer.writeUint32(0);
    } else {
      writer.writeUint32(value.next_continuation.byteLength);
      writer.writeBytes(value.next_continuation);
    }
    writer.writeBytes(encodeColumnarPage(value.page));
  } else if (frame.payload.kind === "binary") {
    const value = frame.payload.value;
    writer.writeBigUint64(value.sequence);
    writer.writeUint8(value.end_of_stream ? 1 : 0);
    writer.writeBytes(value.payload);
  } else {
    throw new BridgeContractError("INVALID_DATA", "unknown bridge payload kind");
  }

  throwIfAborted(resolved.signal);
  return writer.finish().buffer as ArrayBuffer;
}

function normalizeInput(input: ArrayBuffer | Uint8Array): Uint8Array {
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (input instanceof Uint8Array) return input;
  throw new BridgeContractError("INVALID_DATA", "frame input must be ArrayBuffer or Uint8Array");
}

function decodeColumnarPayload(
  payload: Uint8Array,
  options: ResolvedFrameCodecOptions,
): ColumnarFrame {
  const reader = new ByteReader(payload);
  const sequence = reader.readBigUint64();
  const endOfStream = reader.readFlag();
  const continuationLength = reader.readUint32();
  if (continuationLength > MAX_FRAME_CONTINUATION_BYTES) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-continuation-bytes exceeded", {
      limit: "max-continuation-bytes",
      observed: BigInt(continuationLength),
    });
  }
  const nextContinuation =
    continuationLength === 0 ? null : Uint8Array.from(reader.take(continuationLength));
  const page = decodeColumnarPage(reader.takeRest(), {
    maxRows: options.maxRows,
    maxCells: options.maxCells,
    maxLobBytes: options.maxLobBytes,
    maxGeometryVertices: options.maxGeometryVertices,
  });
  const frame: ColumnarFrame = {
    sequence,
    end_of_stream: endOfStream,
    next_continuation: nextContinuation,
    page,
  };
  validateColumnarFrame(frame, options);
  return frame;
}

function decodeBinaryPayload(payload: Uint8Array, options: ResolvedFrameCodecOptions): BinaryChunk {
  const reader = new ByteReader(payload);
  const sequence = reader.readBigUint64();
  const endOfStream = reader.readFlag();
  const payloadLength = reader.remaining;
  if (payloadLength > options.maxChunkBytes) {
    throw new BridgeContractError("LIMIT_EXCEEDED", "max-chunk-bytes exceeded", {
      limit: "max-chunk-bytes",
      observed: BigInt(payloadLength),
    });
  }
  const chunk: BinaryChunk = {
    sequence,
    end_of_stream: endOfStream,
    payload: Uint8Array.from(reader.takeRest()),
  };
  return chunk;
}

export function decodeBridgeFrame(
  input: ArrayBuffer | Uint8Array,
  options: FrameCodecOptions = {},
): BridgeFrame {
  const resolved = resolveOptions(options);
  throwIfAborted(resolved.signal);
  const bytes = normalizeInput(input);
  checkFrameSize(bytes.byteLength, resolved);
  if (bytes.byteLength < HEADER_BYTES) {
    throw new BridgeContractError("INVALID_DATA", "unexpected end of bridge frame header");
  }
  const reader = new ByteReader(bytes);
  const magic = reader.take(BRIDGE_FRAME_MAGIC.byteLength);
  if (!magic.every((byte, index) => byte === BRIDGE_FRAME_MAGIC[index])) {
    throw new BridgeContractError("INVALID_MAGIC", "invalid bridge frame magic");
  }
  const protocolVersion = reader.readUint16();
  if (protocolVersion !== BRIDGE_FRAME_LAYOUT_VERSION) {
    throw new BridgeContractError(
      "UNSUPPORTED_VERSION",
      `unsupported bridge frame layout version ${protocolVersion}`,
    );
  }
  const payloadKind = reader.readUint8();
  const streamId = reader.readBigUint64();
  const payloadLength = reader.readUint32();
  if (payloadLength > reader.remaining) {
    throw new BridgeContractError(
      "INVALID_DATA",
      "declared payload length exceeds input",
    );
  }
  if (payloadLength < reader.remaining) {
    throw new BridgeContractError("TRAILING_BYTES", "bridge frame has trailing bytes");
  }
  const payloadBytes = reader.take(payloadLength);
  let payload: BridgeFramePayload;
  switch (payloadKind) {
    case BRIDGE_PAYLOAD_COLUMNAR:
      payload = { kind: "columnar", value: decodeColumnarPayload(payloadBytes, resolved) };
      break;
    case BRIDGE_PAYLOAD_BINARY:
      payload = { kind: "binary", value: decodeBinaryPayload(payloadBytes, resolved) };
      break;
    default:
      throw new BridgeContractError(
        "INVALID_DATA",
        `unknown bridge payload kind ${payloadKind}`,
      );
  }
  throwIfAborted(resolved.signal);
  return { protocol_version: protocolVersion, stream_id: streamId, payload };
}

export { COLUMNAR_LAYOUT_VERSION };

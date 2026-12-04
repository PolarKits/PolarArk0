import type {
  BinaryChunk,
  BridgeFrame,
  BridgeFramePayload,
  BridgeFramePayloadWire,
  BridgeFrameWire,
  Column,
  ColumnarFrame,
  ColumnarFrameWire,
  ColumnarPage,
  ColumnarPageWire,
  ColumnValue,
  ColumnValueWire,
  ColumnWire,
  GeometryRef,
  GeometryRefWire,
} from "../generated/plugin-abi";
import { columnarEncodedLen } from "./columnar";
import { BridgeContractError } from "./errors";

function invalid(message: string): never {
  throw new BridgeContractError("INVALID_DATA", message);
}

export function float64ToString(value: number): string {
  if (typeof value !== "number") invalid("Float64 value must be a number");
  const view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, value, false);
  return `0x${view.getBigUint64(0, false).toString(16).padStart(16, "0")}`;
}

export function float64FromString(value: string): number {
  if (typeof value !== "string" || !/^0x[0-9a-f]{16}$/.test(value)) {
    invalid("Float64 wire value must be 0x followed by 16 lowercase hexadecimal digits");
  }
  const view = new DataView(new ArrayBuffer(8));
  view.setBigUint64(0, BigInt(value), false);
  return view.getFloat64(0, false);
}

function parseU64(value: string): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value)) {
    invalid("invalid u64 wire value");
  }
  const parsed = BigInt(value);
  if (parsed < 0n || parsed > 0xffff_ffff_ffff_ffffn) invalid("u64 wire value is out of range");
  return parsed;
}

function parseI64(value: string): bigint {
  if (typeof value !== "string" || !/^(-?(0|[1-9][0-9]*))$/.test(value)) {
    invalid("invalid i64 wire value");
  }
  const parsed = BigInt(value);
  if (parsed < -0x8000_0000_0000_0000n || parsed > 0x7fff_ffff_ffff_ffffn) {
    invalid("i64 wire value is out of range");
  }
  return parsed;
}

function bytesFromWire(value: number[]): Uint8Array {
  if (!Array.isArray(value) || value.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
    invalid("invalid byte array wire value");
  }
  return Uint8Array.from(value);
}

function geometryToWire(value: GeometryRef): GeometryRefWire {
  return {
    srid: value.srid,
    kind: value.kind,
    bbox: value.bbox,
    "byte-len": value["byte-len"],
    "vertex-count": value["vertex-count"],
  };
}

function geometryFromWire(value: GeometryRefWire): GeometryRef {
  if (value.bbox !== null) {
    if (
      !Array.isArray(value.bbox) ||
      value.bbox.length !== 4 ||
      value.bbox.some((coordinate) => typeof coordinate !== "number" || !Number.isFinite(coordinate)) ||
      value.bbox[0]! > value.bbox[2]! ||
      value.bbox[1]! > value.bbox[3]!
    ) {
      invalid("geometry bbox must contain four finite ordered coordinates");
    }
  }
  return {
    srid: value.srid,
    kind: value.kind,
    bbox: value.bbox,
    "byte-len": value["byte-len"],
    "vertex-count": value["vertex-count"],
  };
}

function columnValueToWire(value: ColumnValue): ColumnValueWire {
  if (value === "Null") return "Null";
  if ("Boolean" in value) return { Boolean: value.Boolean };
  if ("Int64" in value) return { Int64: value.Int64.toString() };
  if ("Float64" in value) return { Float64: float64ToString(value.Float64) };
  if ("Utf8" in value) return { Utf8: value.Utf8 };
  if ("Binary" in value) return { Binary: Array.from(value.Binary) };
  if ("GeometrySummary" in value) return { GeometrySummary: geometryToWire(value.GeometrySummary) };
  return invalid("unknown column value variant");
}

function columnValueFromWire(value: ColumnValueWire): ColumnValue {
  if (value === "Null") return value;
  if ("Boolean" in value) return { Boolean: value.Boolean };
  if ("Int64" in value) return { Int64: parseI64(value.Int64) };
  if ("Float64" in value) return { Float64: float64FromString(value.Float64) };
  if ("Utf8" in value) return { Utf8: value.Utf8 };
  if ("Binary" in value) return { Binary: bytesFromWire(value.Binary) };
  if ("GeometrySummary" in value) return { GeometrySummary: geometryFromWire(value.GeometrySummary) };
  return invalid("unknown column value wire variant");
}

function columnToWire(value: Column): ColumnWire {
  return {
    name: value.name,
    value_type: value.value_type,
    values: value.values.map(columnValueToWire),
  };
}

function columnFromWire(value: ColumnWire): Column {
  return {
    name: value.name,
    value_type: value.value_type,
    values: value.values.map(columnValueFromWire),
  };
}

function pageToWire(value: ColumnarPage): ColumnarPageWire {
  return {
    layout_version: value.layout_version,
    row_count: value.row_count,
    columns: value.columns.map(columnToWire),
  };
}

function pageFromWire(value: ColumnarPageWire): ColumnarPage {
  const page: ColumnarPage = {
    layout_version: value.layout_version,
    row_count: value.row_count,
    columns: value.columns.map(columnFromWire),
  };
  columnarEncodedLen(page);
  return page;
}

function columnarFrameToWire(value: ColumnarFrame): ColumnarFrameWire {
  return {
    sequence: value.sequence.toString(),
    end_of_stream: value.end_of_stream,
    next_continuation:
      value.next_continuation === null ? null : Array.from(value.next_continuation),
    page: pageToWire(value.page),
  };
}

function columnarFrameFromWire(value: ColumnarFrameWire): ColumnarFrame {
  return {
    sequence: parseU64(value.sequence),
    end_of_stream: value.end_of_stream,
    next_continuation:
      value.next_continuation === null ? null : bytesFromWire(value.next_continuation),
    page: pageFromWire(value.page),
  };
}

function binaryChunkToWire(value: BinaryChunk) {
  return {
    sequence: value.sequence.toString(),
    end_of_stream: value.end_of_stream,
    payload: Array.from(value.payload),
  };
}

function binaryChunkFromWire(value: {
  sequence: string;
  end_of_stream: boolean;
  payload: number[];
}): BinaryChunk {
  return {
    sequence: parseU64(value.sequence),
    end_of_stream: value.end_of_stream,
    payload: bytesFromWire(value.payload),
  };
}

function payloadToWire(value: BridgeFramePayload): BridgeFramePayloadWire {
  return value.kind === "columnar"
    ? { kind: "columnar", value: columnarFrameToWire(value.value) }
    : { kind: "binary", value: binaryChunkToWire(value.value) };
}

function payloadFromWire(value: BridgeFramePayloadWire): BridgeFramePayload {
  return value.kind === "columnar"
    ? { kind: "columnar", value: columnarFrameFromWire(value.value) }
    : { kind: "binary", value: binaryChunkFromWire(value.value) };
}

export function bridgeFrameToWire(value: BridgeFrame): BridgeFrameWire {
  return {
    protocol_version: value.protocol_version,
    stream_id: value.stream_id.toString(),
    payload: payloadToWire(value.payload),
  };
}

export function bridgeFrameFromWire(value: BridgeFrameWire): BridgeFrame {
  return {
    protocol_version: value.protocol_version,
    stream_id: parseU64(value.stream_id),
    payload: payloadFromWire(value.payload),
  };
}

export function parseBridgeFrameJson(text: string): BridgeFrame {
  return bridgeFrameFromWire(JSON.parse(text) as BridgeFrameWire);
}

export function stringifyBridgeFrameJson(value: BridgeFrame): string {
  return JSON.stringify(bridgeFrameToWire(value));
}

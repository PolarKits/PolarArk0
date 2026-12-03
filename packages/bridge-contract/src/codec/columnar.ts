import type {
  Column,
  ColumnType,
  ColumnValue,
  ColumnarPage,
  GeometryKind,
  GeometryRef,
} from "../generated/plugin-abi";
import { ByteReader, ByteWriter } from "./binary";
import { BridgeContractError } from "./errors";

export const COLUMNAR_MAGIC = new Uint8Array([0x50, 0x4b, 0x43, 0x50]);
export const COLUMNAR_LAYOUT_VERSION = 1;
export const MAX_COLUMNAR_PAGE_BYTES = 64 * 1024 * 1024;
export const MAX_COLUMNS = 4096;
export const MAX_ROWS = 1_000_000;
export const MAX_CELLS = 1_048_576;
export const MAX_COLUMN_NAME_BYTES = 256;
export const MAX_VALUE_BYTES = 16 * 1024 * 1024;

const HEADER_BYTES = 14;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface ColumnarDecodeLimits {
  maxRows?: number;
  maxCells?: number;
  maxLobBytes?: number;
  maxGeometryVertices?: number;
}

const columnTypeTags: Record<ColumnType, number> = {
  Null: 0,
  Boolean: 1,
  Int64: 2,
  Float64: 3,
  Utf8: 4,
  Binary: 5,
  GeometrySummary: 6,
};

const columnTypesByTag: ColumnType[] = [
  "Null",
  "Boolean",
  "Int64",
  "Float64",
  "Utf8",
  "Binary",
  "GeometrySummary",
];

const geometryKindTags: Record<GeometryKind, number> = {
  point: 0,
  "line-string": 1,
  polygon: 2,
  "multi-point": 3,
  "multi-line-string": 4,
  "multi-polygon": 5,
  "geometry-collection": 6,
  unknown: 7,
};

const geometryKindsByTag: GeometryKind[] = [
  "point",
  "line-string",
  "polygon",
  "multi-point",
  "multi-line-string",
  "multi-polygon",
  "geometry-collection",
  "unknown",
];

function invalid(message: string): never {
  throw new BridgeContractError("INVALID_DATA", message);
}

function limit(name: string, observed: number): never {
  throw new BridgeContractError("LIMIT_EXCEEDED", `${name} exceeded`, {
    limit: name,
    observed: BigInt(observed),
  });
}

function checkedAdd(left: number, right: number): number {
  const value = left + right;
  if (!Number.isSafeInteger(value) || value > MAX_COLUMNAR_PAGE_BYTES) {
    limit("max-page-bytes", value);
  }
  return value;
}

function uint32(value: number, label: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    invalid(`${label} must be an unsigned 32-bit integer`);
  }
  return value;
}

function int32(value: number, label: string): number {
  if (!Number.isInteger(value) || value < -0x8000_0000 || value > 0x7fff_ffff) {
    invalid(`${label} must be a signed 32-bit integer`);
  }
  return value;
}

function variant(value: ColumnValue): Exclude<ColumnValue, "Null"> {
  if (typeof value === "string" || value === null || typeof value !== "object") {
    invalid("column value must be a tagged object or Null");
  }
  const keys = Object.keys(value);
  if (keys.length !== 1) invalid("column value must contain exactly one variant");
  return value;
}

function valueType(value: ColumnValue): ColumnType | null {
  if (value === "Null") return null;
  const tagged = variant(value);
  if ("Boolean" in tagged) {
    if (typeof tagged.Boolean !== "boolean") invalid("Boolean value must be boolean");
    return "Boolean";
  }
  if ("Int64" in tagged) {
    if (typeof tagged.Int64 !== "bigint") invalid("Int64 value must be bigint");
    return "Int64";
  }
  if ("Float64" in tagged) {
    if (typeof tagged.Float64 !== "number") invalid("Float64 value must be a number");
    return "Float64";
  }
  if ("Utf8" in tagged) {
    if (typeof tagged.Utf8 !== "string") invalid("Utf8 value must be a string");
    return "Utf8";
  }
  if ("Binary" in tagged) {
    if (!(tagged.Binary instanceof Uint8Array)) invalid("Binary value must be Uint8Array");
    return "Binary";
  }
  if ("GeometrySummary" in tagged) {
    validateGeometry(tagged.GeometrySummary);
    return "GeometrySummary";
  }
  return invalid("unknown column value variant");
}

function validateGeometry(geometry: GeometryRef): void {
  if (geometry === null || typeof geometry !== "object") invalid("invalid geometry summary");
  if (!(geometry.kind in geometryKindTags)) invalid("unknown geometry kind");
  if (geometry.srid !== null) int32(geometry.srid, "geometry srid");
  uint32(geometry["byte-len"], "geometry byte-len");
  if (geometry["vertex-count"] !== null) {
    uint32(geometry["vertex-count"], "geometry vertex-count");
  }
  if (geometry.bbox !== null) {
    if (
      !Array.isArray(geometry.bbox) ||
      geometry.bbox.length !== 4 ||
      geometry.bbox.some((coordinate) => typeof coordinate !== "number" || !Number.isFinite(coordinate))
    ) {
      invalid("geometry bbox must contain four finite numbers");
    }
    if (geometry.bbox[0]! > geometry.bbox[2]! || geometry.bbox[1]! > geometry.bbox[3]!) {
      invalid("geometry bbox must be [min-x, min-y, max-x, max-y]");
    }
  }
  const runtimeGeometry = geometry as GeometryRef & { wkb?: unknown };
  if (runtimeGeometry.wkb !== undefined && runtimeGeometry.wkb !== null) {
    invalid("WKB must use the explicit binary preview stream");
  }
}

function binaryValue(value: ColumnValue): Uint8Array {
  const tagged = variant(value);
  if (!("Binary" in tagged) || !(tagged.Binary instanceof Uint8Array)) {
    invalid("expected Binary column value");
  }
  return tagged.Binary;
}

function geometryValue(value: ColumnValue): GeometryRef {
  const tagged = variant(value);
  if (!("GeometrySummary" in tagged)) invalid("expected GeometrySummary column value");
  return tagged.GeometrySummary;
}

function valueLength(value: ColumnValue): number {
  const type = valueType(value);
  switch (type) {
    case null:
      return 0;
    case "Boolean":
      return 1;
    case "Int64":
    case "Float64":
      return 8;
    case "Utf8": {
      const tagged = variant(value) as { Utf8: string };
      const length = textEncoder.encode(tagged.Utf8).byteLength;
      if (length > MAX_VALUE_BYTES) limit("max-value-bytes", length);
      return checkedAdd(4, length);
    }
    case "Binary": {
      const length = binaryValue(value).byteLength;
      if (length > MAX_VALUE_BYTES) limit("max-value-bytes", length);
      return checkedAdd(4, length);
    }
    case "GeometrySummary": {
      const geometry = geometryValue(value);
      let length = 8;
      if (geometry.srid !== null) length += 4;
      if (geometry.bbox !== null) length += 32;
      if (geometry["vertex-count"] !== null) length += 4;
      return length;
    }
    default:
      return invalid("unknown column value type");
  }
}

export function columnarEncodedLen(page: ColumnarPage): number {
  if (page.layout_version !== COLUMNAR_LAYOUT_VERSION) {
    throw new BridgeContractError(
      "UNSUPPORTED_VERSION",
      `unsupported columnar layout version ${page.layout_version}`,
    );
  }
  uint32(page.row_count, "row_count");
  if (page.row_count > MAX_ROWS) limit("max-rows", page.row_count);
  if (!Array.isArray(page.columns) || page.columns.length > MAX_COLUMNS) {
    limit("max-columns", page.columns?.length ?? 0);
  }
  const cells = page.row_count * page.columns.length;
  if (!Number.isSafeInteger(cells) || cells > MAX_CELLS) limit("max-cells", cells);

  let length = HEADER_BYTES;
  const names = new Set<string>();
  for (const [columnIndex, column] of page.columns.entries()) {
    if (typeof column.name !== "string") invalid("column name must be a string");
    const nameLength = textEncoder.encode(column.name).byteLength;
    if (nameLength === 0 || nameLength > MAX_COLUMN_NAME_BYTES) {
      invalid("column name is empty or exceeds 256 bytes");
    }
    if (names.has(column.name)) invalid(`duplicate column name at index ${columnIndex}`);
    names.add(column.name);
    if (!(column.value_type in columnTypeTags)) invalid("unknown column type");
    if (!Array.isArray(column.values) || column.values.length !== page.row_count) {
      invalid(`column at index ${columnIndex} value count does not match row_count`);
    }
    const bitmapLength = Math.ceil(page.row_count / 8);
    length = checkedAdd(length, 4);
    length = checkedAdd(length, nameLength);
    length = checkedAdd(length, 1);
    length = checkedAdd(length, 4);
    length = checkedAdd(length, bitmapLength);
    for (const value of column.values) {
      const actualType = valueType(value);
      if (actualType !== null && actualType !== column.value_type) {
        invalid(`column at index ${columnIndex} contains a value that does not match ${column.value_type}`);
      }
      length = checkedAdd(length, valueLength(value));
    }
  }
  return length;
}

function writeGeometry(writer: ByteWriter, geometry: GeometryRef): void {
  validateGeometry(geometry);
  writer.writeUint8(geometryKindTags[geometry.kind]);
  if (geometry.srid === null) {
    writer.writeUint8(0);
  } else {
    writer.writeUint8(1);
    writer.writeInt32(geometry.srid);
  }
  if (geometry.bbox === null) {
    writer.writeUint8(0);
  } else {
    writer.writeUint8(1);
    for (const coordinate of geometry.bbox) writer.writeFloat64(coordinate);
  }
  writer.writeUint32(geometry["byte-len"]);
  if (geometry["vertex-count"] === null) {
    writer.writeUint8(0);
  } else {
    writer.writeUint8(1);
    writer.writeUint32(geometry["vertex-count"]);
  }
}

function writeValue(writer: ByteWriter, columnType: ColumnType, value: ColumnValue): void {
  if (value === "Null") return;
  const tagged = variant(value);
  switch (columnType) {
    case "Null":
      return;
    case "Boolean":
      writer.writeUint8((tagged as { Boolean: boolean }).Boolean ? 1 : 0);
      return;
    case "Int64":
      writer.writeBigInt64((tagged as { Int64: bigint }).Int64);
      return;
    case "Float64":
      writer.writeFloat64((tagged as { Float64: number }).Float64);
      return;
    case "Utf8": {
      const bytes = textEncoder.encode((tagged as { Utf8: string }).Utf8);
      writer.writeUint32(bytes.byteLength);
      writer.writeBytes(bytes);
      return;
    }
    case "Binary": {
      const bytes = binaryValue(value);
      writer.writeUint32(bytes.byteLength);
      writer.writeBytes(bytes);
      return;
    }
    case "GeometrySummary":
      writeGeometry(writer, geometryValue(value));
      return;
  }
}

export function encodeColumnarPage(page: ColumnarPage): Uint8Array {
  const encodedLength = columnarEncodedLen(page);
  const writer = new ByteWriter(encodedLength);
  writer.writeBytes(COLUMNAR_MAGIC);
  writer.writeUint16(page.layout_version);
  writer.writeUint32(page.row_count);
  writer.writeUint32(page.columns.length);
  for (const column of page.columns) {
    const name = textEncoder.encode(column.name);
    writer.writeUint32(name.byteLength);
    writer.writeBytes(name);
    writer.writeUint8(columnTypeTags[column.value_type]);
    const bitmapLength = Math.ceil(page.row_count / 8);
    const bitmap = new Uint8Array(bitmapLength);
    for (let index = 0; index < column.values.length; index += 1) {
      if (column.values[index] === "Null") bitmap[index >> 3]! |= 1 << (index & 7);
    }
    writer.writeUint32(bitmap.byteLength);
    writer.writeBytes(bitmap);
    for (const value of column.values) writeValue(writer, column.value_type, value);
  }
  return writer.finish();
}

function readBytes(
  reader: ByteReader,
  maximum: number,
  label: string,
  maxLobBytes: number | undefined,
): Uint8Array {
  const length = reader.readUint32();
  if (maxLobBytes !== undefined && length > maxLobBytes) limit("max-lob-bytes", length);
  if (length > maximum) limit(label, length);
  return reader.take(length);
}

function readGeometry(
  reader: ByteReader,
  maxGeometryVertices: number | undefined,
): GeometryRef {
  const kindTag = reader.readUint8();
  const kind = geometryKindsByTag[kindTag];
  if (kind === undefined) invalid(`unknown geometry kind tag ${kindTag}`);
  let srid: number | null;
  switch (reader.readUint8()) {
    case 0:
      srid = null;
      break;
    case 1:
      srid = reader.readInt32();
      break;
    default:
      return invalid("invalid SRID option tag");
  }
  let bbox: [number, number, number, number] | null;
  switch (reader.readUint8()) {
    case 0:
      bbox = null;
      break;
    case 1:
      bbox = [reader.readFloat64(), reader.readFloat64(), reader.readFloat64(), reader.readFloat64()];
      break;
    default:
      return invalid("invalid bbox option tag");
  }
  const byteLength = reader.readUint32();
  let vertexCount: number | null;
  switch (reader.readUint8()) {
    case 0:
      vertexCount = null;
      break;
    case 1:
      vertexCount = reader.readUint32();
      break;
    default:
      return invalid("invalid vertex-count option tag");
  }
  if (
    maxGeometryVertices !== undefined &&
    vertexCount !== null &&
    vertexCount > maxGeometryVertices
  ) {
    limit("max-geometry-vertices", vertexCount);
  }
  const geometry: GeometryRef = {
    srid,
    kind,
    bbox,
    "byte-len": byteLength,
    "vertex-count": vertexCount,
  };
  validateGeometry(geometry);
  return geometry;
}

function readValue(
  reader: ByteReader,
  type: ColumnType,
  limits: ColumnarDecodeLimits,
): ColumnValue {
  switch (type) {
    case "Null":
      return "Null";
    case "Boolean": {
      const value = reader.readUint8();
      if (value === 0) return { Boolean: false };
      if (value === 1) return { Boolean: true };
      return invalid(`invalid boolean tag ${value}`);
    }
    case "Int64":
      return { Int64: reader.readBigInt64() };
    case "Float64":
      return { Float64: reader.readFloat64() };
    case "Utf8": {
      const bytes = readBytes(reader, MAX_VALUE_BYTES, "max-value-bytes", limits.maxLobBytes);
      try {
        return { Utf8: textDecoder.decode(bytes) };
      } catch {
        return invalid("invalid UTF-8 value");
      }
    }
    case "Binary":
      return {
        Binary: Uint8Array.from(
          readBytes(reader, MAX_VALUE_BYTES, "max-value-bytes", limits.maxLobBytes),
        ),
      };
    case "GeometrySummary":
      return { GeometrySummary: readGeometry(reader, limits.maxGeometryVertices) };
  }
}

export function decodeColumnarPage(
  input: Uint8Array,
  limits: ColumnarDecodeLimits = {},
): ColumnarPage {
  if (input.byteLength > MAX_COLUMNAR_PAGE_BYTES) limit("max-page-bytes", input.byteLength);
  if (input.byteLength < COLUMNAR_MAGIC.byteLength) {
    throw new BridgeContractError("INVALID_MAGIC", "invalid columnar page magic");
  }
  const reader = new ByteReader(input);
  const magic = reader.take(COLUMNAR_MAGIC.byteLength);
  if (!magic.every((byte, index) => byte === COLUMNAR_MAGIC[index])) {
    throw new BridgeContractError("INVALID_MAGIC", "invalid columnar page magic");
  }
  const layoutVersion = reader.readUint16();
  if (layoutVersion !== COLUMNAR_LAYOUT_VERSION) {
    throw new BridgeContractError(
      "UNSUPPORTED_VERSION",
      `unsupported columnar layout version ${layoutVersion}`,
    );
  }
  const rowCount = reader.readUint32();
  const columnCount = reader.readUint32();
  if (limits.maxRows !== undefined && rowCount > limits.maxRows) limit("max-rows", rowCount);
  if (
    limits.maxCells !== undefined &&
    rowCount * columnCount > limits.maxCells
  ) {
    limit("max-cells", rowCount * columnCount);
  }
  if (rowCount > MAX_ROWS) limit("max-rows", rowCount);
  if (columnCount > MAX_COLUMNS) limit("max-columns", columnCount);
  const cells = rowCount * columnCount;
  if (!Number.isSafeInteger(cells) || cells > MAX_CELLS) limit("max-cells", cells);

  const columns: Column[] = [];
  const names = new Set<string>();
  for (let columnIndex = 0; columnIndex < columnCount; columnIndex += 1) {
    const nameLength = reader.readUint32();
    if (nameLength === 0 || nameLength > MAX_COLUMN_NAME_BYTES) {
      invalid("column name is empty or exceeds 256 bytes");
    }
    let name: string;
    try {
      name = textDecoder.decode(reader.take(nameLength));
    } catch {
      return invalid("invalid UTF-8 column name");
    }
    if (names.has(name)) invalid(`duplicate column name at index ${columnIndex}`);
    names.add(name);
    const typeTag = reader.readUint8();
    const valueType = columnTypesByTag[typeTag];
    if (valueType === undefined) invalid(`unknown column type tag ${typeTag}`);
    const bitmapLength = reader.readUint32();
    const expectedBitmapLength = Math.ceil(rowCount / 8);
    if (bitmapLength !== expectedBitmapLength) {
      invalid("null bitmap length does not match row count");
    }
    const bitmap = reader.take(bitmapLength);
    const values: ColumnValue[] = [];
    for (let row = 0; row < rowCount; row += 1) {
      const isNull = (bitmap[row >> 3]! & (1 << (row & 7))) !== 0;
      values.push(isNull ? "Null" : readValue(reader, valueType, limits));
    }
    columns.push({ name, value_type: valueType, values });
  }
  if (reader.remaining !== 0) {
    throw new BridgeContractError("TRAILING_BYTES", "columnar page has trailing bytes");
  }
  const page: ColumnarPage = {
    layout_version: layoutVersion,
    row_count: rowCount,
    columns,
  };
  if (columnarEncodedLen(page) !== input.byteLength) invalid("columnar page length mismatch");
  return page;
}

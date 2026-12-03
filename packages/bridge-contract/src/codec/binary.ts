import { BridgeContractError } from "./errors";

export class ByteWriter {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;
  private offset = 0;

  constructor(capacity: number) {
    if (!Number.isSafeInteger(capacity) || capacity < 0) {
      throw new BridgeContractError("INVALID_DATA", "invalid byte buffer capacity");
    }
    this.bytes = new Uint8Array(capacity);
    this.view = new DataView(this.bytes.buffer);
  }

  get length(): number {
    return this.offset;
  }

  ensure(additional: number): void {
    const end = this.offset + additional;
    if (!Number.isSafeInteger(end) || end > this.bytes.byteLength) {
      throw new BridgeContractError("INVALID_DATA", "internal byte buffer overflow");
    }
  }

  writeUint8(value: number): void {
    this.ensure(1);
    this.bytes[this.offset++] = value;
  }

  writeUint16(value: number): void {
    this.ensure(2);
    this.view.setUint16(this.offset, value, true);
    this.offset += 2;
  }

  writeUint32(value: number): void {
    this.ensure(4);
    this.view.setUint32(this.offset, value, true);
    this.offset += 4;
  }

  writeInt32(value: number): void {
    this.ensure(4);
    this.view.setInt32(this.offset, value, true);
    this.offset += 4;
  }

  writeBigUint64(value: bigint): void {
    if (typeof value !== "bigint" || value < 0n || value > 0xffff_ffff_ffff_ffffn) {
      throw new BridgeContractError("INVALID_DATA", "u64 value is out of range");
    }
    this.ensure(8);
    this.view.setBigUint64(this.offset, value, true);
    this.offset += 8;
  }

  writeBigInt64(value: bigint): void {
    if (
      typeof value !== "bigint" ||
      value < -0x8000_0000_0000_0000n ||
      value > 0x7fff_ffff_ffff_ffffn
    ) {
      throw new BridgeContractError("INVALID_DATA", "i64 value is out of range");
    }
    this.ensure(8);
    this.view.setBigInt64(this.offset, value, true);
    this.offset += 8;
  }

  writeFloat64(value: number): void {
    this.ensure(8);
    this.view.setFloat64(this.offset, value, true);
    this.offset += 8;
  }

  writeBytes(value: Uint8Array): void {
    this.ensure(value.byteLength);
    this.bytes.set(value, this.offset);
    this.offset += value.byteLength;
  }

  finish(): Uint8Array {
    if (this.offset !== this.bytes.byteLength) {
      throw new BridgeContractError("INVALID_DATA", "encoded byte length mismatch");
    }
    return this.bytes;
  }
}

export class ByteReader {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;
  private offset = 0;

  constructor(input: Uint8Array) {
    this.bytes = input;
    this.view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  }

  get remaining(): number {
    return this.bytes.byteLength - this.offset;
  }

  take(length: number): Uint8Array {
    if (!Number.isSafeInteger(length) || length < 0 || length > this.remaining) {
      throw new BridgeContractError("INVALID_DATA", "unexpected end of binary input");
    }
    const value = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  takeRest(): Uint8Array {
    const value = this.bytes.subarray(this.offset);
    this.offset = this.bytes.byteLength;
    return value;
  }

  readUint8(): number {
    return this.take(1)[0] ?? 0;
  }

  readUint16(): number {
    const bytes = this.take(2);
    return this.view.getUint16(bytes.byteOffset - this.bytes.byteOffset, true);
  }

  readUint32(): number {
    const bytes = this.take(4);
    return this.view.getUint32(bytes.byteOffset - this.bytes.byteOffset, true);
  }

  readInt32(): number {
    const bytes = this.take(4);
    return this.view.getInt32(bytes.byteOffset - this.bytes.byteOffset, true);
  }

  readBigUint64(): bigint {
    const bytes = this.take(8);
    return this.view.getBigUint64(bytes.byteOffset - this.bytes.byteOffset, true);
  }

  readBigInt64(): bigint {
    const bytes = this.take(8);
    return this.view.getBigInt64(bytes.byteOffset - this.bytes.byteOffset, true);
  }

  readFloat64(): number {
    const bytes = this.take(8);
    return this.view.getFloat64(bytes.byteOffset - this.bytes.byteOffset, true);
  }

  readFlag(): boolean {
    const value = this.readUint8();
    if (value === 0) return false;
    if (value === 1) return true;
    throw new BridgeContractError("INVALID_DATA", `invalid boolean flag ${value}`);
  }
}

const HEX = "0123456789abcdef";

export function encodeHex(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) {
    output += HEX[(byte >> 4) & 0x0f];
    output += HEX[byte & 0x0f];
  }
  return output;
}

export function decodeHex(value: string): Uint8Array {
  if (value.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(value)) {
    throw new BridgeContractError("INVALID_DATA", "invalid hexadecimal fixture");
  }
  const output = new Uint8Array(value.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

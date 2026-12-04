export type BridgeContractErrorCode =
  | "INVALID_MAGIC"
  | "UNSUPPORTED_VERSION"
  | "INVALID_DATA"
  | "LIMIT_EXCEEDED"
  | "TRAILING_BYTES"
  | "CONTINUATION_MISMATCH"
  | "CANCELLED";

export class BridgeContractError extends Error {
  readonly code: BridgeContractErrorCode;
  readonly limit: string | undefined;
  readonly observed: bigint | undefined;

  constructor(
    code: BridgeContractErrorCode,
    message: string,
    details: { limit?: string; observed?: bigint } = {},
  ) {
    super(message);
    this.name = "BridgeContractError";
    this.code = code;
    this.limit = details.limit;
    this.observed = details.observed;
  }
}

export function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new BridgeContractError("CANCELLED", "bridge operation cancelled");
  }
}

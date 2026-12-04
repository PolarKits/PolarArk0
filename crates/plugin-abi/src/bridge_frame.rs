//! Versioned binary frames used between the Rust host and the TypeScript bridge.
//!
//! Large columnar pages and terminal byte chunks are wrapped in a small framed
//! envelope. The layout is frozen by the shared Golden Fixtures in
//! `packages/bridge-contract/fixtures/bridge-frames.json`.

use thiserror::Error;
use ts_rs::TS;

use crate::bridge_dto::{BinaryChunk, CancellationToken, StreamLimits};
use crate::columnar::{ColumnValue, ColumnarError, ColumnarPage, MAX_COLUMAR_PAGE_BYTES};
use crate::error::AbiError;

pub const BRIDGE_FRAME_MAGIC: [u8; 4] = *b"PKBF";
pub const BRIDGE_FRAME_LAYOUT_VERSION: u16 = 1;
pub const MAX_BRIDGE_FRAME_BYTES: usize = MAX_COLUMAR_PAGE_BYTES;
pub const MAX_FRAME_CONTINUATION_BYTES: usize = 16 * 1024;
pub const BRIDGE_PAYLOAD_COLUMNAR: u8 = 1;
pub const BRIDGE_PAYLOAD_BINARY: u8 = 2;

const HEADER_BYTES: usize = 4 + 2 + 1 + 8 + 4;
const COLUMNAR_PREFIX_BYTES: usize = 8 + 1 + 4;
const BINARY_PREFIX_BYTES: usize = 8 + 1;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BridgeFrameError {
    #[error("invalid bridge frame magic")]
    InvalidMagic,
    #[error("unsupported bridge frame layout version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid bridge frame: {0}")]
    InvalidData(String),
    #[error("bridge frame exceeds the {limit} limit")]
    LimitExceeded { limit: &'static str, observed: u64 },
    #[error("bridge frame has trailing bytes")]
    TrailingBytes(usize),
    #[error("columnar frame continuation does not match end-of-stream")]
    ContinuationMismatch,
    #[error(transparent)]
    Columnar(#[from] ColumnarError),
    #[error(transparent)]
    Abi(#[from] AbiError),
}

/// A columnar page plus the continuation needed to resume a large result set.
#[derive(Clone, Debug, PartialEq, TS)]
pub struct ColumnarFrame {
    pub sequence: u64,
    pub end_of_stream: bool,
    #[ts(type = "Uint8Array | null")]
    pub next_continuation: Option<Vec<u8>>,
    pub page: ColumnarPage,
}

impl ColumnarFrame {
    pub fn validate(&self, limits: &StreamLimits) -> Result<(), BridgeFrameError> {
        limits.validate()?;
        validate_continuation(&self.next_continuation)?;
        if self.end_of_stream == self.next_continuation.is_some() {
            return Err(BridgeFrameError::ContinuationMismatch);
        }
        self.validate_page_limits(limits)?;
        self.page.encoded_len()?;
        Ok(())
    }

    fn validate_page_limits(&self, limits: &StreamLimits) -> Result<(), BridgeFrameError> {
        if u64::from(self.page.row_count) > limits.max_rows {
            return Err(BridgeFrameError::LimitExceeded {
                limit: "max-rows",
                observed: u64::from(self.page.row_count),
            });
        }
        let cells = u64::from(self.page.row_count) * self.page.columns.len() as u64;
        if cells > limits.max_cells {
            return Err(BridgeFrameError::LimitExceeded {
                limit: "max-cells",
                observed: cells,
            });
        }
        for column in &self.page.columns {
            for value in &column.values {
                match value {
                    ColumnValue::Utf8(value) => Self::check_lob_len(value.len(), limits)?,
                    ColumnValue::Binary(value) => Self::check_lob_len(value.len(), limits)?,
                    ColumnValue::GeometrySummary(geometry) => {
                        if let Some(vertices) = geometry.vertex_count
                            && u64::from(vertices) > u64::from(limits.max_geometry_vertices)
                        {
                            return Err(BridgeFrameError::LimitExceeded {
                                limit: "max-geometry-vertices",
                                observed: u64::from(vertices),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn check_lob_len(observed: usize, limits: &StreamLimits) -> Result<(), BridgeFrameError> {
        if observed as u64 > u64::from(limits.max_lob_bytes) {
            return Err(BridgeFrameError::LimitExceeded {
                limit: "max-lob-bytes",
                observed: observed as u64,
            });
        }
        Ok(())
    }

    fn payload_len(&self, limits: &StreamLimits) -> Result<usize, BridgeFrameError> {
        self.validate(limits)?;
        checked_len(
            COLUMNAR_PREFIX_BYTES,
            self.next_continuation.as_ref().map_or(0, Vec::len),
        )?
        .checked_add(self.page.encoded_len()?)
        .ok_or(BridgeFrameError::LimitExceeded {
            limit: "max-frame-bytes",
            observed: u64::MAX,
        })
    }

    fn encode_payload(
        &self,
        output: &mut Vec<u8>,
        limits: &StreamLimits,
    ) -> Result<(), BridgeFrameError> {
        self.validate(limits)?;
        output.extend_from_slice(&self.sequence.to_le_bytes());
        output.push(u8::from(self.end_of_stream));
        match &self.next_continuation {
            Some(continuation) => {
                output.extend_from_slice(&(continuation.len() as u32).to_le_bytes());
                output.extend_from_slice(continuation);
            }
            None => output.extend_from_slice(&0_u32.to_le_bytes()),
        }
        output.extend_from_slice(&self.page.encode()?);
        Ok(())
    }

    fn decode_payload(
        decoder: &mut Decoder<'_>,
        limits: &StreamLimits,
        token: &CancellationToken,
    ) -> Result<Self, BridgeFrameError> {
        let sequence = decoder.u64()?;
        let end_of_stream = decoder.flag()?;
        let continuation_len = decoder.u32()? as usize;
        if continuation_len > MAX_FRAME_CONTINUATION_BYTES {
            return Err(BridgeFrameError::LimitExceeded {
                limit: "max-continuation-bytes",
                observed: continuation_len as u64,
            });
        }
        let next_continuation = if continuation_len == 0 {
            None
        } else {
            Some(decoder.take(continuation_len)?.to_vec())
        };
        let page = ColumnarPage::decode_with_limits(decoder.take_rest(), Some(limits))?;
        let frame = Self {
            sequence,
            end_of_stream,
            next_continuation,
            page,
        };
        frame.validate(limits)?;
        token.check()?;
        Ok(frame)
    }
}

/// Payload discriminator for a bridge frame.
#[derive(Clone, Debug, PartialEq, TS)]
#[ts(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum BridgeFramePayload {
    Columnar(ColumnarFrame),
    Binary(BinaryChunk),
}

/// Versioned binary envelope. All integers are little-endian.
#[derive(Clone, Debug, PartialEq, TS)]
pub struct BridgeFrame {
    pub protocol_version: u16,
    pub stream_id: u64,
    pub payload: BridgeFramePayload,
}

impl BridgeFrame {
    pub fn validate(&self, limits: &StreamLimits) -> Result<(), BridgeFrameError> {
        limits.validate()?;
        if self.protocol_version != BRIDGE_FRAME_LAYOUT_VERSION {
            return Err(BridgeFrameError::UnsupportedVersion(self.protocol_version));
        }
        match &self.payload {
            BridgeFramePayload::Columnar(frame) => frame.validate(limits),
            BridgeFramePayload::Binary(chunk) => {
                validate_binary_chunk(chunk)?;
                Ok(())
            }
        }
    }

    /// Exact encoded length, checked before allocating the output buffer.
    pub fn encoded_len(&self, limits: &StreamLimits) -> Result<usize, BridgeFrameError> {
        limits.validate()?;
        self.validate(limits)?;
        let payload_len = match &self.payload {
            BridgeFramePayload::Columnar(frame) => frame.payload_len(limits)?,
            BridgeFramePayload::Binary(chunk) => {
                limits.check_chunk_len(chunk.payload.len())?;
                checked_len(BINARY_PREFIX_BYTES, chunk.payload.len())?
            }
        };
        let total = checked_len(HEADER_BYTES, payload_len)?;
        Self::check_frame_size(total, limits)?;
        Ok(total)
    }

    pub fn encode(
        &self,
        limits: &StreamLimits,
        token: &CancellationToken,
    ) -> Result<Vec<u8>, BridgeFrameError> {
        token.check()?;
        let encoded_len = self.encoded_len(limits)?;
        if let BridgeFramePayload::Binary(chunk) = &self.payload {
            limits.check_chunk(chunk.payload.len(), token)?;
        }
        let mut output = Vec::with_capacity(encoded_len);
        output.extend_from_slice(&BRIDGE_FRAME_MAGIC);
        output.extend_from_slice(&self.protocol_version.to_le_bytes());
        output.push(match self.payload {
            BridgeFramePayload::Columnar(_) => BRIDGE_PAYLOAD_COLUMNAR,
            BridgeFramePayload::Binary(_) => BRIDGE_PAYLOAD_BINARY,
        });
        output.extend_from_slice(&self.stream_id.to_le_bytes());
        let payload_len = encoded_len - HEADER_BYTES;
        output.extend_from_slice(&(payload_len as u32).to_le_bytes());
        match &self.payload {
            BridgeFramePayload::Columnar(frame) => frame.encode_payload(&mut output, limits)?,
            BridgeFramePayload::Binary(chunk) => {
                output.extend_from_slice(&chunk.sequence.to_le_bytes());
                output.push(u8::from(chunk.end_of_stream));
                output.extend_from_slice(&chunk.payload);
            }
        }
        token.check()?;
        debug_assert_eq!(output.len(), encoded_len);
        Ok(output)
    }

    pub fn decode(
        input: &[u8],
        limits: &StreamLimits,
        token: &CancellationToken,
    ) -> Result<Self, BridgeFrameError> {
        token.check()?;
        limits.validate()?;
        Self::check_input_size(input.len(), limits)?;
        if input.len() < HEADER_BYTES {
            return Err(BridgeFrameError::InvalidData(
                "unexpected end of bridge frame header".into(),
            ));
        }
        let mut decoder = Decoder { input, offset: 0 };
        if decoder.take(4)? != BRIDGE_FRAME_MAGIC {
            return Err(BridgeFrameError::InvalidMagic);
        }
        let protocol_version = decoder.u16()?;
        if protocol_version != BRIDGE_FRAME_LAYOUT_VERSION {
            return Err(BridgeFrameError::UnsupportedVersion(protocol_version));
        }
        let payload_kind = decoder.u8()?;
        let stream_id = decoder.u64()?;
        let payload_len = decoder.u32()? as usize;
        let remaining = input.len() - HEADER_BYTES;
        if payload_len > remaining {
            return Err(BridgeFrameError::InvalidData(
                "declared payload length exceeds input".into(),
            ));
        }
        if payload_len != remaining {
            return Err(BridgeFrameError::TrailingBytes(remaining - payload_len));
        }
        let payload =
            match payload_kind {
                BRIDGE_PAYLOAD_COLUMNAR => BridgeFramePayload::Columnar(
                    ColumnarFrame::decode_payload(&mut decoder, limits, token)?,
                ),
                BRIDGE_PAYLOAD_BINARY => {
                    BridgeFramePayload::Binary(decode_binary_chunk(&mut decoder, limits, token)?)
                }
                kind => {
                    return Err(BridgeFrameError::InvalidData(format!(
                        "unknown bridge payload kind {kind}"
                    )));
                }
            };
        token.check()?;
        Ok(Self {
            protocol_version,
            stream_id,
            payload,
        })
    }

    fn check_frame_size(observed: usize, limits: &StreamLimits) -> Result<(), BridgeFrameError> {
        if observed > MAX_BRIDGE_FRAME_BYTES {
            return Err(BridgeFrameError::LimitExceeded {
                limit: "max-frame-bytes",
                observed: observed as u64,
            });
        }
        if observed as u64 > limits.max_in_flight_bytes {
            return Err(BridgeFrameError::LimitExceeded {
                limit: "max-in-flight-bytes",
                observed: observed as u64,
            });
        }
        Ok(())
    }

    fn check_input_size(observed: usize, limits: &StreamLimits) -> Result<(), BridgeFrameError> {
        Self::check_frame_size(observed, limits)
    }
}

fn validate_continuation(continuation: &Option<Vec<u8>>) -> Result<(), BridgeFrameError> {
    if continuation
        .as_ref()
        .is_some_and(|bytes| bytes.is_empty() || bytes.len() > MAX_FRAME_CONTINUATION_BYTES)
    {
        return Err(BridgeFrameError::InvalidData(
            "continuation must contain between 1 byte and 16 KiB".into(),
        ));
    }
    Ok(())
}

fn validate_binary_chunk(chunk: &BinaryChunk) -> Result<(), BridgeFrameError> {
    if chunk.payload.len() > MAX_BRIDGE_FRAME_BYTES - HEADER_BYTES - BINARY_PREFIX_BYTES {
        return Err(BridgeFrameError::LimitExceeded {
            limit: "max-frame-bytes",
            observed: chunk.payload.len() as u64,
        });
    }
    Ok(())
}

fn decode_binary_chunk(
    decoder: &mut Decoder<'_>,
    limits: &StreamLimits,
    token: &CancellationToken,
) -> Result<BinaryChunk, BridgeFrameError> {
    let sequence = decoder.u64()?;
    let end_of_stream = decoder.flag()?;
    let payload_len = decoder.remaining();
    token.check()?;
    limits.check_chunk_len(payload_len)?;
    if payload_len > MAX_BRIDGE_FRAME_BYTES - HEADER_BYTES - BINARY_PREFIX_BYTES {
        return Err(BridgeFrameError::LimitExceeded {
            limit: "max-frame-bytes",
            observed: payload_len as u64,
        });
    }
    let payload = decoder.take_rest().to_vec();
    let chunk = BinaryChunk {
        sequence,
        end_of_stream,
        payload,
    };
    Ok(chunk)
}

fn checked_len(prefix: usize, suffix: usize) -> Result<usize, BridgeFrameError> {
    prefix
        .checked_add(suffix)
        .ok_or(BridgeFrameError::LimitExceeded {
            limit: "max-frame-bytes",
            observed: u64::MAX,
        })
}

struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], BridgeFrameError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| BridgeFrameError::InvalidData("length overflow".into()))?;
        if end > self.input.len() {
            return Err(BridgeFrameError::InvalidData(
                "unexpected end of bridge frame".into(),
            ));
        }
        let value = &self.input[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn take_rest(&mut self) -> &'a [u8] {
        let value = &self.input[self.offset..];
        self.offset = self.input.len();
        value
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.offset
    }

    fn u8(&mut self) -> Result<u8, BridgeFrameError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, BridgeFrameError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, BridgeFrameError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, BridgeFrameError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn flag(&mut self) -> Result<bool, BridgeFrameError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(BridgeFrameError::InvalidData(format!(
                "invalid boolean flag {value}"
            ))),
        }
    }
}

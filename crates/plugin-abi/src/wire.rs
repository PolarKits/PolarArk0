//! Explicit JSON-safe wire DTOs for bridge control and frame inspection.
//!
//! The binary transport remains the primary path. These types exist for
//! diagnostics, persisted mock state and tests where JSON is unavoidable.
//! Big integers use decimal strings, byte slices use arrays and Float64 uses
//! its 16-digit big-endian IEEE-754 bit pattern so `JSON.stringify` never sees
//! a bigint or a non-finite number and NaN payloads remain intact.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use ts_rs::TS;

use crate::bridge_dto::{BinaryChunk, GeometryKind, GeometryRef};
use crate::bridge_frame::{BridgeFrame, BridgeFramePayload, ColumnarFrame};
use crate::columnar::{Column, ColumnType, ColumnValue, ColumnarPage};

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("invalid wire data: {0}")]
    InvalidData(String),
}

pub type WireResult<T> = Result<T, WireError>;

fn invalid(message: impl Into<String>) -> WireError {
    WireError::InvalidData(message.into())
}

/// Encodes a Float64 as its IEEE-754 64-bit pattern in big-endian hexadecimal.
pub fn format_float64(value: f64) -> String {
    format!("0x{:016x}", value.to_bits())
}

/// Parses a canonical IEEE-754 64-bit big-endian hexadecimal wire string.
pub fn parse_float64(value: &str) -> WireResult<f64> {
    let hex = value
        .strip_prefix("0x")
        .ok_or_else(|| invalid("Float64 wire value must start with 0x"))?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "Float64 wire value must contain 16 lowercase hexadecimal digits",
        ));
    }
    let bits = u64::from_str_radix(hex, 16).map_err(|_| invalid("invalid Float64 wire value"))?;
    Ok(f64::from_bits(bits))
}

fn parse_u64(value: &str) -> WireResult<u64> {
    value.parse::<u64>().map_err(|_| invalid("invalid u64"))
}

fn parse_i64(value: &str) -> WireResult<i64> {
    value.parse::<i64>().map_err(|_| invalid("invalid i64"))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeometryRefWire {
    pub srid: Option<i32>,
    pub kind: GeometryKind,
    pub bbox: Option<[f64; 4]>,
    pub byte_len: u32,
    pub vertex_count: Option<u32>,
}

impl From<&GeometryRef> for GeometryRefWire {
    fn from(value: &GeometryRef) -> Self {
        Self {
            srid: value.srid,
            kind: value.kind,
            bbox: value.bbox,
            byte_len: value.byte_len,
            vertex_count: value.vertex_count,
        }
    }
}

impl TryFrom<&GeometryRefWire> for GeometryRef {
    type Error = WireError;

    fn try_from(value: &GeometryRefWire) -> WireResult<Self> {
        let geometry = Self {
            srid: value.srid,
            kind: value.kind,
            bbox: value.bbox,
            byte_len: value.byte_len,
            vertex_count: value.vertex_count,
            wkb: None,
        };
        geometry
            .validate_summary()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(geometry)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
pub enum ColumnValueWire {
    Null,
    Boolean(bool),
    Int64(String),
    Float64(String),
    Utf8(String),
    Binary(Vec<u8>),
    GeometrySummary(GeometryRefWire),
}

impl From<&ColumnValue> for ColumnValueWire {
    fn from(value: &ColumnValue) -> Self {
        match value {
            ColumnValue::Null => Self::Null,
            ColumnValue::Boolean(value) => Self::Boolean(*value),
            ColumnValue::Int64(value) => Self::Int64(value.to_string()),
            ColumnValue::Float64(value) => Self::Float64(format_float64(*value)),
            ColumnValue::Utf8(value) => Self::Utf8(value.clone()),
            ColumnValue::Binary(value) => Self::Binary(value.clone()),
            ColumnValue::GeometrySummary(value) => Self::GeometrySummary(value.into()),
        }
    }
}

impl TryFrom<&ColumnValueWire> for ColumnValue {
    type Error = WireError;

    fn try_from(value: &ColumnValueWire) -> WireResult<Self> {
        Ok(match value {
            ColumnValueWire::Null => Self::Null,
            ColumnValueWire::Boolean(value) => Self::Boolean(*value),
            ColumnValueWire::Int64(value) => Self::Int64(parse_i64(value)?),
            ColumnValueWire::Float64(value) => Self::Float64(parse_float64(value)?),
            ColumnValueWire::Utf8(value) => Self::Utf8(value.clone()),
            ColumnValueWire::Binary(value) => Self::Binary(value.clone()),
            ColumnValueWire::GeometrySummary(value) => Self::GeometrySummary(value.try_into()?),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ColumnWire {
    pub name: String,
    pub value_type: ColumnType,
    pub values: Vec<ColumnValueWire>,
}

impl From<&Column> for ColumnWire {
    fn from(value: &Column) -> Self {
        Self {
            name: value.name.clone(),
            value_type: value.value_type,
            values: value.values.iter().map(ColumnValueWire::from).collect(),
        }
    }
}

impl TryFrom<&ColumnWire> for Column {
    type Error = WireError;

    fn try_from(value: &ColumnWire) -> WireResult<Self> {
        let values = value
            .values
            .iter()
            .map(ColumnValue::try_from)
            .collect::<WireResult<Vec<_>>>()?;
        Self::new(value.name.clone(), value.value_type, values)
            .map_err(|error| invalid(error.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ColumnarPageWire {
    pub layout_version: u16,
    pub row_count: u32,
    pub columns: Vec<ColumnWire>,
}

impl From<&ColumnarPage> for ColumnarPageWire {
    fn from(value: &ColumnarPage) -> Self {
        Self {
            layout_version: value.layout_version,
            row_count: value.row_count,
            columns: value.columns.iter().map(ColumnWire::from).collect(),
        }
    }
}

impl TryFrom<&ColumnarPageWire> for ColumnarPage {
    type Error = WireError;

    fn try_from(value: &ColumnarPageWire) -> WireResult<Self> {
        if value.layout_version != crate::columnar::COLUMNAR_LAYOUT_VERSION {
            return Err(invalid("unsupported columnar layout version"));
        }
        let columns = value
            .columns
            .iter()
            .map(Column::try_from)
            .collect::<WireResult<Vec<_>>>()?;
        Self::new(value.row_count, columns).map_err(|error| invalid(error.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ColumnarFrameWire {
    pub sequence: String,
    pub end_of_stream: bool,
    pub next_continuation: Option<Vec<u8>>,
    pub page: ColumnarPageWire,
}

impl From<&ColumnarFrame> for ColumnarFrameWire {
    fn from(value: &ColumnarFrame) -> Self {
        Self {
            sequence: value.sequence.to_string(),
            end_of_stream: value.end_of_stream,
            next_continuation: value.next_continuation.clone(),
            page: (&value.page).into(),
        }
    }
}

impl TryFrom<&ColumnarFrameWire> for ColumnarFrame {
    type Error = WireError;

    fn try_from(value: &ColumnarFrameWire) -> WireResult<Self> {
        Ok(Self {
            sequence: parse_u64(&value.sequence)?,
            end_of_stream: value.end_of_stream,
            next_continuation: value.next_continuation.clone(),
            page: (&value.page).try_into()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct BinaryChunkWire {
    pub sequence: String,
    pub end_of_stream: bool,
    pub payload: Vec<u8>,
}

impl From<&BinaryChunk> for BinaryChunkWire {
    fn from(value: &BinaryChunk) -> Self {
        Self {
            sequence: value.sequence.to_string(),
            end_of_stream: value.end_of_stream,
            payload: value.payload.clone(),
        }
    }
}

impl TryFrom<&BinaryChunkWire> for BinaryChunk {
    type Error = WireError;

    fn try_from(value: &BinaryChunkWire) -> WireResult<Self> {
        Ok(Self::new(
            parse_u64(&value.sequence)?,
            value.end_of_stream,
            value.payload.clone(),
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum BridgeFramePayloadWire {
    Columnar(ColumnarFrameWire),
    Binary(BinaryChunkWire),
}

impl From<&BridgeFramePayload> for BridgeFramePayloadWire {
    fn from(value: &BridgeFramePayload) -> Self {
        match value {
            BridgeFramePayload::Columnar(value) => Self::Columnar(value.into()),
            BridgeFramePayload::Binary(value) => Self::Binary(value.into()),
        }
    }
}

impl TryFrom<&BridgeFramePayloadWire> for BridgeFramePayload {
    type Error = WireError;

    fn try_from(value: &BridgeFramePayloadWire) -> WireResult<Self> {
        Ok(match value {
            BridgeFramePayloadWire::Columnar(value) => Self::Columnar(value.try_into()?),
            BridgeFramePayloadWire::Binary(value) => Self::Binary(value.try_into()?),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct BridgeFrameWire {
    pub protocol_version: u16,
    pub stream_id: String,
    pub payload: BridgeFramePayloadWire,
}

impl From<&BridgeFrame> for BridgeFrameWire {
    fn from(value: &BridgeFrame) -> Self {
        Self {
            protocol_version: value.protocol_version,
            stream_id: value.stream_id.to_string(),
            payload: (&value.payload).into(),
        }
    }
}

impl TryFrom<&BridgeFrameWire> for BridgeFrame {
    type Error = WireError;

    fn try_from(value: &BridgeFrameWire) -> WireResult<Self> {
        Ok(Self {
            protocol_version: value.protocol_version,
            stream_id: parse_u64(&value.stream_id)?,
            payload: (&value.payload).try_into()?,
        })
    }
}

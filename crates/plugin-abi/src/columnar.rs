use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bridge_dto::{GeometryKind, GeometryRef, StreamLimits};

const MAGIC: &[u8; 4] = b"PKCP";
pub const COLUMNAR_LAYOUT_VERSION: u16 = 1;
pub const MAX_COLUMAR_PAGE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_COLUMNS: usize = 4096;
pub const MAX_ROWS: u32 = 1_000_000;
pub const MAX_CELLS: usize = 1_048_576;
pub const MAX_COLUMN_NAME_BYTES: usize = 256;
pub const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ColumnarError {
    #[error("invalid columnar page: {0}")]
    InvalidData(String),
    #[error("unsupported columnar layout version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid columnar page magic")]
    InvalidMagic,
    #[error("columnar page has trailing bytes")]
    TrailingBytes(usize),
    #[error("columnar page exceeds the {limit} limit")]
    LimitExceeded { limit: &'static str },
    #[error("geometry summary is invalid: {0}")]
    InvalidGeometry(String),
    #[error("WKB must use the explicit binary preview stream, not a columnar page")]
    WkbNotAllowed,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ts_rs::TS,
)]
pub enum ColumnType {
    Null,
    Boolean,
    Int64,
    Float64,
    Utf8,
    Binary,
    GeometrySummary,
}

impl ColumnType {
    fn from_tag(tag: u8) -> Result<Self, ColumnarError> {
        match tag {
            0 => Ok(Self::Null),
            1 => Ok(Self::Boolean),
            2 => Ok(Self::Int64),
            3 => Ok(Self::Float64),
            4 => Ok(Self::Utf8),
            5 => Ok(Self::Binary),
            6 => Ok(Self::GeometrySummary),
            _ => Err(ColumnarError::InvalidData(format!(
                "unknown column type tag {tag}"
            ))),
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Boolean => 1,
            Self::Int64 => 2,
            Self::Float64 => 3,
            Self::Utf8 => 4,
            Self::Binary => 5,
            Self::GeometrySummary => 6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, ts_rs::TS)]
pub enum ColumnValue {
    Null,
    Boolean(bool),
    Int64(i64),
    Float64(f64),
    Utf8(String),
    Binary(#[ts(type = "Uint8Array")] Vec<u8>),
    GeometrySummary(GeometryRef),
}

impl ColumnValue {
    fn value_type(&self) -> Option<ColumnType> {
        match self {
            Self::Null => None,
            Self::Boolean(_) => Some(ColumnType::Boolean),
            Self::Int64(_) => Some(ColumnType::Int64),
            Self::Float64(_) => Some(ColumnType::Float64),
            Self::Utf8(_) => Some(ColumnType::Utf8),
            Self::Binary(_) => Some(ColumnType::Binary),
            Self::GeometrySummary(_) => Some(ColumnType::GeometrySummary),
        }
    }
}

#[derive(Clone, Debug, PartialEq, ts_rs::TS)]
pub struct Column {
    pub name: String,
    pub value_type: ColumnType,
    pub values: Vec<ColumnValue>,
}

impl Column {
    pub fn new(
        name: String,
        value_type: ColumnType,
        values: Vec<ColumnValue>,
    ) -> Result<Self, ColumnarError> {
        if name.is_empty() || name.len() > MAX_COLUMN_NAME_BYTES {
            return Err(ColumnarError::InvalidData(
                "column name is empty or exceeds 256 bytes".into(),
            ));
        }
        for value in &values {
            if value
                .value_type()
                .is_some_and(|actual| actual != value_type)
            {
                return Err(ColumnarError::InvalidData(format!(
                    "column contains a value that does not match {value_type:?}"
                )));
            }
        }
        Ok(Self {
            name,
            value_type,
            values,
        })
    }
}

/// Minimal versioned internal columnar page. Layout version 1 is frozen by
/// the shared Rust/TypeScript Golden Fixtures.
#[derive(Clone, Debug, PartialEq, ts_rs::TS)]
pub struct ColumnarPage {
    pub layout_version: u16,
    pub row_count: u32,
    pub columns: Vec<Column>,
}

impl ColumnarPage {
    pub fn new(row_count: u32, columns: Vec<Column>) -> Result<Self, ColumnarError> {
        Self::validate_layout(row_count, &columns)?;
        Ok(Self {
            layout_version: COLUMNAR_LAYOUT_VERSION,
            row_count,
            columns,
        })
    }

    fn validate_layout(row_count: u32, columns: &[Column]) -> Result<(), ColumnarError> {
        if row_count > MAX_ROWS {
            return Err(ColumnarError::LimitExceeded { limit: "max-rows" });
        }
        if columns.len() > MAX_COLUMNS {
            return Err(ColumnarError::LimitExceeded {
                limit: "max-columns",
            });
        }
        let cells = row_count as usize * columns.len();
        if cells > MAX_CELLS {
            return Err(ColumnarError::LimitExceeded { limit: "max-cells" });
        }
        let mut names = BTreeSet::new();
        for (column_index, column) in columns.iter().enumerate() {
            if column.name.is_empty() || column.name.len() > MAX_COLUMN_NAME_BYTES {
                return Err(ColumnarError::InvalidData(
                    "column name is empty or exceeds 256 bytes".into(),
                ));
            }
            if column.values.len() != row_count as usize {
                return Err(ColumnarError::InvalidData(format!(
                    "column at index {column_index} has {} values for {row_count} rows",
                    column.values.len()
                )));
            }
            for value in &column.values {
                if value
                    .value_type()
                    .is_some_and(|actual| actual != column.value_type)
                {
                    return Err(ColumnarError::InvalidData(format!(
                        "column at index {column_index} contains a value that does not match {:?}",
                        column.value_type
                    )));
                }
            }
            if !names.insert(column.name.clone()) {
                return Err(ColumnarError::InvalidData(format!(
                    "duplicate column name at index {column_index}"
                )));
            }
        }
        Ok(())
    }

    /// Exact serialized length, computed without cloning the page or allocating
    /// an output buffer. Values and geometry summaries are validated here.
    pub fn encoded_len(&self) -> Result<usize, ColumnarError> {
        if self.layout_version != COLUMNAR_LAYOUT_VERSION {
            return Err(ColumnarError::UnsupportedVersion(self.layout_version));
        }
        Self::validate_layout(self.row_count, &self.columns)?;
        let mut length = 0_usize;
        add_encoded_len(&mut length, MAGIC.len())?;
        add_encoded_len(&mut length, 2)?;
        add_encoded_len(&mut length, 4)?;
        add_encoded_len(&mut length, 4)?;

        for column in &self.columns {
            add_encoded_len(&mut length, 4)?;
            add_encoded_len(&mut length, column.name.len())?;
            add_encoded_len(&mut length, 1)?;
            let bitmap_len = (self.row_count as usize).div_ceil(8);
            add_encoded_len(&mut length, 4)?;
            add_encoded_len(&mut length, bitmap_len)?;
            for value in &column.values {
                let value_len = match value {
                    ColumnValue::Null => 0,
                    ColumnValue::Boolean(_) => 1,
                    ColumnValue::Int64(_) | ColumnValue::Float64(_) => 8,
                    ColumnValue::Utf8(value) => {
                        check_value_len(value.len())?;
                        4 + value.len()
                    }
                    ColumnValue::Binary(value) => {
                        check_value_len(value.len())?;
                        4 + value.len()
                    }
                    ColumnValue::GeometrySummary(geometry) => geometry_summary_len(geometry)?,
                };
                add_encoded_len(&mut length, value_len)?;
            }
        }
        Ok(length)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ColumnarError> {
        let encoded_len = self.encoded_len()?;
        let mut output = Vec::with_capacity(encoded_len);
        output.extend_from_slice(MAGIC);
        output.extend_from_slice(&self.layout_version.to_le_bytes());
        output.extend_from_slice(&self.row_count.to_le_bytes());
        output.extend_from_slice(&(self.columns.len() as u32).to_le_bytes());

        for column in &self.columns {
            let name_bytes = column.name.as_bytes();
            output.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
            output.extend_from_slice(name_bytes);
            output.push(column.value_type.tag());

            let bitmap_len = (self.row_count as usize).div_ceil(8);
            let mut null_bitmap = vec![0_u8; bitmap_len];
            for (index, value) in column.values.iter().enumerate() {
                if matches!(value, ColumnValue::Null) {
                    null_bitmap[index / 8] |= 1_u8 << (index % 8);
                }
            }
            output.extend_from_slice(&(null_bitmap.len() as u32).to_le_bytes());
            output.extend_from_slice(&null_bitmap);

            for value in &column.values {
                match value {
                    ColumnValue::Null => {}
                    ColumnValue::Boolean(value) => output.push(u8::from(*value)),
                    ColumnValue::Int64(value) => output.extend_from_slice(&value.to_le_bytes()),
                    ColumnValue::Float64(value) => output.extend_from_slice(&value.to_le_bytes()),
                    ColumnValue::Utf8(value) => encode_bytes(&mut output, value.as_bytes())?,
                    ColumnValue::Binary(value) => encode_bytes(&mut output, value)?,
                    ColumnValue::GeometrySummary(geometry) => {
                        encode_geometry_summary(&mut output, geometry)?;
                    }
                }
            }
        }
        debug_assert_eq!(output.len(), encoded_len);
        Ok(output)
    }

    pub fn decode(input: &[u8]) -> Result<Self, ColumnarError> {
        Self::decode_with_limits(input, None)
    }

    pub fn decode_with_limits(
        input: &[u8],
        limits: Option<&StreamLimits>,
    ) -> Result<Self, ColumnarError> {
        if input.len() > MAX_COLUMAR_PAGE_BYTES {
            return Err(ColumnarError::LimitExceeded {
                limit: "max-page-bytes",
            });
        }
        if input.len() < MAGIC.len() {
            return Err(ColumnarError::InvalidMagic);
        }
        let mut decoder = Decoder {
            input,
            offset: 0,
            limits,
        };
        if decoder.take(MAGIC.len())? != MAGIC {
            return Err(ColumnarError::InvalidMagic);
        }
        let layout_version = decoder.u16()?;
        if layout_version != COLUMNAR_LAYOUT_VERSION {
            return Err(ColumnarError::UnsupportedVersion(layout_version));
        }
        let row_count = decoder.u32()?;
        let column_count = decoder.u32()? as usize;
        if let Some(limits) = decoder.limits
            && u64::from(row_count) > limits.max_rows
        {
            return Err(ColumnarError::LimitExceeded { limit: "max-rows" });
        }
        if let Some(limits) = decoder.limits
            && u64::from(row_count) * column_count as u64 > limits.max_cells
        {
            return Err(ColumnarError::LimitExceeded { limit: "max-cells" });
        }
        if row_count > MAX_ROWS {
            return Err(ColumnarError::LimitExceeded { limit: "max-rows" });
        }
        if column_count > MAX_COLUMNS {
            return Err(ColumnarError::LimitExceeded {
                limit: "max-columns",
            });
        }
        if row_count as usize * column_count > MAX_CELLS {
            return Err(ColumnarError::LimitExceeded { limit: "max-cells" });
        }

        let mut columns = Vec::with_capacity(column_count);
        let mut names = BTreeSet::new();
        for column_index in 0..column_count {
            let name_len = decoder.u32()? as usize;
            if name_len == 0 || name_len > MAX_COLUMN_NAME_BYTES {
                return Err(ColumnarError::InvalidData(
                    "column name is empty or exceeds 256 bytes".into(),
                ));
            }
            let name = std::str::from_utf8(decoder.take(name_len)?)
                .map_err(|error| ColumnarError::InvalidData(error.to_string()))?
                .to_owned();
            if !names.insert(name.clone()) {
                return Err(ColumnarError::InvalidData(format!(
                    "duplicate column name at index {column_index}"
                )));
            }
            let value_type = ColumnType::from_tag(decoder.u8()?)?;
            let bitmap_len = decoder.u32()? as usize;
            let expected_bitmap_len = (row_count as usize).div_ceil(8);
            if bitmap_len != expected_bitmap_len {
                return Err(ColumnarError::InvalidData(
                    "null bitmap length does not match row count".into(),
                ));
            }
            let null_bitmap = decoder.take(bitmap_len)?;
            let mut values = Vec::with_capacity(row_count as usize);
            for row in 0..row_count as usize {
                let is_null = null_bitmap[row / 8] & (1_u8 << (row % 8)) != 0;
                if is_null {
                    values.push(ColumnValue::Null);
                    continue;
                }
                let value = match value_type {
                    ColumnType::Null => ColumnValue::Null,
                    ColumnType::Boolean => match decoder.u8()? {
                        0 => ColumnValue::Boolean(false),
                        1 => ColumnValue::Boolean(true),
                        tag => {
                            return Err(ColumnarError::InvalidData(format!(
                                "invalid boolean tag {tag}"
                            )));
                        }
                    },
                    ColumnType::Int64 => ColumnValue::Int64(decoder.i64()?),
                    ColumnType::Float64 => ColumnValue::Float64(decoder.f64()?),
                    ColumnType::Utf8 => {
                        let bytes = decoder.bytes(MAX_VALUE_BYTES, "utf8 value")?;
                        let text = std::str::from_utf8(bytes)
                            .map_err(|error| ColumnarError::InvalidData(error.to_string()))?;
                        ColumnValue::Utf8(text.to_owned())
                    }
                    ColumnType::Binary => ColumnValue::Binary(
                        decoder.bytes(MAX_VALUE_BYTES, "binary value")?.to_vec(),
                    ),
                    ColumnType::GeometrySummary => {
                        ColumnValue::GeometrySummary(decode_geometry_summary(&mut decoder)?)
                    }
                };
                values.push(value);
            }
            columns.push(Column {
                name,
                value_type,
                values,
            });
        }
        if decoder.offset != input.len() {
            return Err(ColumnarError::TrailingBytes(input.len() - decoder.offset));
        }
        Self::new(row_count, columns)
    }
}

fn add_encoded_len(length: &mut usize, amount: usize) -> Result<(), ColumnarError> {
    *length = length
        .checked_add(amount)
        .ok_or(ColumnarError::LimitExceeded {
            limit: "max-page-bytes",
        })?;
    if *length > MAX_COLUMAR_PAGE_BYTES {
        return Err(ColumnarError::LimitExceeded {
            limit: "max-page-bytes",
        });
    }
    Ok(())
}

fn check_value_len(length: usize) -> Result<(), ColumnarError> {
    if length > MAX_VALUE_BYTES {
        return Err(ColumnarError::LimitExceeded {
            limit: "max-value-bytes",
        });
    }
    Ok(())
}

fn geometry_summary_len(geometry: &GeometryRef) -> Result<usize, ColumnarError> {
    if geometry.wkb.is_some() {
        return Err(ColumnarError::WkbNotAllowed);
    }
    geometry
        .validate_summary()
        .map_err(|error| ColumnarError::InvalidGeometry(error.to_string()))?;
    let mut length = 8_usize;
    if geometry.srid.is_some() {
        length += 4;
    }
    if geometry.bbox.is_some() {
        length += 32;
    }
    if geometry.vertex_count.is_some() {
        length += 4;
    }
    Ok(length)
}

fn encode_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ColumnarError> {
    check_value_len(bytes.len())?;
    output.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn encode_geometry_summary(
    output: &mut Vec<u8>,
    geometry: &GeometryRef,
) -> Result<(), ColumnarError> {
    if geometry.wkb.is_some() {
        return Err(ColumnarError::WkbNotAllowed);
    }
    geometry
        .validate_summary()
        .map_err(|error| ColumnarError::InvalidGeometry(error.to_string()))?;
    output.push(geometry_kind_tag(geometry.kind));
    match geometry.srid {
        Some(srid) => {
            output.push(1);
            output.extend_from_slice(&srid.to_le_bytes());
        }
        None => output.push(0),
    }
    match geometry.bbox {
        Some(bbox) => {
            output.push(1);
            for coordinate in bbox {
                output.extend_from_slice(&coordinate.to_le_bytes());
            }
        }
        None => output.push(0),
    }
    output.extend_from_slice(&geometry.byte_len.to_le_bytes());
    match geometry.vertex_count {
        Some(vertices) => {
            output.push(1);
            output.extend_from_slice(&vertices.to_le_bytes());
        }
        None => output.push(0),
    }
    Ok(())
}

fn decode_geometry_summary(decoder: &mut Decoder<'_>) -> Result<GeometryRef, ColumnarError> {
    let kind = geometry_kind_from_tag(decoder.u8()?)?;
    let srid = match decoder.u8()? {
        0 => None,
        1 => Some(decoder.i32()?),
        tag => {
            return Err(ColumnarError::InvalidData(format!(
                "invalid SRID option tag {tag}"
            )));
        }
    };
    let bbox = match decoder.u8()? {
        0 => None,
        1 => Some([
            decoder.f64()?,
            decoder.f64()?,
            decoder.f64()?,
            decoder.f64()?,
        ]),
        tag => {
            return Err(ColumnarError::InvalidData(format!(
                "invalid bbox option tag {tag}"
            )));
        }
    };
    let byte_len = decoder.u32()?;
    let vertex_count = match decoder.u8()? {
        0 => None,
        1 => Some(decoder.u32()?),
        tag => {
            return Err(ColumnarError::InvalidData(format!(
                "invalid vertex-count option tag {tag}"
            )));
        }
    };
    if let Some(limits) = decoder.limits
        && let Some(vertices) = vertex_count
        && u64::from(vertices) > u64::from(limits.max_geometry_vertices)
    {
        return Err(ColumnarError::LimitExceeded {
            limit: "max-geometry-vertices",
        });
    }
    let geometry = GeometryRef {
        srid,
        kind,
        bbox,
        byte_len,
        vertex_count,
        wkb: None,
    };
    geometry
        .validate_summary()
        .map_err(|error| ColumnarError::InvalidGeometry(error.to_string()))?;
    Ok(geometry)
}

fn geometry_kind_tag(kind: GeometryKind) -> u8 {
    match kind {
        GeometryKind::Point => 0,
        GeometryKind::LineString => 1,
        GeometryKind::Polygon => 2,
        GeometryKind::MultiPoint => 3,
        GeometryKind::MultiLineString => 4,
        GeometryKind::MultiPolygon => 5,
        GeometryKind::GeometryCollection => 6,
        GeometryKind::Unknown => 7,
    }
}

fn geometry_kind_from_tag(tag: u8) -> Result<GeometryKind, ColumnarError> {
    match tag {
        0 => Ok(GeometryKind::Point),
        1 => Ok(GeometryKind::LineString),
        2 => Ok(GeometryKind::Polygon),
        3 => Ok(GeometryKind::MultiPoint),
        4 => Ok(GeometryKind::MultiLineString),
        5 => Ok(GeometryKind::MultiPolygon),
        6 => Ok(GeometryKind::GeometryCollection),
        7 => Ok(GeometryKind::Unknown),
        _ => Err(ColumnarError::InvalidData(format!(
            "unknown geometry kind tag {tag}"
        ))),
    }
}

struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
    limits: Option<&'a StreamLimits>,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], ColumnarError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| ColumnarError::InvalidData("length overflow".into()))?;
        if end > self.input.len() {
            return Err(ColumnarError::InvalidData(
                "unexpected end of columnar page".into(),
            ));
        }
        let value = &self.input[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, ColumnarError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ColumnarError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ColumnarError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> Result<i32, ColumnarError> {
        let bytes = self.take(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i64(&mut self) -> Result<i64, ColumnarError> {
        let bytes = self.take(8)?;
        Ok(i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn f64(&mut self) -> Result<f64, ColumnarError> {
        let bytes = self.take(8)?;
        Ok(f64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn bytes(&mut self, maximum: usize, label: &'static str) -> Result<&'a [u8], ColumnarError> {
        let length = self.u32()? as usize;
        if let Some(limits) = self.limits
            && length > limits.max_lob_bytes as usize
        {
            return Err(ColumnarError::LimitExceeded {
                limit: "max-lob-bytes",
            });
        }
        if length > maximum {
            return Err(ColumnarError::LimitExceeded { limit: label });
        }
        self.take(length)
    }
}

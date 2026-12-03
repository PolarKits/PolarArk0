use std::collections::BTreeSet;
use std::error::Error;

use plugin_abi::bridge_dto::{
    BinaryChunk, CancellationToken, GeometryKind, GeometryRef, StreamLimits,
};
use plugin_abi::bridge_frame::{BridgeFrame, BridgeFrameError, BridgeFramePayload, ColumnarFrame};
use plugin_abi::columnar::{Column, ColumnType, ColumnValue, ColumnarPage};
use plugin_abi::error::AbiError;
use serde_json::{Value, json};

const FIXTURES: &str =
    include_str!("../../../packages/bridge-contract/fixtures/bridge-frames.json");
const LARGE_I64: i64 = 9_007_199_254_740_993;
const LARGE_U64: u64 = 9_007_199_254_740_995;

fn golden_frames() -> Result<(BridgeFrame, BridgeFrame), Box<dyn Error>> {
    let geometry = GeometryRef {
        srid: Some(4326),
        kind: GeometryKind::Point,
        bbox: Some([10.0, 20.0, 10.0, 20.0]),
        byte_len: 32,
        vertex_count: Some(1),
        wkb: None,
    };
    let page = ColumnarPage::new(
        3,
        vec![
            Column::new(
                "id".into(),
                ColumnType::Int64,
                vec![
                    ColumnValue::Int64(LARGE_I64),
                    ColumnValue::Null,
                    ColumnValue::Int64(-LARGE_I64),
                ],
            )?,
            Column::new(
                "name".into(),
                ColumnType::Utf8,
                vec![
                    ColumnValue::Utf8("alpha".into()),
                    ColumnValue::Utf8("β".into()),
                    ColumnValue::Null,
                ],
            )?,
            Column::new(
                "active".into(),
                ColumnType::Boolean,
                vec![
                    ColumnValue::Boolean(true),
                    ColumnValue::Boolean(false),
                    ColumnValue::Boolean(true),
                ],
            )?,
            Column::new(
                "ratio".into(),
                ColumnType::Float64,
                vec![
                    ColumnValue::Float64(0.5),
                    ColumnValue::Float64(-1.25),
                    ColumnValue::Null,
                ],
            )?,
            Column::new(
                "payload".into(),
                ColumnType::Binary,
                vec![
                    ColumnValue::Binary(vec![0, 255, 1]),
                    ColumnValue::Binary(Vec::new()),
                    ColumnValue::Null,
                ],
            )?,
            Column::new(
                "geometry".into(),
                ColumnType::GeometrySummary,
                vec![
                    ColumnValue::GeometrySummary(geometry),
                    ColumnValue::Null,
                    ColumnValue::GeometrySummary(GeometryRef::summary(
                        None,
                        GeometryKind::Unknown,
                        0,
                    )),
                ],
            )?,
        ],
    )?;
    let columnar = BridgeFrame {
        protocol_version: 1,
        stream_id: LARGE_U64,
        payload: BridgeFramePayload::Columnar(ColumnarFrame {
            sequence: LARGE_U64 + 2,
            end_of_stream: false,
            next_continuation: Some(3_u64.to_le_bytes().to_vec()),
            page,
        }),
    };
    let binary = BridgeFrame {
        protocol_version: 1,
        stream_id: LARGE_U64 + 4,
        payload: BridgeFramePayload::Binary(BinaryChunk::new(
            LARGE_U64 + 6,
            true,
            vec![0, 255, 13, 10, 80, 75],
        )),
    };
    Ok((columnar, binary))
}

fn geometry_value(geometry: &GeometryRef) -> Value {
    let kind = match geometry.kind {
        GeometryKind::Point => "point",
        GeometryKind::LineString => "line-string",
        GeometryKind::Polygon => "polygon",
        GeometryKind::MultiPoint => "multi-point",
        GeometryKind::MultiLineString => "multi-line-string",
        GeometryKind::MultiPolygon => "multi-polygon",
        GeometryKind::GeometryCollection => "geometry-collection",
        GeometryKind::Unknown => "unknown",
    };
    json!({
        "srid": geometry.srid,
        "kind": kind,
        "bbox": geometry.bbox,
        "byte-len": geometry.byte_len,
        "vertex-count": geometry.vertex_count,
    })
}

fn column_value_value(value: &ColumnValue) -> Value {
    match value {
        ColumnValue::Null => json!("Null"),
        ColumnValue::Boolean(value) => json!({ "Boolean": value }),
        ColumnValue::Int64(value) => json!({ "Int64": value.to_string() }),
        ColumnValue::Float64(value) => json!({ "Float64": value }),
        ColumnValue::Utf8(value) => json!({ "Utf8": value }),
        ColumnValue::Binary(value) => json!({ "Binary": value }),
        ColumnValue::GeometrySummary(value) => json!({ "GeometrySummary": geometry_value(value) }),
    }
}

fn frame_value(frame: &BridgeFrame) -> Value {
    let payload = match &frame.payload {
        BridgeFramePayload::Columnar(frame) => json!({
            "kind": "columnar",
            "value": {
                "sequence": frame.sequence.to_string(),
                "end_of_stream": frame.end_of_stream,
                "next_continuation": frame.next_continuation,
                "page": {
                    "layout_version": frame.page.layout_version,
                    "row_count": frame.page.row_count,
                    "columns": frame.page.columns.iter().map(|column| json!({
                        "name": column.name,
                        "value_type": format!("{:?}", column.value_type),
                        "values": column.values.iter().map(column_value_value).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                },
            },
        }),
        BridgeFramePayload::Binary(chunk) => json!({
            "kind": "binary",
            "value": {
                "sequence": chunk.sequence.to_string(),
                "end_of_stream": chunk.end_of_stream,
                "payload": chunk.payload,
            },
        }),
    };
    json!({
        "protocol_version": frame.protocol_version,
        "stream_id": frame.stream_id.to_string(),
        "payload": payload,
    })
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("hexadecimal fixture has an odd length".into());
    }
    let mut output = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let high = char::from(pair[0])
            .to_digit(16)
            .ok_or_else(|| "invalid hexadecimal fixture".to_owned())?;
        let low = char::from(pair[1])
            .to_digit(16)
            .ok_or_else(|| "invalid hexadecimal fixture".to_owned())?;
        output.push(((high << 4) | low) as u8);
    }
    Ok(output)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[test]
fn golden_fixture_bytes_and_decoded_values_match() -> Result<(), Box<dyn Error>> {
    let fixture: Value = serde_json::from_str(FIXTURES)?;
    let frames = fixture["frames"].as_array().unwrap();
    let limits = StreamLimits::default();
    let token = CancellationToken::new();
    let golden = golden_frames()?;

    for (frame, name) in [golden.0, golden.1]
        .into_iter()
        .zip(["columnar-mixed-values", "binary-terminal-chunk"])
    {
        let entry = frames
            .iter()
            .find(|entry| entry["name"] == name)
            .ok_or_else(|| format!("missing fixture {name}"))?;
        assert_eq!(frame_value(&frame), entry["expected"]);
        let encoded = frame.encode(&limits, &token)?;
        let actual_hex = encode_hex(&encoded);
        let fixture_hex = entry["hex"].as_str().unwrap_or_default();
        let fixture_bytes = decode_hex(fixture_hex)?;
        assert_eq!(actual_hex, fixture_hex);
        assert_eq!(encoded, fixture_bytes);
        let decoded = BridgeFrame::decode(&fixture_bytes, &limits, &token)?;
        assert_eq!(decoded, frame);
        assert_eq!(frame_value(&decoded), entry["expected"]);
        assert_eq!(decoded.encode(&limits, &token)?, encoded);
    }
    Ok(())
}

#[test]
fn bridge_frame_rejects_corruption_and_limit_violations() -> Result<(), Box<dyn Error>> {
    let frame = golden_frames()?.1;
    let limits = StreamLimits::default();
    let token = CancellationToken::new();
    let encoded = frame.encode(&limits, &token)?;

    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        BridgeFrame::decode(&bad_magic, &limits, &token),
        Err(BridgeFrameError::InvalidMagic)
    );

    let mut bad_version = encoded.clone();
    bad_version[4..6].copy_from_slice(&2_u16.to_le_bytes());
    assert_eq!(
        BridgeFrame::decode(&bad_version, &limits, &token),
        Err(BridgeFrameError::UnsupportedVersion(2))
    );

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        BridgeFrame::decode(&trailing, &limits, &token),
        Err(BridgeFrameError::TrailingBytes(1))
    );
    assert!(BridgeFrame::decode(&encoded[..encoded.len() - 1], &limits, &token).is_err());

    let small_limits = StreamLimits {
        max_in_flight_bytes: encoded.len() as u64 - 1,
        max_chunk_bytes: encoded.len() as u32 - 1,
        ..StreamLimits::default()
    };
    assert_eq!(
        BridgeFrame::decode(&encoded, &small_limits, &token),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-in-flight-bytes",
            observed: encoded.len() as u64,
        })
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        BridgeFrame::decode(&encoded, &limits, &cancelled),
        Err(BridgeFrameError::Abi(AbiError::Cancelled))
    );
    Ok(())
}

#[test]
fn bridge_frame_enforces_continuation_and_chunk_limits() -> Result<(), Box<dyn Error>> {
    let mut frame = golden_frames()?.0;
    if let BridgeFramePayload::Columnar(columnar) = &mut frame.payload {
        columnar.end_of_stream = true;
    }
    let limits = StreamLimits::default();
    let token = CancellationToken::new();
    assert_eq!(
        frame.encode(&limits, &token),
        Err(BridgeFrameError::ContinuationMismatch)
    );

    let chunk = BridgeFrame {
        protocol_version: 1,
        stream_id: 1,
        payload: BridgeFramePayload::Binary(BinaryChunk::new(0, true, vec![0; 8])),
    };
    let chunk_limits = StreamLimits {
        max_chunk_bytes: 4,
        ..StreamLimits::default()
    };
    assert_eq!(
        chunk.encode(&chunk_limits, &token),
        Err(BridgeFrameError::Abi(AbiError::ResourceLimit {
            limit: "max-chunk-bytes",
            observed: 8,
        }))
    );
    let encoded = chunk.encode(&limits, &token)?;
    assert_eq!(
        BridgeFrame::decode(&encoded, &chunk_limits, &token),
        Err(BridgeFrameError::Abi(AbiError::ResourceLimit {
            limit: "max-chunk-bytes",
            observed: 8,
        }))
    );
    Ok(())
}

#[test]
fn columnar_frame_enforces_stream_limits_on_encode_and_decode() -> Result<(), Box<dyn Error>> {
    let token = CancellationToken::new();
    let defaults = StreamLimits::default();
    let frame = golden_frames()?.0;
    let encoded = frame.encode(&defaults, &token)?;

    let row_limits = StreamLimits {
        max_rows: 2,
        ..StreamLimits::default()
    };
    assert_eq!(
        frame.encoded_len(&row_limits),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-rows",
            observed: 3,
        })
    );
    assert_eq!(
        BridgeFrame::decode(&encoded, &row_limits, &token),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-rows",
            observed: 3,
        })
    );

    let lob_limits = StreamLimits {
        max_lob_bytes: 4,
        ..StreamLimits::default()
    };
    assert_eq!(
        frame.encoded_len(&lob_limits),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-lob-bytes",
            observed: 5,
        })
    );
    assert_eq!(
        BridgeFrame::decode(&encoded, &lob_limits, &token),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-lob-bytes",
            observed: 5,
        })
    );

    let mut geometry_frame = golden_frames()?.0;
    if let BridgeFramePayload::Columnar(columnar) = &mut geometry_frame.payload {
        let geometry_column = columnar
            .page
            .columns
            .iter_mut()
            .find(|column| column.name == "geometry")
            .ok_or_else(|| "missing geometry column".to_owned())?;
        if let Some(ColumnValue::GeometrySummary(geometry)) = geometry_column.values.first_mut() {
            geometry.vertex_count = Some(2);
        }
    }
    let geometry_encoded = geometry_frame.encode(&defaults, &token)?;
    let geometry_limits = StreamLimits {
        max_geometry_vertices: 1,
        ..StreamLimits::default()
    };
    assert_eq!(
        geometry_frame.encoded_len(&geometry_limits),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-geometry-vertices",
            observed: 2,
        })
    );
    assert_eq!(
        BridgeFrame::decode(&geometry_encoded, &geometry_limits, &token),
        Err(BridgeFrameError::LimitExceeded {
            limit: "max-geometry-vertices",
            observed: 2,
        })
    );
    Ok(())
}

#[test]
fn non_finite_float64_values_are_rejected_on_encode_and_decode() -> Result<(), Box<dyn Error>> {
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(
            Column::new(
                "ratio".into(),
                ColumnType::Float64,
                vec![ColumnValue::Float64(value)],
            )
            .is_err()
        );
    }

    let page = ColumnarPage::new(
        1,
        vec![Column::new(
            "ratio".into(),
            ColumnType::Float64,
            vec![ColumnValue::Float64(0.5)],
        )?],
    )?;
    let encoded = page.encode()?;
    let needle = 0.5_f64.to_le_bytes();
    let position = encoded
        .windows(needle.len())
        .position(|window| window == needle)
        .ok_or_else(|| "missing Float64 test value".to_owned())?;
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut corrupted = encoded.clone();
        corrupted[position..position + needle.len()].copy_from_slice(&value.to_le_bytes());
        assert!(ColumnarPage::decode(&corrupted).is_err());
    }
    Ok(())
}

#[test]
fn fixture_metadata_is_bounded() -> Result<(), Box<dyn Error>> {
    let fixture: Value = serde_json::from_str(FIXTURES)?;
    assert_eq!(fixture["layoutVersion"], 1);
    let frames = fixture["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 2);
    let names = frames
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(names.len(), 2);
    Ok(())
}

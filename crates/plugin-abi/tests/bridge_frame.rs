use std::collections::BTreeSet;
use std::error::Error;

use plugin_abi::bridge_dto::{
    BinaryChunk, CancellationToken, GeometryKind, GeometryRef, StreamLimits,
};
use plugin_abi::bridge_frame::{BridgeFrame, BridgeFrameError, BridgeFramePayload, ColumnarFrame};
use plugin_abi::columnar::{Column, ColumnType, ColumnValue, ColumnarError, ColumnarPage};
use plugin_abi::error::AbiError;
use plugin_abi::wire::{BridgeFrameWire, format_float64, parse_float64};
use serde_json::Value;

const FIXTURES: &str =
    include_str!("../../../packages/bridge-contract/fixtures/bridge-frames.json");
const LARGE_I64: i64 = 9_007_199_254_740_993;
const LARGE_U64: u64 = 9_007_199_254_740_995;

fn golden_frames() -> Result<Vec<BridgeFrame>, Box<dyn Error>> {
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
    let bom = BridgeFrame {
        protocol_version: 1,
        stream_id: LARGE_U64 + 8,
        payload: BridgeFramePayload::Columnar(ColumnarFrame {
            sequence: LARGE_U64 + 10,
            end_of_stream: true,
            next_continuation: None,
            page: ColumnarPage::new(
                1,
                vec![Column::new(
                    "\u{feff}name".into(),
                    ColumnType::Utf8,
                    vec![ColumnValue::Utf8("\u{feff}alpha".into())],
                )?],
            )?,
        }),
    };
    let non_finite = BridgeFrame {
        protocol_version: 1,
        stream_id: LARGE_U64 + 12,
        payload: BridgeFramePayload::Columnar(ColumnarFrame {
            sequence: LARGE_U64 + 14,
            end_of_stream: true,
            next_continuation: None,
            page: ColumnarPage::new(
                4,
                vec![Column::new(
                    "ratio".into(),
                    ColumnType::Float64,
                    vec![
                        ColumnValue::Float64(f64::NAN),
                        ColumnValue::Float64(f64::INFINITY),
                        ColumnValue::Float64(f64::NEG_INFINITY),
                        ColumnValue::Float64(-0.0),
                    ],
                )?],
            )?,
        }),
    };
    let float_exponents = BridgeFrame {
        protocol_version: 1,
        stream_id: LARGE_U64 + 16,
        payload: BridgeFramePayload::Columnar(ColumnarFrame {
            sequence: LARGE_U64 + 18,
            end_of_stream: true,
            next_continuation: None,
            page: ColumnarPage::new(
                9,
                vec![Column::new(
                    "ratio".into(),
                    ColumnType::Float64,
                    vec![
                        ColumnValue::Float64(1.0),
                        ColumnValue::Float64(1_000_000.0),
                        ColumnValue::Float64(1e-6),
                        ColumnValue::Float64(1e16),
                        ColumnValue::Float64(1e21),
                        ColumnValue::Float64(1e-7),
                        ColumnValue::Float64(1.5e300),
                        ColumnValue::Float64(f64::from_bits(0x7ff8_0000_0000_1234)),
                        ColumnValue::Float64(-0.0),
                    ],
                )?],
            )?,
        }),
    };
    Ok(vec![columnar, binary, bom, non_finite, float_exponents])
}

fn frame_value(frame: &BridgeFrame) -> Result<Value, serde_json::Error> {
    serde_json::to_value(BridgeFrameWire::from(frame))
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

    for (frame, name) in golden.into_iter().zip([
        "columnar-mixed-values",
        "binary-terminal-chunk",
        "columnar-bom-text",
        "columnar-non-finite-float",
        "columnar-float-exponents",
    ]) {
        let entry = frames
            .iter()
            .find(|entry| entry["name"] == name)
            .ok_or_else(|| format!("missing fixture {name}"))?;
        assert_eq!(frame_value(&frame)?, entry["expected"]);
        let wire: BridgeFrameWire = serde_json::from_value(entry["expected"].clone())?;
        assert_eq!(
            frame_value(&BridgeFrame::try_from(&wire)?)?,
            frame_value(&frame)?
        );
        let encoded = frame.encode(&limits, &token)?;
        let actual_hex = encode_hex(&encoded);
        let fixture_hex = entry["hex"].as_str().unwrap_or_default();
        let fixture_bytes = decode_hex(fixture_hex)?;
        assert_eq!(actual_hex, fixture_hex);
        assert_eq!(encoded, fixture_bytes);
        let decoded = BridgeFrame::decode(&fixture_bytes, &limits, &token)?;
        assert_eq!(frame_value(&decoded)?, frame_value(&frame)?);
        assert_eq!(frame_value(&decoded)?, entry["expected"]);
        assert_eq!(decoded.encode(&limits, &token)?, encoded);
    }
    Ok(())
}

#[test]
fn bridge_frame_rejects_corruption_and_limit_violations() -> Result<(), Box<dyn Error>> {
    let frame = golden_frames()?.remove(1);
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
    let mut frame = golden_frames()?.remove(0);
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
        chunk.encoded_len(&chunk_limits),
        Err(BridgeFrameError::Abi(AbiError::ResourceLimit {
            limit: "max-chunk-bytes",
            observed: 8,
        }))
    );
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
    let frame = golden_frames()?.remove(0);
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
        Err(BridgeFrameError::Columnar(ColumnarError::LimitExceeded {
            limit: "max-rows"
        }))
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
        Err(BridgeFrameError::Columnar(ColumnarError::LimitExceeded {
            limit: "max-lob-bytes"
        }))
    );

    let mut geometry_frame = golden_frames()?.remove(0);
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
        Err(BridgeFrameError::Columnar(ColumnarError::LimitExceeded {
            limit: "max-geometry-vertices"
        }))
    );
    Ok(())
}

#[test]
fn non_finite_float64_values_round_trip_as_ieee754_bit_patterns() -> Result<(), Box<dyn Error>> {
    let values = [
        1.0_f64,
        1_000_000.0,
        1e-6,
        1e16,
        1e21,
        1e-7,
        1.5e300,
        f64::NAN,
        f64::from_bits(0x7ff8_0000_0000_1234),
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0_f64,
    ];
    let expected = [
        "0x3ff0000000000000",
        "0x412e848000000000",
        "0x3eb0c6f7a0b5ed8d",
        "0x4341c37937e08000",
        "0x444b1ae4d6e2ef50",
        "0x3e7ad7f29abcaf48",
        "0x7e41eb2d66005835",
        "0x7ff8000000000000",
        "0x7ff8000000001234",
        "0x7ff0000000000000",
        "0xfff0000000000000",
        "0x8000000000000000",
    ];
    let page = ColumnarPage::new(
        values.len() as u32,
        vec![Column::new(
            "ratio".into(),
            ColumnType::Float64,
            values.iter().copied().map(ColumnValue::Float64).collect(),
        )?],
    )?;
    let decoded = ColumnarPage::decode(&page.encode()?)?;
    for (index, value) in values.into_iter().enumerate() {
        let ColumnValue::Float64(decoded) = &decoded.columns[0].values[index] else {
            return Err("expected Float64 value".into());
        };
        assert_eq!(decoded.to_bits(), value.to_bits());
        assert_eq!(format_float64(value), expected[index]);
        assert_eq!(parse_float64(expected[index])?.to_bits(), value.to_bits());
    }
    for value in [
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
    ] {
        assert!(parse_float64(value).is_err());
    }
    Ok(())
}

#[test]
fn columnar_decoder_rejects_oversized_declarations_before_payload_read()
-> Result<(), Box<dyn Error>> {
    let row_limits = StreamLimits {
        max_rows: 2,
        ..StreamLimits::default()
    };
    let mut header = b"PKCP".to_vec();
    header.extend_from_slice(&1_u16.to_le_bytes());
    header.extend_from_slice(&3_u32.to_le_bytes());
    header.extend_from_slice(&1_u32.to_le_bytes());
    assert_eq!(
        ColumnarPage::decode_with_limits(&header, Some(&row_limits)),
        Err(plugin_abi::columnar::ColumnarError::LimitExceeded { limit: "max-rows" })
    );

    let lob_limits = StreamLimits {
        max_lob_bytes: 4,
        ..StreamLimits::default()
    };
    let mut lob = b"PKCP".to_vec();
    lob.extend_from_slice(&1_u16.to_le_bytes());
    lob.extend_from_slice(&1_u32.to_le_bytes());
    lob.extend_from_slice(&1_u32.to_le_bytes());
    lob.extend_from_slice(&1_u32.to_le_bytes());
    lob.push(b'x');
    lob.push(4);
    lob.extend_from_slice(&1_u32.to_le_bytes());
    lob.push(0);
    lob.extend_from_slice(&100_u32.to_le_bytes());
    assert_eq!(
        ColumnarPage::decode_with_limits(&lob, Some(&lob_limits)),
        Err(plugin_abi::columnar::ColumnarError::LimitExceeded {
            limit: "max-lob-bytes"
        })
    );

    let geometry_limits = StreamLimits {
        max_geometry_vertices: 1,
        ..StreamLimits::default()
    };
    let mut geometry = b"PKCP".to_vec();
    geometry.extend_from_slice(&1_u16.to_le_bytes());
    geometry.extend_from_slice(&1_u32.to_le_bytes());
    geometry.extend_from_slice(&1_u32.to_le_bytes());
    geometry.extend_from_slice(&1_u32.to_le_bytes());
    geometry.push(b'g');
    geometry.push(6);
    geometry.extend_from_slice(&1_u32.to_le_bytes());
    geometry.push(0);
    geometry.push(0);
    geometry.push(0);
    geometry.push(0);
    geometry.extend_from_slice(&0_u32.to_le_bytes());
    geometry.push(1);
    geometry.extend_from_slice(&100_u32.to_le_bytes());
    assert_eq!(
        ColumnarPage::decode_with_limits(&geometry, Some(&geometry_limits)),
        Err(plugin_abi::columnar::ColumnarError::LimitExceeded {
            limit: "max-geometry-vertices"
        })
    );

    let mut cells = b"PKCP".to_vec();
    cells.extend_from_slice(&1_u16.to_le_bytes());
    cells.extend_from_slice(&10_000_u32.to_le_bytes());
    cells.extend_from_slice(&104_u32.to_le_bytes());
    assert_eq!(
        ColumnarPage::decode_with_limits(&cells, Some(&StreamLimits::default())),
        Err(plugin_abi::columnar::ColumnarError::LimitExceeded { limit: "max-cells" })
    );
    Ok(())
}

#[test]
fn duplicate_column_errors_use_indexes_without_echoing_names() -> Result<(), Box<dyn Error>> {
    let error = ColumnarPage::new(
        1,
        vec![
            Column::new(
                "secret-name".into(),
                ColumnType::Null,
                vec![ColumnValue::Null],
            )?,
            Column::new(
                "secret-name".into(),
                ColumnType::Null,
                vec![ColumnValue::Null],
            )?,
        ],
    )
    .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("index 1"));
    assert!(!message.contains("secret-name"));
    Ok(())
}

#[test]
fn fixture_metadata_is_bounded() -> Result<(), Box<dyn Error>> {
    let fixture: Value = serde_json::from_str(FIXTURES)?;
    assert_eq!(fixture["layoutVersion"], 1);
    let frames = fixture["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 5);
    let names = frames
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(names.len(), 5);
    Ok(())
}

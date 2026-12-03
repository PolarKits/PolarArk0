#![expect(
    clippy::unwrap_used,
    reason = "fixed-vector tests fail fast on mismatches"
)]

use core_crypto::{
    CipherSuite, Envelope, ItemContext, KdfBudget, KdfParams, KeySlot, SecretKey, derive_muk,
    derive_secret_key_component, open, verify_ed25519,
};

const SALT: [u8; 32] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];
const KEY_ID: &[u8] = b"key-slot-v1";
const VAULT_ID: &[u8] = b"vault-1";

fn secret_key() -> SecretKey {
    SecretKey::from_bytes(std::array::from_fn(|index| index as u8))
}

fn low_params() -> KdfParams {
    KdfParams {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    }
}

fn low_budget() -> KdfBudget {
    KdfBudget {
        max_memory_kib: 19 * 1024,
        max_iterations: 2,
        max_parallelism: 1,
    }
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).unwrap();
            let low = (pair[1] as char).to_digit(16).unwrap();
            ((high << 4) | low) as u8
        })
        .collect()
}

#[test]
fn vector_1_secret_key_recovery_card_v1() {
    let expected = "SK1-000G40R40M30E209185GR38E1W8124GK2GAHC5RR34D1P70X3RFG-AF78M2WD";
    assert_eq!(secret_key().encode_recovery_card(), expected);
    assert_eq!(
        SecretKey::from_recovery_card(expected).unwrap().as_bytes(),
        secret_key().as_bytes()
    );
}

#[test]
fn vector_2_secret_key_hkdf_component_v1() {
    let component = derive_secret_key_component(&secret_key(), &SALT, KEY_ID).unwrap();
    assert_eq!(
        component.as_slice(),
        decode_hex("b9d0a4e54233265b20c99f0b97bb0e09fad9326608b4480985564a88ea57ad52")
    );
}

#[test]
fn vector_3_item_dek_aad_v1() {
    let item = ItemContext {
        vault_id: VAULT_ID,
        item_id: b"item-1",
        item_type: b"connection",
        schema_version: 4,
        revision: 9,
        cipher_suite: CipherSuite::XChaCha20Poly1305,
        vk_version: 3,
        chunk: None,
    };
    assert_eq!(
        item.encode_dek_aad().unwrap(),
        decode_hex(concat!(
            "706f6c617261726b2f64656b2d656e76656c6f70652f7631",
            "000000077661756c742d31",
            "000000066974656d2d31",
            "0000000a636f6e6e656374696f6e",
            "0000000400000004",
            "000000080000000000000009",
            "0000000101",
            "000000080000000000000003",
        ))
    );
}

#[test]
fn vector_4_xchacha20_poly1305_envelope_v1() {
    let envelope = Envelope {
        cipher_suite: CipherSuite::XChaCha20Poly1305,
        nonce: [0x24; 24],
        ciphertext: vec![
            198, 44, 184, 22, 29, 9, 58, 195, 208, 92, 86, 85, 96, 168, 125, 171, 75, 157, 225,
            219, 24, 142, 217, 225, 89, 2, 171, 99, 209, 24, 24, 77, 0, 88, 2, 76, 70,
        ],
    };
    assert_eq!(
        open(&[0x42; 32], b"polarark/test-vector/v1", &envelope)
            .unwrap()
            .as_slice(),
        b"cross-version payload"
    );
}

#[test]
fn vector_5_aes256_gcm_expanded_nonce_envelope_v1() {
    let envelope = Envelope {
        cipher_suite: CipherSuite::Aes256Gcm,
        nonce: [0x24; 24],
        ciphertext: vec![
            186, 35, 133, 163, 234, 55, 183, 111, 83, 133, 125, 179, 71, 1, 146, 174, 35, 247, 19,
            31, 20, 149, 202, 86, 96, 226, 38, 129, 163, 146, 76, 124, 165, 115, 111, 158, 81,
        ],
    };
    assert_eq!(
        open(&[0x42; 32], b"polarark/test-vector/v1", &envelope)
            .unwrap()
            .as_slice(),
        b"cross-version payload"
    );
}

#[test]
fn vector_6_two_skd_muk_v1() {
    let slot = KeySlot {
        key_id: KEY_ID,
        salt: &SALT,
        kdf_params: low_params(),
        manifest_version: 1,
        vault_id: VAULT_ID,
    };
    let muk = derive_muk(
        "correct horse battery staple",
        &secret_key(),
        &slot,
        &low_budget(),
    )
    .unwrap();
    assert_eq!(
        muk.as_bytes(),
        &[
            79, 106, 40, 252, 180, 245, 255, 226, 212, 173, 209, 85, 196, 49, 40, 93, 2, 118, 142,
            80, 73, 183, 70, 229, 153, 224, 236, 67, 81, 250, 124, 203,
        ]
    );
}

#[test]
fn vector_7_ed25519_rfc8032_v1() {
    let public_key = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let signature = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];
    verify_ed25519(&public_key, b"", &signature).unwrap();
}

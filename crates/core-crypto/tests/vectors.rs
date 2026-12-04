#![expect(
    clippy::unwrap_used,
    reason = "fixed-vector tests fail fast on mismatches"
)]

use core_crypto::{
    CipherSuite, Envelope, ItemContext, KdfBudget, KdfParams, KeySlot, SecretKey, X25519PublicKey,
    X25519SecretKey, derive_muk, derive_password_salt, derive_secret_key_component, open,
    verify_ed25519,
};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

fn load_fixtures() -> HashMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-vectors-v1.txt");
    let contents =
        fs::read_to_string(path).unwrap_or_else(|_| panic!("read immutable crypto fixtures"));
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (key, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("fixture line must contain '='"));
            (key.trim().to_string(), value.trim().to_string())
        })
        .collect()
}

fn fixture_value<'a>(fixtures: &'a HashMap<String, String>, key: &str) -> &'a str {
    fixtures
        .get(key)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("missing fixture key: {key}"))
}

fn fixture_u32(fixtures: &HashMap<String, String>, key: &str) -> u32 {
    fixture_value(fixtures, key)
        .parse()
        .unwrap_or_else(|_| panic!("fixture key {key} must be a u32"))
}

fn fixture_u64(fixtures: &HashMap<String, String>, key: &str) -> u64 {
    fixture_value(fixtures, key)
        .parse()
        .unwrap_or_else(|_| panic!("fixture key {key} must be a u64"))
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

fn fixture_hex(fixtures: &HashMap<String, String>, key: &str) -> Vec<u8> {
    decode_hex(fixture_value(fixtures, key))
}

fn fixture_array<const N: usize>(fixtures: &HashMap<String, String>, key: &str) -> [u8; N] {
    fixture_hex(fixtures, key)
        .try_into()
        .unwrap_or_else(|_| panic!("fixture key {key} must contain exactly {N} bytes"))
}

fn fixture_secret_key(fixtures: &HashMap<String, String>) -> SecretKey {
    SecretKey::from_bytes(fixture_array(fixtures, "secret_key_hex"))
}

#[test]
fn vector_1_secret_key_recovery_card_v1() {
    let fixtures = load_fixtures();
    let expected = fixture_value(&fixtures, "recovery_card");
    let secret_key = fixture_secret_key(&fixtures);
    assert_eq!(secret_key.encode_recovery_card().as_str(), expected);
    assert_eq!(
        SecretKey::from_recovery_card(expected).unwrap().as_bytes(),
        secret_key.as_bytes()
    );
}

#[test]
fn vector_2_secret_key_hkdf_component_v1() {
    let fixtures = load_fixtures();
    let component = derive_secret_key_component(
        &fixture_secret_key(&fixtures),
        &fixture_array(&fixtures, "salt_hex"),
        fixture_value(&fixtures, "key_id").as_bytes(),
    )
    .unwrap();
    assert_eq!(component.as_slice(), fixture_hex(&fixtures, "k_sk_hex"));
}

#[test]
fn vector_3_item_dek_aad_v1() {
    let fixtures = load_fixtures();
    let cipher_suite =
        CipherSuite::from_id(u8::try_from(fixture_u32(&fixtures, "item_cipher_suite_id")).unwrap())
            .unwrap();
    let item = ItemContext {
        vault_id: fixture_value(&fixtures, "vault_id").as_bytes(),
        item_id: fixture_value(&fixtures, "item_id").as_bytes(),
        item_type: fixture_value(&fixtures, "item_type").as_bytes(),
        schema_version: fixture_u32(&fixtures, "schema_version"),
        revision: fixture_u64(&fixtures, "revision"),
        tombstone: fixture_u32(&fixtures, "item_tombstone") != 0,
        cipher_suite,
        vk_version: fixture_u64(&fixtures, "item_vk_version"),
        chunk: None,
    };
    assert_eq!(
        item.encode_dek_aad().unwrap(),
        fixture_hex(&fixtures, "item_aad_hex")
    );
}

#[test]
fn vector_4_xchacha20_poly1305_envelope_v1() {
    let fixtures = load_fixtures();
    let envelope = Envelope {
        cipher_suite: CipherSuite::XChaCha20Poly1305,
        nonce: fixture_array(&fixtures, "xchacha_nonce_hex"),
        ciphertext: fixture_hex(&fixtures, "xchacha_ciphertext_hex"),
    };
    assert_eq!(
        open(
            &fixture_array(&fixtures, "xchacha_key_hex"),
            fixture_value(&fixtures, "envelope_aad").as_bytes(),
            &envelope,
        )
        .unwrap()
        .as_slice(),
        fixture_value(&fixtures, "xchacha_plaintext").as_bytes()
    );
}

#[test]
fn vector_5_aes256_gcm_expanded_nonce_envelope_v1() {
    let fixtures = load_fixtures();
    let envelope = Envelope {
        cipher_suite: CipherSuite::Aes256Gcm,
        nonce: fixture_array(&fixtures, "aes_nonce_hex"),
        ciphertext: fixture_hex(&fixtures, "aes_ciphertext_hex"),
    };
    assert_eq!(
        open(
            &fixture_array(&fixtures, "aes_key_hex"),
            fixture_value(&fixtures, "envelope_aad").as_bytes(),
            &envelope,
        )
        .unwrap()
        .as_slice(),
        fixture_value(&fixtures, "aes_plaintext").as_bytes()
    );
}

#[test]
fn vector_6_two_skd_muk_v1() {
    let fixtures = load_fixtures();
    let params = KdfParams {
        memory_kib: fixture_u32(&fixtures, "kdf_memory_kib"),
        iterations: fixture_u32(&fixtures, "kdf_iterations"),
        parallelism: fixture_u32(&fixtures, "kdf_parallelism"),
    };
    let budget = KdfBudget {
        max_memory_kib: params.memory_kib,
        max_iterations: params.iterations,
        max_parallelism: params.parallelism,
    };
    let slot = KeySlot {
        key_id: fixture_value(&fixtures, "key_id").as_bytes(),
        salt: &fixture_array(&fixtures, "salt_hex"),
        kdf_params: params,
        manifest_version: fixture_u32(&fixtures, "manifest_version"),
        vault_id: fixture_value(&fixtures, "vault_id").as_bytes(),
    };
    let muk = derive_muk(
        fixture_value(&fixtures, "master_password"),
        &fixture_secret_key(&fixtures),
        &slot,
        &budget,
    )
    .unwrap();
    assert_eq!(muk.as_bytes(), &fixture_array::<32>(&fixtures, "muk_hex"));
}

#[test]
fn vector_9_password_salt_hkdf_expand_v1() {
    let fixtures = load_fixtures();
    let salt_pw = derive_password_salt(&fixture_array(&fixtures, "salt_hex")).unwrap();
    assert_eq!(salt_pw.as_slice(), fixture_hex(&fixtures, "salt_pw_hex"));
}

#[test]
fn vector_7_ed25519_rfc8032_v1() {
    let fixtures = load_fixtures();
    verify_ed25519(
        &fixture_array(&fixtures, "ed25519_public_key_hex"),
        b"",
        &fixture_array(&fixtures, "ed25519_signature_hex"),
    )
    .unwrap();
}

#[test]
fn vector_8_x25519_rfc7748_v1() {
    let fixtures = load_fixtures();
    let alice = X25519SecretKey::from_bytes(fixture_array(&fixtures, "x25519_alice_secret_hex"));
    let bob = X25519SecretKey::from_bytes(fixture_array(&fixtures, "x25519_bob_secret_hex"));
    let alice_public =
        X25519PublicKey::from_bytes(fixture_array(&fixtures, "x25519_alice_public_hex"));
    let bob_public = X25519PublicKey::from_bytes(fixture_array(&fixtures, "x25519_bob_public_hex"));
    let shared = fixture_array(&fixtures, "x25519_shared_hex");

    assert_eq!(alice.public_key().as_bytes(), alice_public.as_bytes());
    assert_eq!(bob.public_key().as_bytes(), bob_public.as_bytes());
    assert_eq!(
        alice.diffie_hellman(&bob_public).unwrap().as_bytes(),
        &shared
    );
    assert_eq!(
        bob.diffie_hellman(&alice_public).unwrap().as_bytes(),
        &shared
    );
}

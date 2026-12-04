use crate::aad::{ItemContext, VaultKeyAad, VrkAad};
use crate::{CipherSuite, CryptoError, DataEncryptionKey, MasterUnlockKey, VaultKey, VaultRootKey};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const AES_EXPANDED_NONCE_INFO: &[u8] = b"polarark/xaes256gcm/v1";
// The 96-bit GCM nonce is fixed at zero only because the 192-bit envelope
// nonce is expanded into a per-message AES-256 subkey with HKDF domain
// separation `polarark/xaes256gcm/v1`; it is never used with a long-term key.
// codeql[rust/hard-coded-cryptographic-value] Fixed protocol nonce; safety is
// provided by the per-message HKDF-derived subkey and 192-bit random nonce.
const AES_GCM_NONCE: [u8; 12] = [0_u8; 12];
const AEAD_TAG_BYTES: usize = 16;

/// A serialized AEAD envelope.
///
/// Both suites carry a 192-bit nonce. For AES-256-GCM this nonce is expanded
/// through HKDF-SHA256 and is never used directly as a 96-bit GCM nonce.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    /// Cipher suite used for this envelope.
    pub cipher_suite: CipherSuite,
    /// 192-bit CSPRNG nonce.
    pub nonce: [u8; 24],
    /// Ciphertext followed by the 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Encrypts plaintext with a 256-bit key and fresh 192-bit nonce.
pub fn seal(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    cipher_suite: CipherSuite,
) -> Result<Envelope, CryptoError> {
    let nonce = rand::random::<[u8; 24]>();
    seal_with_nonce(key, aad, plaintext, cipher_suite, nonce)
}

/// Decrypts and authenticates an envelope.
pub fn open(
    key: &[u8; 32],
    aad: &[u8],
    envelope: &Envelope,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if envelope.ciphertext.len() < AEAD_TAG_BYTES {
        return Err(CryptoError::AuthenticationFailed);
    }
    match envelope.cipher_suite {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher =
                XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidLength {
                    expected: 32,
                    actual: key.len(),
                })?;
            let nonce = chacha20poly1305::XNonce::from(envelope.nonce);
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &envelope.ciphertext,
                        aad,
                    },
                )
                .map(Zeroizing::new)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
        CipherSuite::Aes256Gcm => {
            let subkey = expand_aes_key(key, &envelope.nonce)?;
            let cipher = Aes256Gcm::new_from_slice(subkey.as_slice()).map_err(|_| {
                CryptoError::InvalidLength {
                    expected: 32,
                    actual: subkey.len(),
                }
            })?;
            let nonce = Nonce::from(AES_GCM_NONCE);
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &envelope.ciphertext,
                        aad,
                    },
                )
                .map(Zeroizing::new)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
    }
}

/// Wraps a VRK with the MUK and binds the key-slot parameters to its AAD.
pub fn wrap_vrk(
    muk: &MasterUnlockKey,
    aad: &VrkAad<'_>,
    vrk: &VaultRootKey,
) -> Result<Envelope, CryptoError> {
    seal(
        muk.as_bytes(),
        &aad.encode()?,
        vrk.as_bytes(),
        aad.cipher_suite,
    )
}

/// Authenticates and unwraps a VRK.
pub fn unwrap_vrk(
    muk: &MasterUnlockKey,
    aad: &VrkAad<'_>,
    envelope: &Envelope,
) -> Result<VaultRootKey, CryptoError> {
    if envelope.cipher_suite != aad.cipher_suite {
        return Err(CryptoError::AuthenticationFailed);
    }
    let plaintext = open(muk.as_bytes(), &aad.encode()?, envelope)?;
    VaultRootKey::try_from(plaintext.as_slice())
}

/// Wraps a personal Vault Key with the VRK.
pub fn wrap_vault_key(
    vrk: &VaultRootKey,
    aad: &VaultKeyAad<'_>,
    vault_key: &VaultKey,
) -> Result<Envelope, CryptoError> {
    seal(
        vrk.as_bytes(),
        &aad.encode()?,
        vault_key.as_bytes(),
        aad.cipher_suite,
    )
}

/// Authenticates and unwraps a personal Vault Key.
pub fn unwrap_vault_key(
    vrk: &VaultRootKey,
    aad: &VaultKeyAad<'_>,
    envelope: &Envelope,
) -> Result<VaultKey, CryptoError> {
    if envelope.cipher_suite != aad.cipher_suite {
        return Err(CryptoError::AuthenticationFailed);
    }
    let plaintext = open(vrk.as_bytes(), &aad.encode()?, envelope)?;
    VaultKey::try_from(plaintext.as_slice())
}

/// Wraps a fresh per-item, per-revision DEK with the Vault Key.
pub fn wrap_dek(
    vault_key: &VaultKey,
    item: &ItemContext<'_>,
    dek: &DataEncryptionKey,
) -> Result<Envelope, CryptoError> {
    seal(
        vault_key.as_bytes(),
        &item.encode_dek_aad()?,
        dek.as_bytes(),
        item.cipher_suite,
    )
}

/// Authenticates and unwraps a per-item, per-revision DEK.
pub fn unwrap_dek(
    vault_key: &VaultKey,
    item: &ItemContext<'_>,
    envelope: &Envelope,
) -> Result<DataEncryptionKey, CryptoError> {
    if envelope.cipher_suite != item.cipher_suite {
        return Err(CryptoError::AuthenticationFailed);
    }
    let plaintext = open(vault_key.as_bytes(), &item.encode_dek_aad()?, envelope)?;
    DataEncryptionKey::try_from(plaintext.as_slice())
}

/// Encrypts an item or blob payload with its DEK.
pub fn seal_item(
    dek: &DataEncryptionKey,
    item: &ItemContext<'_>,
    plaintext: &[u8],
) -> Result<Envelope, CryptoError> {
    seal(
        dek.as_bytes(),
        &item.encode_payload_aad()?,
        plaintext,
        item.cipher_suite,
    )
}

/// Authenticates and decrypts an item or blob payload.
pub fn open_item(
    dek: &DataEncryptionKey,
    item: &ItemContext<'_>,
    envelope: &Envelope,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if envelope.cipher_suite != item.cipher_suite {
        return Err(CryptoError::AuthenticationFailed);
    }
    open(dek.as_bytes(), &item.encode_payload_aad()?, envelope)
}

fn seal_with_nonce(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    cipher_suite: CipherSuite,
    nonce: [u8; 24],
) -> Result<Envelope, CryptoError> {
    let ciphertext = match cipher_suite {
        CipherSuite::XChaCha20Poly1305 => {
            let cipher =
                XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidLength {
                    expected: 32,
                    actual: key.len(),
                })?;
            let nonce = chacha20poly1305::XNonce::from(nonce);
            cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::EncryptionFailed)
        }
        CipherSuite::Aes256Gcm => {
            let subkey = expand_aes_key(key, &nonce)?;
            let cipher = Aes256Gcm::new_from_slice(subkey.as_slice()).map_err(|_| {
                CryptoError::InvalidLength {
                    expected: 32,
                    actual: subkey.len(),
                }
            })?;
            let nonce = Nonce::from(AES_GCM_NONCE);
            cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::EncryptionFailed)
        }
    };
    let ciphertext = ciphertext?;
    Ok(Envelope {
        cipher_suite,
        nonce,
        ciphertext,
    })
}

fn expand_aes_key(key: &[u8; 32], nonce: &[u8; 24]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(nonce), key);
    let mut subkey = Zeroizing::new([0_u8; 32]);
    hkdf.expand(AES_EXPANDED_NONCE_INFO, subkey.as_mut())?;
    Ok(subkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aad::{ChunkContext, ItemContext};
    use crate::{DataEncryptionKey, VaultKey, VaultRootKey};

    fn item_context(cipher_suite: CipherSuite) -> ItemContext<'static> {
        ItemContext {
            vault_id: b"vault-1",
            item_id: b"item-1",
            item_type: b"connection",
            schema_version: 4,
            revision: 9,
            tombstone: false,
            cipher_suite,
            vk_version: 3,
            chunk: None,
        }
    }

    fn fixture_value<'a>(fixtures: &'a str, key: &str) -> &'a str {
        fixtures
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .find_map(|line| {
                let (candidate, value) = line.split_once('=')?;
                (candidate == key).then_some(value)
            })
            .unwrap_or_else(|| panic!("missing fixture key: {key}"))
    }

    fn fixture_hex(fixtures: &str, key: &str) -> Vec<u8> {
        fixture_value(fixtures, key)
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

    fn fixture_array<const N: usize>(fixtures: &str, key: &str) -> [u8; N] {
        fixture_hex(fixtures, key)
            .try_into()
            .unwrap_or_else(|_| panic!("fixture key {key} must contain exactly {N} bytes"))
    }

    #[test]
    fn fixed_xchacha20_poly1305_encryption_vector() {
        let fixtures = include_str!("../tests/fixtures/crypto-vectors-v1.txt");
        let envelope = seal_with_nonce(
            &fixture_array(fixtures, "xchacha_key_hex"),
            fixture_value(fixtures, "envelope_aad").as_bytes(),
            fixture_value(fixtures, "xchacha_plaintext").as_bytes(),
            CipherSuite::XChaCha20Poly1305,
            fixture_array(fixtures, "xchacha_nonce_hex"),
        )
        .unwrap();
        assert_eq!(
            envelope.ciphertext,
            fixture_hex(fixtures, "xchacha_ciphertext_hex")
        );
    }

    #[test]
    fn fixed_aes256_gcm_expanded_nonce_encryption_vector() {
        let fixtures = include_str!("../tests/fixtures/crypto-vectors-v1.txt");
        let envelope = seal_with_nonce(
            &fixture_array(fixtures, "aes_key_hex"),
            fixture_value(fixtures, "envelope_aad").as_bytes(),
            fixture_value(fixtures, "aes_plaintext").as_bytes(),
            CipherSuite::Aes256Gcm,
            fixture_array(fixtures, "aes_nonce_hex"),
        )
        .unwrap();
        assert_eq!(
            envelope.ciphertext,
            fixture_hex(fixtures, "aes_ciphertext_hex")
        );
    }

    #[test]
    fn both_suites_round_trip_nonempty_and_empty_plaintext() {
        let key = rand::random::<[u8; 32]>();
        let aad = b"authenticated context";
        for suite in [CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm] {
            for plaintext in [b"secret payload".as_slice(), b"".as_slice()] {
                let envelope = seal(&key, aad, plaintext, suite).unwrap();
                assert_eq!(envelope.cipher_suite, suite);
                assert_eq!(envelope.ciphertext.len(), plaintext.len() + 16);
                assert_eq!(open(&key, aad, &envelope).unwrap().as_slice(), plaintext);
            }
        }
    }

    #[test]
    fn rejects_ciphertext_nonce_and_aad_tampering() {
        let key = rand::random::<[u8; 32]>();
        let plaintext = b"secret payload";
        let aad = b"authenticated context";
        for suite in [CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm] {
            let envelope = seal(&key, aad, plaintext, suite).unwrap();

            let mut ciphertext = envelope.clone();
            ciphertext.ciphertext[0] ^= 1;
            assert!(matches!(
                open(&key, aad, &ciphertext),
                Err(CryptoError::AuthenticationFailed)
            ));

            let mut nonce = envelope.clone();
            nonce.nonce[0] ^= 1;
            assert!(matches!(
                open(&key, aad, &nonce),
                Err(CryptoError::AuthenticationFailed)
            ));

            assert!(matches!(
                open(&key, b"other context", &envelope),
                Err(CryptoError::AuthenticationFailed)
            ));
        }
    }

    #[test]
    fn three_layer_envelopes_cover_both_suites_and_tampering() {
        let muk = MasterUnlockKey::generate();
        let vrk = VaultRootKey::generate();
        let vk = VaultKey::generate();
        let dek = DataEncryptionKey::generate();
        let salt = crate::generate_vault_salt();

        for suite in [CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm] {
            let other_suite = match suite {
                CipherSuite::XChaCha20Poly1305 => CipherSuite::Aes256Gcm,
                CipherSuite::Aes256Gcm => CipherSuite::XChaCha20Poly1305,
            };
            let vrk_aad = VrkAad {
                vault_id: b"vault-1",
                manifest_version: 1,
                kdf_params: crate::KdfParams {
                    memory_kib: 19 * 1024,
                    iterations: 2,
                    parallelism: 1,
                },
                salt: &salt,
                cipher_suite: suite,
            };
            let vk_aad = VaultKeyAad {
                vault_id: b"vault-1",
                vk_version: 3,
                cipher_suite: suite,
            };
            let vrk_envelope = wrap_vrk(&muk, &vrk_aad, &vrk).unwrap();
            assert_eq!(
                unwrap_vrk(&muk, &vrk_aad, &vrk_envelope)
                    .unwrap()
                    .as_bytes(),
                vrk.as_bytes()
            );
            let vk_envelope = wrap_vault_key(&vrk, &vk_aad, &vk).unwrap();
            assert_eq!(
                unwrap_vault_key(&vrk, &vk_aad, &vk_envelope)
                    .unwrap()
                    .as_bytes(),
                vk.as_bytes()
            );

            let item = item_context(suite);
            let dek_envelope = wrap_dek(&vk, &item, &dek).unwrap();
            let payload = seal_item(&dek, &item, b"").unwrap();
            assert_eq!(payload.ciphertext.len(), 16);
            assert_eq!(
                unwrap_dek(&vk, &item, &dek_envelope).unwrap().as_bytes(),
                dek.as_bytes()
            );
            assert!(open_item(&dek, &item, &payload).unwrap().is_empty());

            let mut changed_item = item;
            changed_item.item_id = b"item-2";
            assert!(unwrap_dek(&vk, &changed_item, &dek_envelope).is_err());
            assert!(open_item(&dek, &changed_item, &payload).is_err());

            let mut changed_revision = item;
            changed_revision.revision += 1;
            assert!(unwrap_dek(&vk, &changed_revision, &dek_envelope).is_err());
            assert!(open_item(&dek, &changed_revision, &payload).is_err());

            let mut changed_vk = vk_aad;
            changed_vk.vk_version += 1;
            assert!(unwrap_vault_key(&vrk, &changed_vk, &vk_envelope).is_err());
            changed_vk = vk_aad;
            changed_vk.vault_id = b"vault-2";
            assert!(unwrap_vault_key(&vrk, &changed_vk, &vk_envelope).is_err());

            let mut wrong_vrk_suite = vrk_aad;
            wrong_vrk_suite.cipher_suite = other_suite;
            assert!(unwrap_vrk(&muk, &wrong_vrk_suite, &vrk_envelope).is_err());
            let mut wrong_vk_suite = vk_aad;
            wrong_vk_suite.cipher_suite = other_suite;
            assert!(unwrap_vault_key(&vrk, &wrong_vk_suite, &vk_envelope).is_err());
            let mut wrong_item_suite = item;
            wrong_item_suite.cipher_suite = other_suite;
            assert!(unwrap_dek(&vk, &wrong_item_suite, &dek_envelope).is_err());
            assert!(open_item(&dek, &wrong_item_suite, &payload).is_err());

            let mut changed_params = vrk_aad;
            changed_params.kdf_params.iterations += 1;
            assert!(unwrap_vrk(&muk, &changed_params, &vrk_envelope).is_err());
            changed_params = vrk_aad;
            changed_params.manifest_version += 1;
            assert!(unwrap_vrk(&muk, &changed_params, &vrk_envelope).is_err());
            changed_params = vrk_aad;
            let other_salt = crate::generate_vault_salt();
            changed_params.salt = &other_salt;
            assert!(unwrap_vrk(&muk, &changed_params, &vrk_envelope).is_err());
        }
    }

    #[test]
    fn chunk_context_rejects_reordering_and_final_flag_tampering() {
        let vk = VaultKey::generate();
        let dek = DataEncryptionKey::generate();
        let mut item = item_context(CipherSuite::XChaCha20Poly1305);
        item.chunk = Some(ChunkContext {
            blob_id: b"blob-1",
            chunk_index: 0,
            is_final: false,
        });
        let envelope = wrap_dek(&vk, &item, &dek).unwrap();
        let mut reordered = item;
        reordered.chunk.as_mut().unwrap().chunk_index = 1;
        assert!(unwrap_dek(&vk, &reordered, &envelope).is_err());
        let mut final_flag = item;
        final_flag.chunk.as_mut().unwrap().is_final = true;
        assert!(unwrap_dek(&vk, &final_flag, &envelope).is_err());
    }
}

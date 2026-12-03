use crate::aad::{ItemContext, VaultKeyAad, VrkAad};
use crate::{
    CipherSuite, CryptoError, DataEncryptionKey, MasterUnlockKey, VaultKey, VaultRootKey,
    fill_random,
};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const AES_EXPANDED_NONCE_INFO: &[u8] = b"polarark/xaes256gcm/v1";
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
    let mut nonce = [0_u8; 24];
    fill_random(&mut nonce);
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
            cipher_suite,
            vk_version: 3,
            chunk: None,
        }
    }

    #[test]
    fn both_suites_round_trip_nonempty_and_empty_plaintext() {
        let key = [42; 32];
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
        let key = [11; 32];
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
        let muk = MasterUnlockKey::from_bytes([1; 32]);
        let vrk = VaultRootKey::from_bytes([2; 32]);
        let vk = VaultKey::from_bytes([3; 32]);
        let dek = DataEncryptionKey::from_bytes([4; 32]);
        let salt = [5; 32];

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
            changed_params.salt = &[6; 32];
            assert!(unwrap_vrk(&muk, &changed_params, &vrk_envelope).is_err());
        }
    }

    #[test]
    fn chunk_context_rejects_reordering_and_final_flag_tampering() {
        let vk = VaultKey::from_bytes([8; 32]);
        let dek = DataEncryptionKey::from_bytes([9; 32]);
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

    #[test]
    fn fixed_xchacha20_poly1305_vector() {
        let key = [0x42; 32];
        let nonce = [0x24; 24];
        let aad = b"polarark/test-vector/v1";
        let envelope = seal_with_nonce(
            &key,
            aad,
            b"cross-version payload",
            CipherSuite::XChaCha20Poly1305,
            nonce,
        )
        .unwrap();
        assert_eq!(
            envelope.ciphertext,
            vec![
                198, 44, 184, 22, 29, 9, 58, 195, 208, 92, 86, 85, 96, 168, 125, 171, 75, 157, 225,
                219, 24, 142, 217, 225, 89, 2, 171, 99, 209, 24, 24, 77, 0, 88, 2, 76, 70,
            ]
        );
        assert_eq!(
            open(&key, aad, &envelope).unwrap().as_slice(),
            b"cross-version payload"
        );
    }

    #[test]
    fn fixed_aes256_gcm_expanded_nonce_vector() {
        let key = [0x42; 32];
        let nonce = [0x24; 24];
        let aad = b"polarark/test-vector/v1";
        let envelope = seal_with_nonce(
            &key,
            aad,
            b"cross-version payload",
            CipherSuite::Aes256Gcm,
            nonce,
        )
        .unwrap();
        assert_eq!(
            envelope.ciphertext,
            vec![
                186, 35, 133, 163, 234, 55, 183, 111, 83, 133, 125, 179, 71, 1, 146, 174, 35, 247,
                19, 31, 20, 149, 202, 86, 96, 226, 38, 129, 163, 146, 76, 124, 165, 115, 111, 158,
                81,
            ]
        );
        assert_eq!(
            open(&key, aad, &envelope).unwrap().as_slice(),
            b"cross-version payload"
        );
    }
}

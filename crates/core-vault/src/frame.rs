//! Versioned binary frame used for persisted DEK and item envelopes.
//!
//! Version 1 layout (all integers are big-endian):
//!
//! ```text
//! 0..8    magic "POLARENV"
//! 8..10   frame version (u16, currently 1)
//! 10      cipher suite id (u8, core-crypto stable id)
//! 11..15  item schema version (u32)
//! 15..39  192-bit nonce
//! 39..47  ciphertext length (u64, includes the 16-byte AEAD tag)
//! 47..    ciphertext followed by the authentication tag
//! ```
//!
//! The frame carries the schema version and cipher suite needed to reconstruct
//! core-crypto AAD without adding plaintext routing columns to `vault.db`.
//! Cryptographic context (vault, item, revision and VK version) remains in the
//! authenticated tables and is bound by core-crypto's length-prefixed AAD.

use core_crypto::{CipherSuite, Envelope};
use thiserror::Error;

/// Length of the fixed version 1 frame header.
pub const FRAME_HEADER_BYTES: usize = 47;
/// AEAD tag length shared by the core-crypto suites.
pub const AEAD_TAG_BYTES: usize = 16;
/// Magic prefix for persisted envelope frames.
pub const FRAME_MAGIC: &[u8; 8] = b"POLARENV";
/// Current persisted envelope frame version.
pub const FRAME_VERSION: u16 = 1;

/// Errors produced while encoding or decoding a persisted envelope frame.
#[derive(Debug, Error)]
pub enum FrameError {
    /// The input is shorter than the fixed header.
    #[error("envelope frame is too short: expected {expected} bytes, got {actual}")]
    TooShort {
        /// Minimum required length.
        expected: usize,
        /// Actual input length.
        actual: usize,
    },
    /// The frame magic does not identify a PolarArk envelope.
    #[error("invalid envelope frame magic")]
    InvalidMagic,
    /// The frame version is not supported by this build.
    #[error("unsupported envelope frame version: {0}")]
    UnsupportedVersion(u16),
    /// The cipher suite id is not known.
    #[error("unsupported cipher suite id: {0}")]
    UnsupportedCipherSuite(u8),
    /// The declared ciphertext length is shorter than an AEAD tag.
    #[error("envelope ciphertext length {0} is shorter than the AEAD tag")]
    CiphertextTooShort(u64),
    /// A declared length cannot be represented on this platform.
    #[error("envelope ciphertext length {0} exceeds platform limits")]
    LengthOverflow(u64),
    /// The declared ciphertext length does not match the input length.
    #[error("envelope frame length mismatch: expected {expected} bytes, got {actual}")]
    LengthMismatch {
        /// Expected total frame length.
        expected: usize,
        /// Actual input length.
        actual: usize,
    },
}

/// Validated frame metadata that borrows the ciphertext instead of cloning it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnvelopeFrameMetadata {
    /// Item schema version authenticated by core-crypto.
    pub schema_version: u32,
    /// Cipher suite used by the envelope.
    pub cipher_suite: CipherSuite,
    /// 192-bit nonce stored in the frame.
    pub nonce: [u8; 24],
    /// Ciphertext length including the AEAD tag.
    pub ciphertext_len: usize,
}

impl EnvelopeFrameMetadata {
    /// Returns the plaintext length implied by the ciphertext, or `None` for
    /// an invalid ciphertext shorter than the AEAD tag.
    #[must_use]
    pub fn plaintext_len(self) -> Option<usize> {
        self.ciphertext_len.checked_sub(AEAD_TAG_BYTES)
    }
}

/// A core-crypto envelope plus the schema version required by its AAD.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeFrame {
    /// Item schema version authenticated by core-crypto.
    pub schema_version: u32,
    /// Encrypted DEK or item payload.
    pub envelope: Envelope,
}

impl EnvelopeFrame {
    /// Creates a frame around an encrypted envelope.
    #[must_use]
    pub fn new(schema_version: u32, envelope: Envelope) -> Self {
        Self {
            schema_version,
            envelope,
        }
    }

    /// Returns the plaintext length implied by the ciphertext, or `None` for
    /// an invalid ciphertext shorter than the AEAD tag. Authentication is
    /// performed separately by core-crypto when the envelope is opened.
    #[must_use]
    pub fn plaintext_len(&self) -> Option<usize> {
        self.envelope.ciphertext.len().checked_sub(AEAD_TAG_BYTES)
    }

    /// Encodes this frame using the version 1 big-endian layout.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let ciphertext_len = u64::try_from(self.envelope.ciphertext.len())
            .map_err(|_| FrameError::LengthOverflow(u64::MAX))?;
        if ciphertext_len < AEAD_TAG_BYTES as u64 {
            return Err(FrameError::CiphertextTooShort(ciphertext_len));
        }
        let total_len = FRAME_HEADER_BYTES
            .checked_add(self.envelope.ciphertext.len())
            .ok_or(FrameError::LengthOverflow(ciphertext_len))?;
        let mut bytes = Vec::with_capacity(total_len);
        bytes.extend_from_slice(FRAME_MAGIC);
        bytes.extend_from_slice(&FRAME_VERSION.to_be_bytes());
        bytes.push(self.envelope.cipher_suite.id());
        bytes.extend_from_slice(&self.schema_version.to_be_bytes());
        bytes.extend_from_slice(&self.envelope.nonce);
        bytes.extend_from_slice(&ciphertext_len.to_be_bytes());
        bytes.extend_from_slice(&self.envelope.ciphertext);
        Ok(bytes)
    }

    /// Validates one frame and returns its metadata without allocating or
    /// cloning the ciphertext. This is intended for memory-pressure checks and
    /// batch-size accounting before decryption.
    pub fn inspect(bytes: &[u8]) -> Result<EnvelopeFrameMetadata, FrameError> {
        if bytes.len() < FRAME_HEADER_BYTES {
            return Err(FrameError::TooShort {
                expected: FRAME_HEADER_BYTES,
                actual: bytes.len(),
            });
        }
        if &bytes[..8] != FRAME_MAGIC {
            return Err(FrameError::InvalidMagic);
        }
        let version = u16::from_be_bytes([bytes[8], bytes[9]]);
        if version != FRAME_VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let cipher_suite =
            CipherSuite::from_id(bytes[10]).ok_or(FrameError::UnsupportedCipherSuite(bytes[10]))?;
        let schema_version =
            u32::from_be_bytes(bytes[11..15].try_into().map_err(|_| FrameError::TooShort {
                expected: FRAME_HEADER_BYTES,
                actual: bytes.len(),
            })?);
        let nonce = <[u8; 24]>::try_from(&bytes[15..39]).map_err(|_| FrameError::TooShort {
            expected: FRAME_HEADER_BYTES,
            actual: bytes.len(),
        })?;
        let ciphertext_len =
            u64::from_be_bytes(bytes[39..47].try_into().map_err(|_| FrameError::TooShort {
                expected: FRAME_HEADER_BYTES,
                actual: bytes.len(),
            })?);

        if ciphertext_len < AEAD_TAG_BYTES as u64 {
            return Err(FrameError::CiphertextTooShort(ciphertext_len));
        }
        let ciphertext_len_usize = usize::try_from(ciphertext_len)
            .map_err(|_| FrameError::LengthOverflow(ciphertext_len))?;
        let expected = FRAME_HEADER_BYTES
            .checked_add(ciphertext_len_usize)
            .ok_or(FrameError::LengthOverflow(ciphertext_len))?;
        if bytes.len() != expected {
            return Err(FrameError::LengthMismatch {
                expected,
                actual: bytes.len(),
            });
        }
        Ok(EnvelopeFrameMetadata {
            schema_version,
            cipher_suite,
            nonce,
            ciphertext_len: ciphertext_len_usize,
        })
    }

    /// Decodes exactly one version 1 frame and rejects trailing bytes. The
    /// ciphertext is copied once into the returned envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        let metadata = Self::inspect(bytes)?;
        Ok(Self {
            schema_version: metadata.schema_version,
            envelope: Envelope {
                cipher_suite: metadata.cipher_suite,
                nonce: metadata.nonce,
                ciphertext: bytes[FRAME_HEADER_BYTES..].to_vec(),
            },
        })
    }

    /// Decodes an owned frame while reusing its allocation for the ciphertext.
    /// The header is removed with an in-place move, so peak memory does not
    /// include a second ciphertext buffer.
    pub fn decode_owned(mut bytes: Vec<u8>) -> Result<Self, FrameError> {
        let metadata = Self::inspect(&bytes)?;
        bytes.copy_within(FRAME_HEADER_BYTES.., 0);
        bytes.truncate(metadata.ciphertext_len);
        Ok(Self {
            schema_version: metadata.schema_version,
            envelope: Envelope {
                cipher_suite: metadata.cipher_suite,
                nonce: metadata.nonce,
                ciphertext: bytes,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> EnvelopeFrame {
        EnvelopeFrame::new(
            17,
            Envelope {
                cipher_suite: CipherSuite::XChaCha20Poly1305,
                nonce: [0x11; 24],
                ciphertext: vec![0x22; AEAD_TAG_BYTES + 3],
            },
        )
    }

    #[test]
    fn version_one_layout_is_explicit_and_round_trips() {
        let original = frame();
        let encoded = original.encode().unwrap();
        assert_eq!(&encoded[..8], b"POLARENV");
        assert_eq!(&encoded[8..10], &1_u16.to_be_bytes());
        assert_eq!(encoded[10], CipherSuite::XChaCha20Poly1305.id());
        assert_eq!(&encoded[11..15], &17_u32.to_be_bytes());
        assert_eq!(&encoded[15..39], &[0x11; 24]);
        assert_eq!(&encoded[39..47], &19_u64.to_be_bytes());
        assert_eq!(&encoded[47..], &[0x22; 19]);
        assert_eq!(EnvelopeFrame::decode(&encoded).unwrap(), original);
    }

    #[test]
    fn both_cipher_suites_round_trip() {
        for cipher_suite in [CipherSuite::XChaCha20Poly1305, CipherSuite::Aes256Gcm] {
            let original = EnvelopeFrame::new(
                3,
                Envelope {
                    cipher_suite,
                    nonce: [0x33; 24],
                    ciphertext: vec![0x44; AEAD_TAG_BYTES],
                },
            );
            assert_eq!(original.plaintext_len(), Some(0));
            let encoded = original.encode().unwrap();
            assert_eq!(EnvelopeFrame::decode(&encoded).unwrap(), original);
        }
    }

    #[test]
    fn decoder_rejects_truncation_trailing_bytes_and_bad_headers() {
        let encoded = frame().encode().unwrap();
        for length in 0..FRAME_HEADER_BYTES {
            assert!(matches!(
                EnvelopeFrame::decode(&encoded[..length]),
                Err(FrameError::TooShort { .. })
            ));
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            EnvelopeFrame::decode(&trailing),
            Err(FrameError::LengthMismatch { .. })
        ));
        let mut truncated = encoded;
        truncated.pop();
        assert!(matches!(
            EnvelopeFrame::decode(&truncated),
            Err(FrameError::LengthMismatch { .. })
        ));

        let mut bad_magic = frame().encode().unwrap();
        bad_magic[0] ^= 1;
        assert!(matches!(
            EnvelopeFrame::decode(&bad_magic),
            Err(FrameError::InvalidMagic)
        ));
        let mut bad_version = frame().encode().unwrap();
        bad_version[8..10].copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            EnvelopeFrame::decode(&bad_version),
            Err(FrameError::UnsupportedVersion(2))
        ));
        let mut bad_suite = frame().encode().unwrap();
        bad_suite[10] = 0;
        assert!(matches!(
            EnvelopeFrame::decode(&bad_suite),
            Err(FrameError::UnsupportedCipherSuite(0))
        ));
        let mut short_ciphertext = frame().encode().unwrap();
        short_ciphertext[39..47].copy_from_slice(&15_u64.to_be_bytes());
        assert!(matches!(
            EnvelopeFrame::decode(&short_ciphertext),
            Err(FrameError::CiphertextTooShort(15))
        ));
    }

    #[test]
    fn inspect_and_decode_owned_reuse_the_ciphertext_allocation() {
        let ciphertext_len = 8 * 1024 * 1024;
        let original = EnvelopeFrame::new(
            23,
            Envelope {
                cipher_suite: CipherSuite::XChaCha20Poly1305,
                nonce: [0x5a; 24],
                ciphertext: vec![0x6b; ciphertext_len],
            },
        );
        let bytes = original.encode().unwrap();
        let original_pointer = bytes.as_ptr();
        let original_capacity = bytes.capacity();

        let metadata = EnvelopeFrame::inspect(&bytes).unwrap();
        assert_eq!(metadata.schema_version, 23);
        assert_eq!(metadata.ciphertext_len, ciphertext_len);
        assert_eq!(
            metadata.plaintext_len(),
            Some(ciphertext_len - AEAD_TAG_BYTES)
        );
        assert_eq!(bytes.as_ptr(), original_pointer);
        assert_eq!(bytes.capacity(), original_capacity);

        let decoded = EnvelopeFrame::decode_owned(bytes).unwrap();
        assert_eq!(decoded, original);
        assert_eq!(decoded.envelope.ciphertext.as_ptr(), original_pointer);
        assert_eq!(decoded.envelope.ciphertext.capacity(), original_capacity);
    }

    #[test]
    fn encoder_rejects_ciphertext_shorter_than_tag() {
        let invalid = EnvelopeFrame::new(
            1,
            Envelope {
                cipher_suite: CipherSuite::XChaCha20Poly1305,
                nonce: [0; 24],
                ciphertext: vec![0; AEAD_TAG_BYTES - 1],
            },
        );
        assert!(matches!(
            invalid.encode(),
            Err(FrameError::CiphertextTooShort(15))
        ));
        assert_eq!(invalid.plaintext_len(), None);
    }
}

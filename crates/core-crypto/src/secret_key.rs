use crate::{CryptoError, fill_random};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Recovery-card format version.
pub const RECOVERY_CARD_VERSION: u8 = 1;
/// Human-readable prefix for recovery-card format version 1.
pub const RECOVERY_CARD_PREFIX: &str = "SK1";

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const KEY_BYTES: usize = 32;
const KEY_BASE32_CHARS: usize = 52;
const CHECKSUM_BYTES: usize = 5;
const CHECKSUM_BASE32_CHARS: usize = 8;
const CHECKSUM_DOMAIN: &[u8] = b"polarark/secret-key-checksum/v1";

/// A 32-byte Account Secret Key used by the 2SKD scheme.
///
/// The key is never uploaded. It can be displayed as a checksummed Crockford
/// Base32 recovery card and is zeroized on drop.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SecretKey(Zeroizing<[u8; KEY_BYTES]>);

impl SecretKey {
    /// Generates a 32-byte Account Secret Key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0_u8; KEY_BYTES]);
        fill_random(bytes.as_mut());
        Self(bytes)
    }

    /// Imports a Secret Key from exactly 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns the Secret Key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// Encodes the key as `SK1-<52 Crockford Base32 chars>-<8 checksum chars>`.
    ///
    /// The checksum is the first five bytes of
    /// `SHA-256("polarark/secret-key-checksum/v1" || version || key)`.
    #[must_use]
    pub fn encode_recovery_card(&self) -> String {
        let checksum = checksum(self.as_bytes());
        format!(
            "{RECOVERY_CARD_PREFIX}-{}-{}",
            encode_base32(self.as_bytes()),
            encode_base32(&checksum)
        )
    }

    /// Decodes and verifies a version 1 recovery card.
    ///
    /// Lowercase ASCII is accepted. Ambiguous Crockford aliases such as `O`,
    /// `I`, and `L` are rejected rather than silently changed.
    pub fn from_recovery_card(card: &str) -> Result<Self, CryptoError> {
        let mut parts = card.split('-');
        let prefix = parts.next().unwrap_or_default();
        validate_recovery_card_version(prefix)?;
        let encoded_key = parts.next().ok_or(CryptoError::InvalidRecoveryCard)?;
        let encoded_checksum = parts.next().ok_or(CryptoError::InvalidRecoveryCard)?;
        if parts.next().is_some()
            || encoded_key.len() != KEY_BASE32_CHARS
            || encoded_checksum.len() != CHECKSUM_BASE32_CHARS
        {
            return Err(CryptoError::InvalidRecoveryCard);
        }

        let key = Zeroizing::new(decode_base32(encoded_key)?);
        let key_array: [u8; KEY_BYTES] = key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidRecoveryCard)?;
        let supplied_checksum = decode_base32(encoded_checksum)?;
        let expected_checksum = checksum(&key_array);
        if supplied_checksum != expected_checksum {
            return Err(CryptoError::InvalidRecoveryCard);
        }
        Ok(Self::from_bytes(key_array))
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("recovery_card", &"<redacted>")
            .finish()
    }
}

impl TryFrom<&[u8]> for SecretKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; KEY_BYTES] = bytes.try_into().map_err(|_| CryptoError::InvalidLength {
            expected: KEY_BYTES,
            actual: bytes.len(),
        })?;
        Ok(Self::from_bytes(array))
    }
}

fn validate_recovery_card_version(prefix: &str) -> Result<(), CryptoError> {
    let bytes = prefix.as_bytes();
    if bytes.len() < 3
        || !bytes[0].eq_ignore_ascii_case(&b'S')
        || !bytes[1].eq_ignore_ascii_case(&b'K')
    {
        return Err(CryptoError::InvalidRecoveryCard);
    }
    let version = prefix[2..]
        .parse::<u8>()
        .map_err(|_| CryptoError::InvalidRecoveryCard)?;
    if version != RECOVERY_CARD_VERSION {
        return Err(CryptoError::UnsupportedRecoveryCardVersion(version));
    }
    Ok(())
}

fn checksum(key: &[u8; KEY_BYTES]) -> [u8; CHECKSUM_BYTES] {
    let mut hash = Sha256::new();
    hash.update(CHECKSUM_DOMAIN);
    hash.update([RECOVERY_CARD_VERSION]);
    hash.update(key);
    let digest = hash.finalize();
    let mut result = [0_u8; CHECKSUM_BYTES];
    result.copy_from_slice(&digest[..CHECKSUM_BYTES]);
    result
}

fn encode_base32(bytes: &[u8]) -> String {
    const BASE: u64 = 32;
    let mut output = String::with_capacity((bytes.len() * 8).div_ceil(5));
    for chunk in bytes.chunks(5) {
        let mut buffer = 0_u64;
        for byte in chunk {
            buffer = (buffer << 8) | u64::from(*byte);
        }
        let bits = chunk.len() * 8;
        let chars = bits.div_ceil(5);
        let buffer = buffer << (chars * 5 - bits);
        for index in (0..chars).rev() {
            let value = ((buffer >> (index * 5)) & (BASE - 1)) as usize;
            output.push(char::from(ALPHABET[value]));
        }
    }
    output
}

fn decode_base32(encoded: &str) -> Result<Vec<u8>, CryptoError> {
    let mut output = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut accumulator = 0_u32;
    let mut bits = 0_u32;
    for byte in encoded.bytes() {
        let value = decode_char(byte)?;
        accumulator = (accumulator << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1_u32 << bits) - 1;
        }
    }
    if accumulator != 0 {
        return Err(CryptoError::InvalidRecoveryCard);
    }
    Ok(output)
}

fn decode_char(byte: u8) -> Result<u8, CryptoError> {
    let uppercase = byte.to_ascii_uppercase();
    ALPHABET
        .iter()
        .position(|candidate| *candidate == uppercase)
        .map(|index| index as u8)
        .ok_or(CryptoError::InvalidRecoveryCard)
}

#[cfg(test)]
mod tests {
    use super::{SecretKey, decode_base32, encode_base32};
    use crate::CryptoError;

    #[test]
    fn base32_matches_known_bytes() {
        assert_eq!(encode_base32(b""), "");
        assert_eq!(encode_base32(b"f"), "CR");
        assert_eq!(encode_base32(b"fo"), "CSQG");
        assert_eq!(encode_base32(b"foobar"), "CSQPYRK1E8");
        assert_eq!(decode_base32("CSQPYRK1E8").unwrap(), b"foobar");
    }

    #[test]
    fn recovery_card_round_trips_and_redacts_debug() {
        let key = SecretKey::from_bytes([7; 32]);
        let card = key.encode_recovery_card();
        assert!(card.starts_with("SK1-"));
        assert_eq!(card.len(), 65);
        let decoded = SecretKey::from_recovery_card(&card).unwrap();
        assert_eq!(decoded.as_bytes(), key.as_bytes());
        assert_eq!(
            SecretKey::from_recovery_card(&card.to_ascii_lowercase())
                .unwrap()
                .as_bytes(),
            key.as_bytes()
        );
        assert!(!format!("{key:?}").contains(&card));
    }

    #[test]
    fn recovery_card_rejects_checksum_and_format_errors() {
        let key = SecretKey::from_bytes([9; 32]);
        let card = key.encode_recovery_card();
        let mut bytes = card.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
        assert!(SecretKey::from_recovery_card(&String::from_utf8(bytes).unwrap()).is_err());

        assert!(matches!(
            SecretKey::from_recovery_card(
                "SK2-0000000000000000000000000000000000000000000000-00000000"
            ),
            Err(CryptoError::UnsupportedRecoveryCardVersion(2))
        ));
        assert!(
            SecretKey::from_recovery_card(
                "SK1-0000000000000000000000000000000000000000000000-00000000"
            )
            .is_err()
        );
        assert!(
            SecretKey::from_recovery_card(
                "SK1-O000000000000000000000000000000000000000000000-00000000"
            )
            .is_err()
        );
    }

    #[test]
    fn base32_rejects_noncanonical_padding_bits() {
        assert!(decode_base32("ZS").is_err());
    }
}

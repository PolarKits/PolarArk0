use crate::{CipherSuite, CryptoError, KdfParams};

/// Domain separator for VRK envelope authenticated data.
pub const VRK_AAD_DOMAIN: &[u8] = b"polarark/vrk-envelope/v1";
/// Domain separator for Vault Key envelope authenticated data.
pub const VAULT_KEY_AAD_DOMAIN: &[u8] = b"polarark/vault-key-envelope/v1";
/// Domain separator for DEK envelope authenticated data.
pub const DEK_AAD_DOMAIN: &[u8] = b"polarark/dek-envelope/v2";
/// Domain separator for item payload authenticated data.
pub const ITEM_PAYLOAD_AAD_DOMAIN: &[u8] = b"polarark/item-payload/v2";

/// Authenticated context for the MUK-to-VRK envelope.
#[derive(Clone, Copy, Debug)]
pub struct VrkAad<'a> {
    /// Vault identifier.
    pub vault_id: &'a [u8],
    /// Manifest version.
    pub manifest_version: u32,
    /// KDF parameters bound to this VRK envelope.
    pub kdf_params: KdfParams,
    /// Per-slot salt bound to this VRK envelope.
    pub salt: &'a [u8; 32],
    /// Cipher suite bound to this envelope.
    pub cipher_suite: CipherSuite,
}

impl VrkAad<'_> {
    /// Encodes deterministic length-prefixed authenticated data.
    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let mut writer = AadWriter::new(VRK_AAD_DOMAIN);
        writer.field(self.vault_id)?;
        writer.u32_field(self.manifest_version)?;
        writer.u32_field(self.kdf_params.memory_kib)?;
        writer.u32_field(self.kdf_params.iterations)?;
        writer.u32_field(self.kdf_params.parallelism)?;
        writer.field(self.salt)?;
        writer.u8_field(self.cipher_suite.id())?;
        Ok(writer.finish())
    }
}

/// Authenticated context for the VRK-to-Vault-Key envelope.
#[derive(Clone, Copy, Debug)]
pub struct VaultKeyAad<'a> {
    /// Vault identifier.
    pub vault_id: &'a [u8],
    /// Monotonic Vault Key version.
    pub vk_version: u64,
    /// Cipher suite bound to this envelope.
    pub cipher_suite: CipherSuite,
}

impl VaultKeyAad<'_> {
    /// Encodes deterministic length-prefixed authenticated data.
    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let mut writer = AadWriter::new(VAULT_KEY_AAD_DOMAIN);
        writer.field(self.vault_id)?;
        writer.u64_field(self.vk_version)?;
        writer.u8_field(self.cipher_suite.id())?;
        Ok(writer.finish())
    }
}

/// Optional blob chunk fields appended to item authenticated data.
#[derive(Clone, Copy, Debug)]
pub struct ChunkContext<'a> {
    /// Blob identifier.
    pub blob_id: &'a [u8],
    /// Zero-based chunk index.
    pub chunk_index: u64,
    /// Whether this is the final chunk.
    pub is_final: bool,
}

/// Item metadata authenticated for both DEK wrapping and payload encryption.
#[derive(Clone, Copy, Debug)]
pub struct ItemContext<'a> {
    /// Vault identifier.
    pub vault_id: &'a [u8],
    /// Item identifier.
    pub item_id: &'a [u8],
    /// Item type identifier.
    pub item_type: &'a [u8],
    /// Item schema version.
    pub schema_version: u32,
    /// Monotonic item revision.
    pub revision: u64,
    /// Whether this revision tombstones the item.
    pub tombstone: bool,
    /// Cipher suite bound to the item envelope.
    pub cipher_suite: CipherSuite,
    /// Vault Key version used to wrap the DEK.
    pub vk_version: u64,
    /// Present only for blob chunk encryption.
    pub chunk: Option<ChunkContext<'a>>,
}

impl ItemContext<'_> {
    /// Encodes AAD for the VK-to-DEK envelope.
    pub fn encode_dek_aad(&self) -> Result<Vec<u8>, CryptoError> {
        self.encode(DEK_AAD_DOMAIN)
    }

    /// Encodes AAD for the DEK-encrypted item or blob payload.
    pub fn encode_payload_aad(&self) -> Result<Vec<u8>, CryptoError> {
        self.encode(ITEM_PAYLOAD_AAD_DOMAIN)
    }

    fn encode(&self, domain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut writer = AadWriter::new(domain);
        writer.field(self.vault_id)?;
        writer.field(self.item_id)?;
        writer.field(self.item_type)?;
        writer.u32_field(self.schema_version)?;
        writer.u64_field(self.revision)?;
        writer.u8_field(u8::from(self.tombstone))?;
        writer.u8_field(self.cipher_suite.id())?;
        writer.u64_field(self.vk_version)?;
        if let Some(chunk) = self.chunk {
            writer.field(chunk.blob_id)?;
            writer.u64_field(chunk.chunk_index)?;
            writer.u8_field(u8::from(chunk.is_final))?;
        }
        Ok(writer.finish())
    }
}

struct AadWriter {
    bytes: Vec<u8>,
}

impl AadWriter {
    fn new(domain: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(domain.len() + 64);
        bytes.extend_from_slice(domain);
        Self { bytes }
    }

    fn field(&mut self, value: &[u8]) -> Result<(), CryptoError> {
        let length = u32::try_from(value.len()).map_err(|_| CryptoError::AadFieldTooLong)?;
        self.bytes.extend_from_slice(&length.to_be_bytes());
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    fn u8_field(&mut self, value: u8) -> Result<(), CryptoError> {
        self.field(&[value])
    }

    fn u32_field(&mut self, value: u32) -> Result<(), CryptoError> {
        self.field(&value.to_be_bytes())
    }

    fn u64_field(&mut self, value: u64) -> Result<(), CryptoError> {
        self.field(&value.to_be_bytes())
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::{DEK_AAD_DOMAIN, ItemContext};
    use crate::CipherSuite;

    fn item<'a>(item_id: &'a [u8], item_type: &'a [u8]) -> ItemContext<'a> {
        ItemContext {
            vault_id: b"vault",
            item_id,
            item_type,
            schema_version: 3,
            revision: 7,
            tombstone: false,
            cipher_suite: CipherSuite::XChaCha20Poly1305,
            vk_version: 2,
            chunk: None,
        }
    }

    #[test]
    fn length_prefixes_prevent_field_boundary_collisions() {
        let left = item(b"ab", b"c").encode_dek_aad().unwrap();
        let right = item(b"a", b"bc").encode_dek_aad().unwrap();
        assert_ne!(left, right);
        assert!(left.starts_with(DEK_AAD_DOMAIN));
        assert_eq!(
            &left[DEK_AAD_DOMAIN.len()..DEK_AAD_DOMAIN.len() + 4],
            b"\0\0\0\x05"
        );
        assert_eq!(
            &left[DEK_AAD_DOMAIN.len() + 9..DEK_AAD_DOMAIN.len() + 13],
            b"\0\0\0\x02"
        );
        assert_eq!(
            &left[DEK_AAD_DOMAIN.len() + 13..DEK_AAD_DOMAIN.len() + 15],
            b"ab"
        );
    }

    #[test]
    fn chunk_and_tombstone_fields_are_authenticated() {
        let live = item(b"item", b"blob");
        let mut deleted = live;
        deleted.tombstone = true;
        assert_ne!(
            live.encode_dek_aad().unwrap(),
            deleted.encode_dek_aad().unwrap()
        );
        assert_ne!(
            live.encode_payload_aad().unwrap(),
            deleted.encode_payload_aad().unwrap()
        );

        let mut first = live;
        first.chunk = Some(super::ChunkContext {
            blob_id: b"blob",
            chunk_index: 0,
            is_final: false,
        });
        let mut second = first;
        second.chunk.as_mut().unwrap().chunk_index = 1;
        assert_ne!(
            first.encode_payload_aad().unwrap(),
            second.encode_payload_aad().unwrap()
        );
    }
}

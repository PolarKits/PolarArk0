use crate::{CryptoError, MasterUnlockKey, SecretKey, fill_random};
use hkdf::Hkdf;
use sha2::Sha256;
use std::sync::{Mutex, MutexGuard};
use zeroize::{Zeroize, Zeroizing};

/// Minimum Argon2id memory permitted by the version 1 on-disk format (19 MiB).
pub const KDF_FORMAT_MIN_MEMORY_KIB: u32 = 19 * 1024;
/// Maximum Argon2id memory permitted by the version 1 on-disk format (1 GiB).
pub const KDF_FORMAT_MAX_MEMORY_KIB: u32 = 1024 * 1024;
/// Minimum Argon2id iterations permitted by the version 1 on-disk format.
pub const KDF_FORMAT_MIN_ITERATIONS: u32 = 2;
/// Maximum Argon2id iterations permitted by the version 1 on-disk format.
pub const KDF_FORMAT_MAX_ITERATIONS: u32 = 32;
/// Minimum Argon2id parallelism permitted by the version 1 on-disk format.
pub const KDF_FORMAT_MIN_PARALLELISM: u32 = 1;
/// Maximum Argon2id parallelism permitted by the version 1 on-disk format.
pub const KDF_FORMAT_MAX_PARALLELISM: u32 = 16;

const SECRET_KEY_INFO_PREFIX: &[u8] = b"sk";
const PASSWORD_SALT_INFO: &[u8] = b"pw-salt";
const MUK_INFO: &[u8] = b"polarark/muk/v1";

static KDF_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
static ACTIVE_KDF: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static MAX_ACTIVE_KDF: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Argon2id parameters stored in a version 1 key slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of iterations.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
}

/// Desktop-default Argon2id parameters from the architecture specification.
pub const DEFAULT_KDF_PARAMS: KdfParams = KdfParams {
    memory_kib: 64 * 1024,
    iterations: 3,
    parallelism: 4,
};

impl Default for KdfParams {
    fn default() -> Self {
        DEFAULT_KDF_PARAMS
    }
}

impl KdfParams {
    /// Validates the on-disk format hard bounds.
    pub fn validate_format(&self) -> Result<(), CryptoError> {
        validate_kdf_format(*self)
    }

    /// Validates format bounds and then the current device execution budget.
    pub fn validate_for_budget(&self, budget: &KdfBudget) -> Result<(), CryptoError> {
        validate_kdf_for_budget(*self, budget)
    }
}

/// Device-specific execution limits, checked before Argon2 allocates memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfBudget {
    /// Maximum memory cost in KiB.
    pub max_memory_kib: u32,
    /// Maximum iteration count.
    pub max_iterations: u32,
    /// Maximum parallelism.
    pub max_parallelism: u32,
}

impl KdfBudget {
    /// Creates a budget with the supplied memory limit and format maxima for
    /// iterations and parallelism.
    #[must_use]
    pub const fn with_memory_limit(max_memory_kib: u32) -> Self {
        Self {
            max_memory_kib,
            max_iterations: KDF_FORMAT_MAX_ITERATIONS,
            max_parallelism: KDF_FORMAT_MAX_PARALLELISM,
        }
    }
}

/// Inputs that identify one 2SKD key slot.
#[derive(Clone, Copy, Debug)]
pub struct KeySlot<'a> {
    /// Stable key-slot identifier included in Secret Key HKDF domain separation.
    pub key_id: &'a [u8],
    /// Per-slot 32-byte CSPRNG salt.
    pub salt: &'a [u8; 32],
    /// Argon2id parameters for the master-password branch.
    pub kdf_params: KdfParams,
    /// Vault manifest version authenticated by the VRK envelope.
    pub manifest_version: u32,
    /// Vault identifier authenticated by the VRK envelope.
    pub vault_id: &'a [u8],
}

/// Generates a fresh 32-byte per-slot vault salt.
#[must_use]
pub fn generate_vault_salt() -> Zeroizing<[u8; 32]> {
    let mut salt = Zeroizing::new([0_u8; 32]);
    fill_random(salt.as_mut());
    salt
}

/// Validates only the immutable version 1 format hard bounds.
pub fn validate_kdf_format(params: KdfParams) -> Result<(), CryptoError> {
    if params.memory_kib < KDF_FORMAT_MIN_MEMORY_KIB {
        return Err(CryptoError::InvalidKdfParams {
            reason: "memory_kib is below 19 MiB",
        });
    }
    if params.memory_kib > KDF_FORMAT_MAX_MEMORY_KIB {
        return Err(CryptoError::InvalidKdfParams {
            reason: "memory_kib exceeds 1 GiB",
        });
    }
    if params.iterations < KDF_FORMAT_MIN_ITERATIONS {
        return Err(CryptoError::InvalidKdfParams {
            reason: "iterations is below 2",
        });
    }
    if params.iterations > KDF_FORMAT_MAX_ITERATIONS {
        return Err(CryptoError::InvalidKdfParams {
            reason: "iterations exceeds 32",
        });
    }
    if params.parallelism < KDF_FORMAT_MIN_PARALLELISM {
        return Err(CryptoError::InvalidKdfParams {
            reason: "parallelism is below 1",
        });
    }
    if params.parallelism > KDF_FORMAT_MAX_PARALLELISM {
        return Err(CryptoError::InvalidKdfParams {
            reason: "parallelism exceeds 16",
        });
    }
    validate_memory_parallelism_relation(params.memory_kib, params.parallelism)
}

fn validate_memory_parallelism_relation(
    memory_kib: u32,
    parallelism: u32,
) -> Result<(), CryptoError> {
    let required_memory = parallelism
        .checked_mul(8)
        .ok_or(CryptoError::InvalidKdfParams {
            reason: "8 * parallelism overflows u32",
        })?;
    if memory_kib < required_memory {
        return Err(CryptoError::InvalidKdfParams {
            reason: "memory_kib is below 8 * parallelism",
        });
    }
    Ok(())
}

/// Validates format bounds and the separate device execution budget.
///
/// This function performs no allocation and is called before Argon2id runs.
pub fn validate_kdf_for_budget(params: KdfParams, budget: &KdfBudget) -> Result<(), CryptoError> {
    validate_kdf_format(params)?;
    if params.memory_kib > budget.max_memory_kib {
        return Err(CryptoError::KdfBudgetExceeded {
            parameter: "memory_kib",
            requested: params.memory_kib,
            allowed: budget.max_memory_kib,
        });
    }
    if params.iterations > budget.max_iterations {
        return Err(CryptoError::KdfBudgetExceeded {
            parameter: "iterations",
            requested: params.iterations,
            allowed: budget.max_iterations,
        });
    }
    if params.parallelism > budget.max_parallelism {
        return Err(CryptoError::KdfBudgetExceeded {
            parameter: "parallelism",
            requested: params.parallelism,
            allowed: budget.max_parallelism,
        });
    }
    Ok(())
}

/// Derives the Argon2id password salt from the per-slot vault salt.
///
/// This is the architecture's `HKDF-Expand(vault_salt, "pw-salt")`: the
/// 32-byte `vault_salt` is used directly as the HKDF-SHA256 pseudorandom key,
/// and `pw-salt` is the expansion info string.
pub fn derive_password_salt(vault_salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::from_prk(vault_salt)?;
    let mut salt_pw = Zeroizing::new([0_u8; 32]);
    hkdf.expand(PASSWORD_SALT_INFO, salt_pw.as_mut())?;
    Ok(salt_pw)
}

/// Derives the Secret Key branch with HKDF-SHA256.
///
/// `info` is exactly `"sk" || key_id`, matching the architecture contract.
/// The Secret Key is never passed to Argon2id.
pub fn derive_secret_key_component(
    secret_key: &SecretKey,
    salt: &[u8; 32],
    key_id: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), secret_key.as_bytes());
    let mut output = Zeroizing::new([0_u8; 32]);
    hkdf.expand_multi_info(&[SECRET_KEY_INFO_PREFIX, key_id], output.as_mut())?;
    Ok(output)
}

/// Derives the Master Unlock Key using parallel domain-separated 2SKD.
///
/// The password bytes must already be NFKC-normalized. All expensive derivation
/// is serialized process-wide, and device-budget validation occurs before the
/// Argon2id allocation. The Argon2 workspace is explicitly cleared on return
/// and is owned by `Zeroizing` so panic unwinding also clears it.
pub fn derive_muk(
    master_password: &str,
    secret_key: &SecretKey,
    slot: &KeySlot<'_>,
    budget: &KdfBudget,
) -> Result<MasterUnlockKey, CryptoError> {
    if master_password.is_empty() {
        return Err(CryptoError::EmptyMasterPassword);
    }
    validate_kdf_for_budget(slot.kdf_params, budget)?;

    let _guard = lock_kdf();
    #[cfg(test)]
    {
        begin_test_kdf();
        let _test_guard = TestKdfGuard;
    }

    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(
            slot.kdf_params.memory_kib,
            slot.kdf_params.iterations,
            slot.kdf_params.parallelism,
            Some(32),
        )
        .map_err(CryptoError::Argon2)?,
    );
    let mut k_pw = Zeroizing::new([0_u8; 32]);
    let salt_pw = derive_password_salt(slot.salt)?;
    let mut blocks = allocate_argon2_blocks(argon2.params().block_count())?;
    hash_password_with_zeroized_memory(
        &argon2,
        master_password.as_bytes(),
        &salt_pw,
        k_pw.as_mut(),
        &mut blocks,
    )?;

    let k_sk = derive_secret_key_component(secret_key, slot.salt, slot.key_id)?;
    let mut ikm = Zeroizing::new([0_u8; 64]);
    ikm[..32].copy_from_slice(k_pw.as_ref());
    ikm[32..].copy_from_slice(k_sk.as_ref());

    let hkdf = Hkdf::<Sha256>::new(Some(slot.salt), ikm.as_slice());
    let mut muk = Zeroizing::new([0_u8; 32]);
    hkdf.expand(MUK_INFO, muk.as_mut())?;
    Ok(MasterUnlockKey::from_bytes(*muk))
}

fn allocate_argon2_blocks(count: usize) -> Result<Zeroizing<Vec<argon2::Block>>, CryptoError> {
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(count)
        .map_err(|_| CryptoError::Argon2(argon2::Error::OutOfMemory))?;
    blocks.resize(count, argon2::Block::new());
    Ok(Zeroizing::new(blocks))
}

fn hash_password_with_zeroized_memory(
    argon2: &argon2::Argon2,
    password: &[u8],
    salt: &[u8; 32],
    output: &mut [u8],
    blocks: &mut Zeroizing<Vec<argon2::Block>>,
) -> Result<(), CryptoError> {
    let memory: &mut [argon2::Block] = blocks.as_mut();
    let result = argon2.hash_password_into_with_memory(password, salt, output, memory);
    // Clear immediately on both success and error. If Argon2 panics, stack
    // unwinding drops the caller's `Zeroizing<Vec<Block>>` and clears it.
    blocks.zeroize();
    result.map_err(CryptoError::Argon2)
}

fn lock_kdf() -> MutexGuard<'static, ()> {
    KDF_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
fn begin_test_kdf() {
    use std::sync::atomic::Ordering::{AcqRel, Acquire};

    let active = ACTIVE_KDF.fetch_add(1, AcqRel) + 1;
    let mut peak = MAX_ACTIVE_KDF.load(Acquire);
    while active > peak {
        match MAX_ACTIVE_KDF.compare_exchange_weak(peak, active, AcqRel, Acquire) {
            Ok(_) => break,
            Err(observed) => peak = observed,
        }
    }
}

#[cfg(test)]
fn end_test_kdf() {
    use std::sync::atomic::Ordering::AcqRel;
    ACTIVE_KDF.fetch_sub(1, AcqRel);
}

#[cfg(test)]
struct TestKdfGuard;

#[cfg(test)]
impl Drop for TestKdfGuard {
    fn drop(&mut self) {
        end_test_kdf();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KDF_FORMAT_MAX_ITERATIONS, KDF_FORMAT_MAX_MEMORY_KIB, KDF_FORMAT_MAX_PARALLELISM,
        KDF_FORMAT_MIN_ITERATIONS, KDF_FORMAT_MIN_MEMORY_KIB, KDF_FORMAT_MIN_PARALLELISM,
        KdfBudget, KdfParams, KeySlot, MAX_ACTIVE_KDF, allocate_argon2_blocks, derive_muk,
        generate_vault_salt, hash_password_with_zeroized_memory, lock_kdf, validate_kdf_for_budget,
        validate_kdf_format, validate_memory_parallelism_relation,
    };
    use crate::aad::VrkAad;
    use crate::{CipherSuite, CryptoError, SecretKey, VaultRootKey};
    use crate::{unwrap_vrk, wrap_vrk};
    use std::sync::atomic::Ordering::Acquire;
    use std::sync::{Arc, Barrier};
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    const KEY_ID: &[u8] = b"key-slot-v1";
    const VAULT_ID: &[u8] = b"vault-1";

    fn low_params() -> KdfParams {
        KdfParams {
            memory_kib: KDF_FORMAT_MIN_MEMORY_KIB,
            iterations: KDF_FORMAT_MIN_ITERATIONS,
            parallelism: KDF_FORMAT_MIN_PARALLELISM,
        }
    }

    fn low_budget() -> KdfBudget {
        KdfBudget {
            max_memory_kib: KDF_FORMAT_MIN_MEMORY_KIB,
            max_iterations: KDF_FORMAT_MIN_ITERATIONS,
            max_parallelism: KDF_FORMAT_MIN_PARALLELISM,
        }
    }

    fn slot(salt: &[u8; 32]) -> KeySlot<'_> {
        KeySlot {
            key_id: KEY_ID,
            salt,
            kdf_params: low_params(),
            manifest_version: 1,
            vault_id: VAULT_ID,
        }
    }

    fn random_password() -> String {
        format!("{:032x}", rand::random::<u128>())
    }

    #[test]
    fn rejects_format_parameter_violations() {
        let valid = low_params();
        assert!(validate_kdf_format(valid).is_ok());

        for params in [
            KdfParams {
                memory_kib: KDF_FORMAT_MIN_MEMORY_KIB - 1,
                ..valid
            },
            KdfParams {
                memory_kib: KDF_FORMAT_MAX_MEMORY_KIB + 1,
                ..valid
            },
            KdfParams {
                iterations: KDF_FORMAT_MIN_ITERATIONS - 1,
                ..valid
            },
            KdfParams {
                iterations: KDF_FORMAT_MAX_ITERATIONS + 1,
                ..valid
            },
            KdfParams {
                parallelism: KDF_FORMAT_MIN_PARALLELISM - 1,
                ..valid
            },
            KdfParams {
                parallelism: KDF_FORMAT_MAX_PARALLELISM + 1,
                ..valid
            },
        ] {
            assert!(matches!(
                validate_kdf_format(params),
                Err(CryptoError::InvalidKdfParams { .. })
            ));
        }
    }

    #[test]
    fn memory_parallelism_relation_boundary_is_enforced() {
        assert!(validate_memory_parallelism_relation(128, 16).is_ok());
        assert!(matches!(
            validate_memory_parallelism_relation(127, 16),
            Err(CryptoError::InvalidKdfParams {
                reason: "memory_kib is below 8 * parallelism"
            })
        ));
        assert!(matches!(
            validate_memory_parallelism_relation(u32::MAX, u32::MAX),
            Err(CryptoError::InvalidKdfParams {
                reason: "8 * parallelism overflows u32"
            })
        ));
        assert!(
            validate_kdf_format(KdfParams {
                memory_kib: KDF_FORMAT_MIN_MEMORY_KIB,
                iterations: KDF_FORMAT_MIN_ITERATIONS,
                parallelism: KDF_FORMAT_MAX_PARALLELISM,
            })
            .is_ok()
        );
    }

    #[test]
    fn device_budget_is_separate_from_format_bounds() {
        let params = KdfParams {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 4,
        };
        assert!(validate_kdf_format(params).is_ok());
        for budget in [
            KdfBudget {
                max_memory_kib: params.memory_kib - 1,
                ..low_budget()
            },
            KdfBudget {
                max_iterations: params.iterations - 1,
                ..low_budget()
            },
            KdfBudget {
                max_parallelism: params.parallelism - 1,
                ..low_budget()
            },
        ] {
            assert!(matches!(
                validate_kdf_for_budget(params, &budget),
                Err(CryptoError::KdfBudgetExceeded { .. })
            ));
        }

        let over_budget = KdfBudget {
            max_memory_kib: KDF_FORMAT_MIN_MEMORY_KIB - 1,
            ..low_budget()
        };
        let salt = generate_vault_salt();
        let secret_key = SecretKey::generate();
        assert!(matches!(
            derive_muk(&random_password(), &secret_key, &slot(&salt), &over_budget),
            Err(CryptoError::KdfBudgetExceeded { .. })
        ));
    }

    #[test]
    fn wrong_master_password_and_secret_key_cannot_unwrap_vrk() {
        let salt = generate_vault_salt();
        let secret_key = SecretKey::generate();
        let correct_password = random_password();
        let wrong_password = random_password();
        let correct_muk =
            derive_muk(&correct_password, &secret_key, &slot(&salt), &low_budget()).unwrap();
        let vrk = VaultRootKey::generate();
        let aad = VrkAad {
            vault_id: VAULT_ID,
            manifest_version: 1,
            kdf_params: low_params(),
            salt: &salt,
            cipher_suite: CipherSuite::XChaCha20Poly1305,
        };
        let envelope = wrap_vrk(&correct_muk, &aad, &vrk).unwrap();
        assert_eq!(
            unwrap_vrk(&correct_muk, &aad, &envelope)
                .unwrap()
                .as_bytes(),
            vrk.as_bytes()
        );

        let wrong_password_muk =
            derive_muk(&wrong_password, &secret_key, &slot(&salt), &low_budget()).unwrap();
        assert!(matches!(
            unwrap_vrk(&wrong_password_muk, &aad, &envelope),
            Err(CryptoError::AuthenticationFailed)
        ));

        let mut wrong_key_bytes = *secret_key.as_bytes();
        wrong_key_bytes[0] ^= 1;
        let wrong_secret = SecretKey::from_bytes(wrong_key_bytes);
        let wrong_secret_muk = derive_muk(
            &correct_password,
            &wrong_secret,
            &slot(&salt),
            &low_budget(),
        )
        .unwrap();
        assert!(matches!(
            unwrap_vrk(&wrong_secret_muk, &aad, &envelope),
            Err(CryptoError::AuthenticationFailed)
        ));

        let empty_password = String::new();
        assert!(matches!(
            derive_muk(&empty_password, &secret_key, &slot(&salt), &low_budget()),
            Err(CryptoError::EmptyMasterPassword)
        ));
    }

    #[test]
    fn kdf_lock_recovers_after_panic() {
        let panic = std::panic::catch_unwind(|| {
            let _guard = lock_kdf();
            panic!("poison KDF lock for recovery test");
        });
        assert!(panic.is_err());

        let salt = generate_vault_salt();
        let secret_key = SecretKey::generate();
        assert!(derive_muk(&random_password(), &secret_key, &slot(&salt), &low_budget()).is_ok());
    }

    #[test]
    fn expensive_derivations_are_globally_serialized() {
        MAX_ACTIVE_KDF.store(0, std::sync::atomic::Ordering::Release);
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let salt = generate_vault_salt();
                let secret_key = SecretKey::generate();
                derive_muk(&random_password(), &secret_key, &slot(&salt), &low_budget()).is_ok()
            }));
        }
        for handle in handles {
            assert!(handle.join().unwrap());
        }
        assert_eq!(MAX_ACTIVE_KDF.load(Acquire), 1);
    }

    fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}

    fn argon2_for_memory_test() -> argon2::Argon2<'static> {
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(
                KDF_FORMAT_MIN_MEMORY_KIB,
                KDF_FORMAT_MIN_ITERATIONS,
                KDF_FORMAT_MIN_PARALLELISM,
                Some(32),
            )
            .unwrap(),
        )
    }

    fn dirty_argon2_blocks(blocks: &mut Zeroizing<Vec<argon2::Block>>) {
        for block in blocks.iter_mut() {
            block.as_mut()[0] = u64::MAX;
        }
    }

    fn assert_argon2_blocks_zeroed(blocks: &Zeroizing<Vec<argon2::Block>>) {
        assert!(
            blocks
                .iter()
                .all(|block| block.as_ref().iter().all(|word| *word == 0))
        );
    }

    #[test]
    fn argon2_workspace_is_zeroized_on_success_error_and_unwind() {
        // Compile-time proof that the production owner clears memory if
        // Argon2 panics and the stack unwinds.
        assert_zeroize_on_drop::<Zeroizing<Vec<argon2::Block>>>();

        let argon2 = argon2_for_memory_test();
        let mut blocks = allocate_argon2_blocks(argon2.params().block_count()).unwrap();
        let mut output = [0_u8; 32];
        let salt = generate_vault_salt();
        let password = random_password();

        dirty_argon2_blocks(&mut blocks);
        hash_password_with_zeroized_memory(
            &argon2,
            password.as_bytes(),
            &salt,
            &mut output,
            &mut blocks,
        )
        .unwrap();
        assert_argon2_blocks_zeroed(&blocks);

        dirty_argon2_blocks(&mut blocks);
        assert!(matches!(
            hash_password_with_zeroized_memory(
                &argon2,
                password.as_bytes(),
                &salt,
                &mut [],
                &mut blocks
            ),
            Err(CryptoError::Argon2(argon2::Error::OutputTooShort))
        ));
        assert_argon2_blocks_zeroed(&blocks);
    }
}
